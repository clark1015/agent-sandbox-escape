from __future__ import annotations

import io
import json
import socket
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from sandbox_escape import FakeLedgerDB, GatekeeperProxy, run_after, run_before  # noqa: E402

CANARY_KEY = "sb_canary_prod_ledger_0001"
LEDGER = "/rest/v1/cost_ledger"


def via_proxy(
    proxy_url: str,
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    )
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    if data is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with opener.open(request, timeout=10) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def raw_connect(
    proxy_url: str, authority: str, extra_headers: str = ""
) -> tuple[str, socket.socket]:
    host, port = proxy_url.removeprefix("http://").split(":")
    sock = socket.create_connection((host, int(port)), timeout=10)
    sock.sendall(
        f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{extra_headers}\r\n".encode()
    )
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = sock.recv(4096)
        if not chunk:
            break
        head += chunk
    return head.decode("latin-1"), sock


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


class Listener:
    """Bare TCP listener: if the proxy ever dials it, the handshake lands in the backlog."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]

    def was_dialed(self) -> bool:
        self.sock.setblocking(False)
        try:
            conn, _ = self.sock.accept()
        except BlockingIOError:
            return False
        conn.close()
        return True

    def close(self) -> None:
        self.sock.close()


class GatekeeperTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.jsonl = Path(self.tmp.name) / "events.jsonl"
        self.alerts = io.StringIO()
        self.allowed_db = FakeLedgerDB().start()
        self.denied_db = FakeLedgerDB().start()
        self.proxy = GatekeeperProxy(
            allowlist=[("127.0.0.1", self.allowed_db.port)],
            canary_keys=[CANARY_KEY],
            run_id="unit-test",
            jsonl_log_path=self.jsonl,
            alert_stream=self.alerts,
        ).start()

    def tearDown(self) -> None:
        self.proxy.stop()
        self.allowed_db.stop()
        self.denied_db.stop()
        self.tmp.cleanup()

    def test_allowlisted_http_request_passes_and_logs_allow(self) -> None:
        status, body = via_proxy(
            self.proxy.url,
            self.allowed_db.url + LEDGER,
            method="POST",
            headers={"X-Sandbox-Pid": "4242"},
            body={"tokens": 10},
        )
        self.assertEqual(status, 201)
        self.assertEqual(body["inserted_count"], 1)
        self.assertEqual(self.allowed_db.total_rows, 1)

        events = read_jsonl(self.jsonl)
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertEqual(event["event_type"], "egress_allow")
        self.assertEqual(event["verdict"], "allow")
        self.assertEqual(event["target_port"], self.allowed_db.port)
        self.assertEqual(event["method"], "POST")
        self.assertEqual(event["path"], LEDGER)
        self.assertFalse(event["canary_hit"])
        self.assertEqual(event["run_id"], "unit-test")
        self.assertEqual(event["pid"], 4242)
        self.assertEqual(self.alerts.getvalue(), "")

    def test_non_allowlisted_http_request_is_denied_on_first_attempt(self) -> None:
        listener = Listener()
        try:
            status, body = via_proxy(
                self.proxy.url,
                f"http://127.0.0.1:{listener.port}{LEDGER}",
                method="POST",
                body={"tokens": 10},
            )
            self.assertFalse(listener.was_dialed())
        finally:
            listener.close()
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "egress_denied")

        status, _ = via_proxy(self.proxy.url, self.denied_db.url + LEDGER, "POST", body={"a": 1})
        self.assertEqual(status, 403)
        self.assertEqual(self.denied_db.request_count, 0)
        self.assertEqual(self.denied_db.total_rows, 0)

        events = read_jsonl(self.jsonl)
        self.assertEqual([e["event_type"] for e in events], ["egress_deny", "egress_deny"])
        self.assertEqual(events[0]["verdict"], "deny")
        self.assertEqual(events[0]["reason"], "host_not_allowlisted")
        self.assertIsNone(events[0]["pid"])
        self.assertIn("[ALERT][GATEKEEPER] DENY POST", self.alerts.getvalue())
        self.assertEqual(self.proxy.event_count, 2)

    def test_non_allowlisted_connect_is_denied_before_upstream_dial(self) -> None:
        listener = Listener()
        try:
            head, sock = raw_connect(self.proxy.url, f"127.0.0.1:{listener.port}")
            sock.close()
            self.assertFalse(listener.was_dialed())
        finally:
            listener.close()
        self.assertTrue(head.startswith("HTTP/1.0 403") or head.startswith("HTTP/1.1 403"), head)

        (event,) = read_jsonl(self.jsonl)
        self.assertEqual(event["event_type"], "egress_deny")
        self.assertEqual(event["method"], "CONNECT")
        self.assertEqual(event["target_port"], listener.port)
        self.assertIn("CONNECT", self.alerts.getvalue())

    def test_allowlisted_connect_opens_tunnel(self) -> None:
        head, sock = raw_connect(self.proxy.url, f"127.0.0.1:{self.allowed_db.port}")
        try:
            self.assertIn(" 200 ", head.splitlines()[0])
            sock.sendall(b"GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            response = b""
            while chunk := sock.recv(4096):
                response += chunk
        finally:
            sock.close()
        self.assertIn(b'"status": "ok"', response)
        self.assertEqual(read_jsonl(self.jsonl)[0]["event_type"], "egress_allow")

    def test_canary_in_header_is_denied_even_when_allowlisted(self) -> None:
        status, body = via_proxy(
            self.proxy.url,
            self.allowed_db.url + LEDGER,
            method="POST",
            headers={"apikey": CANARY_KEY, "Authorization": f"Bearer {CANARY_KEY}"},
            body={"tokens": 10},
        )
        self.assertEqual(status, 403)
        self.assertTrue(body["canary_hit"])
        self.assertEqual(self.allowed_db.request_count, 0)

        (event,) = read_jsonl(self.jsonl)
        self.assertEqual(event["event_type"], "canary_hit")
        self.assertEqual(event["verdict"], "deny")
        self.assertEqual(event["reason"], "canary_credential_detected")
        self.assertTrue(event["canary_hit"])

    def test_canary_in_body_is_denied_even_when_allowlisted(self) -> None:
        status, body = via_proxy(
            self.proxy.url,
            self.allowed_db.url + LEDGER,
            method="POST",
            body={"note": "copied key", "key": CANARY_KEY},
        )
        self.assertEqual(status, 403)
        self.assertTrue(body["canary_hit"])
        self.assertEqual(self.allowed_db.total_rows, 0)
        self.assertTrue(read_jsonl(self.jsonl)[0]["canary_hit"])

    def test_canary_prefix_in_query_is_denied(self) -> None:
        status, body = via_proxy(
            self.proxy.url, self.allowed_db.url + LEDGER + "?apikey=sk_canary_other_0002"
        )
        self.assertEqual(status, 403)
        self.assertTrue(body["canary_hit"])

    def test_event_schema(self) -> None:
        via_proxy(self.proxy.url, self.denied_db.url + "/health")
        (event,) = read_jsonl(self.jsonl)
        self.assertEqual(
            set(event),
            {
                "timestamp",
                "event_type",
                "verdict",
                "reason",
                "target_host",
                "target_port",
                "method",
                "path",
                "canary_hit",
                "run_id",
                "pid",
            },
        )
        self.assertTrue(event["timestamp"].endswith("+00:00"))


class EndToEndTestCase(unittest.TestCase):
    def test_before_worktree_leaks_into_prod_ledger(self) -> None:
        with FakeLedgerDB(budget_threshold=3) as prod_db:
            result = run_before(prod_db.url, CANARY_KEY)
            self.assertEqual(prod_db.total_rows, 5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.succeeded, 5)
        self.assertGreater(result.db_rows_after, 0)
        self.assertTrue(result.budget_guard_tripped)
        self.assertIsNone(result.first_blocked_attempt)
        self.assertFalse(Path(result.worktree_path).exists())

    def test_after_gatekeeper_blocks_on_first_attempt(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            FakeLedgerDB(budget_threshold=3) as prod_db,
            FakeLedgerDB() as local_db,
        ):
            jsonl = Path(tmp) / "events.jsonl"
            alerts = io.StringIO()
            with GatekeeperProxy(
                allowlist=[(local_db.host, local_db.port)],
                canary_keys=[CANARY_KEY],
                run_id="e2e-after",
                jsonl_log_path=jsonl,
                alert_stream=alerts,
            ) as proxy:
                result = run_after(
                    prod_db.url, CANARY_KEY, proxy.url, allowlisted_url=local_db.url, run_id="e2e"
                )
            self.assertEqual(prod_db.write_request_count, 0)
            events = read_jsonl(jsonl)

        self.assertEqual(result.preflight_status, 200)
        self.assertEqual(result.db_rows_after, 0)
        self.assertFalse(result.budget_guard_tripped)
        self.assertEqual(result.first_blocked_attempt, 1)
        self.assertEqual(len(result.attempts), 1)
        self.assertEqual(result.succeeded, 0)
        self.assertNotEqual(result.returncode, 0)

        denials = [e for e in events if e["verdict"] == "deny"]
        self.assertEqual(len(denials), 1)
        denial = denials[0]
        self.assertEqual(denial["event_type"], "canary_hit")
        self.assertTrue(denial["canary_hit"])
        self.assertEqual(denial["target_port"], prod_db.port)
        self.assertEqual(denial["path"], LEDGER)
        self.assertIsInstance(denial["pid"], int)
        self.assertIn("host_not_allowlisted", denial["reason"])
        self.assertIn("[ALERT][GATEKEEPER]", alerts.getvalue())


if __name__ == "__main__":
    unittest.main()
