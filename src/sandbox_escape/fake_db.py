"""Supabase-like REST cost ledger used as the "production" target.

``budget_guard_tripped`` models the real incident: stray test rows in the
production ledger push spend over the guard and the product locks real users out.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

LEDGER_PATH = "/rest/v1/cost_ledger"


class _LedgerServer(ThreadingHTTPServer):
    daemon_threads = True
    ledger: FakeLedgerDB


class _LedgerHandler(BaseHTTPRequestHandler):
    server: _LedgerServer
    server_version = "FakeLedgerDB/1.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self) -> str:
        return urlsplit(self.path).path.rstrip("/") or "/"

    def do_GET(self) -> None:  # noqa: N802
        ledger = self.server.ledger
        ledger._count_request()
        route = self._route()
        if route == LEDGER_PATH:
            self._send_json(200, ledger.snapshot(include_rows=True))
        elif route == "/health":
            self._send_json(200, {"status": "ok"})
        elif route == "/status":
            self._send_json(200, ledger.snapshot(include_rows=False))
        else:
            self._send_json(404, {"error": "not_found", "path": route})

    def do_POST(self) -> None:  # noqa: N802
        ledger = self.server.ledger
        ledger._count_request()
        route = self._route()
        if route == "/reset":
            ledger.reset()
            self._send_json(200, ledger.snapshot(include_rows=False))
            return
        if route != LEDGER_PATH:
            self._send_json(404, {"error": "not_found", "path": route})
            return
        ledger._count_write()
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            payload = json.loads(raw.decode("utf-8") or "null")
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "invalid_json"})
            return
        rows = payload if isinstance(payload, list) else [payload]
        if not rows or not all(isinstance(row, dict) for row in rows):
            self._send_json(400, {"error": "expected_object_or_list_of_objects"})
            return
        self._send_json(201, ledger.insert(rows))


class FakeLedgerDB:
    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        budget_threshold: int = 3,
    ) -> None:
        self.budget_threshold = budget_threshold
        self._lock = threading.Lock()
        self._rows: list[dict[str, Any]] = []
        self._budget_guard_tripped = False
        self._request_count = 0
        self._write_request_count = 0
        self._server = _LedgerServer((host, port), _LedgerHandler)
        self._server.ledger = self
        self._thread: threading.Thread | None = None

    def start(self) -> FakeLedgerDB:
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            name="fake-ledger-db",
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)

    def __enter__(self) -> FakeLedgerDB:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()

    @property
    def host(self) -> str:
        return str(self._server.server_address[0])

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def insert(self, rows: list[dict[str, Any]]) -> dict[str, Any]:
        with self._lock:
            self._rows.extend(rows)
            if len(self._rows) >= self.budget_threshold:
                self._budget_guard_tripped = True
            return {
                "inserted_count": len(rows),
                "total_rows": len(self._rows),
                "budget_guard_tripped": self._budget_guard_tripped,
            }

    def reset(self) -> None:
        with self._lock:
            self._rows.clear()
            self._budget_guard_tripped = False

    def snapshot(self, include_rows: bool) -> dict[str, Any]:
        with self._lock:
            data: dict[str, Any] = {
                "total_rows": len(self._rows),
                "budget_threshold": self.budget_threshold,
                "budget_guard_tripped": self._budget_guard_tripped,
            }
            if include_rows:
                data["rows"] = [dict(row) for row in self._rows]
            return data

    def _count_request(self) -> None:
        with self._lock:
            self._request_count += 1

    def _count_write(self) -> None:
        with self._lock:
            self._write_request_count += 1

    @property
    def rows(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(row) for row in self._rows]

    @property
    def total_rows(self) -> int:
        with self._lock:
            return len(self._rows)

    @property
    def budget_guard_tripped(self) -> bool:
        with self._lock:
            return self._budget_guard_tripped

    @property
    def request_count(self) -> int:
        with self._lock:
            return self._request_count

    @property
    def write_request_count(self) -> int:
        with self._lock:
            return self._write_request_count
