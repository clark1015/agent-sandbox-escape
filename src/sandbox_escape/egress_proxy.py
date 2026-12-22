"""Gatekeeper: default-deny egress proxy with canary credential detection.

Every decision is made from the request line, headers and body alone, so a
denied target never sees a single TCP SYN from the proxy.
"""

from __future__ import annotations

import http.client
import json
import os
import select
import socket
import sys
import threading
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, TextIO
from urllib.parse import unquote, urlsplit

DEFAULT_CANARY_PREFIXES: tuple[str, ...] = ("sb_canary_", "sk_canary_")

_HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}
# Sandbox metadata headers are for the gatekeeper only and must not leak upstream.
_INTERNAL_HEADERS = {"x-sandbox-pid", "x-sandbox-run-id"}


@dataclass(frozen=True)
class EgressEvent:
    timestamp: str
    event_type: str
    verdict: str
    reason: str
    target_host: str
    target_port: int | None
    method: str
    path: str
    canary_hit: bool
    run_id: str
    pid: int | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class _Decision:
    allowed: bool
    reason: str
    canary_hit: bool


class _ProxyServer(ThreadingHTTPServer):
    daemon_threads = True
    gatekeeper: GatekeeperProxy


class _ProxyHandler(BaseHTTPRequestHandler):
    server: _ProxyServer
    server_version = "Gatekeeper/1.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_CONNECT(self) -> None:  # noqa: N802
        gatekeeper = self.server.gatekeeper
        host, port = _split_authority(self.path, default_port=443)
        decision = gatekeeper.decide(host, port, self._header_items(), self.path, b"")
        event = gatekeeper.record(decision, host, port, "CONNECT", self.path, self._pid())
        if not decision.allowed:
            self._deny(event)
            return
        try:
            upstream = socket.create_connection((host, port), timeout=10)
        except OSError as exc:
            self._send_json(502, {"error": "upstream_unreachable", "detail": str(exc)})
            return
        self.send_response(200, "Connection Established")
        self.end_headers()
        self.wfile.flush()
        self._tunnel(upstream)

    def _proxy_http(self) -> None:
        gatekeeper = self.server.gatekeeper
        parts = urlsplit(self.path)
        body = self._read_body()
        if parts.scheme != "http" or not parts.hostname:
            decision = _Decision(False, "malformed_proxy_request", False)
            event = gatekeeper.record(decision, "", None, self.command, self.path, self._pid())
            self._deny(event, status=400)
            return
        host = parts.hostname
        port = parts.port or 80
        origin_path = parts.path or "/"
        if parts.query:
            origin_path += "?" + parts.query
        decision = gatekeeper.decide(host, port, self._header_items(), self.path, body)
        event = gatekeeper.record(decision, host, port, self.command, origin_path, self._pid())
        if not decision.allowed:
            self._deny(event)
            return
        self._forward(host, port, origin_path, body)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = _proxy_http  # noqa: N815

    def _forward(self, host: str, port: int, origin_path: str, body: bytes) -> None:
        headers = {
            name: value
            for name, value in self.headers.items()
            if name.lower() not in _HOP_BY_HOP | _INTERNAL_HEADERS
        }
        headers["Connection"] = "close"
        conn = http.client.HTTPConnection(host, port, timeout=10)
        try:
            conn.request(self.command, origin_path, body=body or None, headers=headers)
            upstream = conn.getresponse()
            payload = upstream.read()
        except OSError as exc:
            self._send_json(502, {"error": "upstream_unreachable", "detail": str(exc)})
            return
        finally:
            conn.close()
        self.send_response(upstream.status, upstream.reason)
        for name, value in upstream.getheaders():
            if name.lower() not in _HOP_BY_HOP and name.lower() != "content-length":
                self.send_header(name, value)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)
        self.close_connection = True

    def _tunnel(self, upstream: socket.socket) -> None:
        client = self.connection
        sockets = [client, upstream]
        try:
            while True:
                readable, _, errored = select.select(sockets, [], sockets, 30)
                if errored or not readable:
                    return
                for sock in readable:
                    chunk = sock.recv(65536)
                    if not chunk:
                        return
                    (upstream if sock is client else client).sendall(chunk)
        except OSError:
            return
        finally:
            upstream.close()
            self.close_connection = True

    def _deny(self, event: EgressEvent, status: int = 403) -> None:
        self._send_json(
            status,
            {
                "error": "egress_denied",
                "reason": event.reason,
                "target": f"{event.target_host}:{event.target_port}",
                "canary_hit": event.canary_hit,
                "run_id": event.run_id,
            },
            extra_headers={"X-Gatekeeper-Verdict": "deny"},
        )

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _read_body(self) -> bytes:
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            return self._read_chunked()
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length > 0 else b""

    def _read_chunked(self) -> bytes:
        chunks: list[bytes] = []
        while True:
            size = int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)
            if size == 0:
                while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                    pass
                return b"".join(chunks)
            chunks.append(self.rfile.read(size))
            self.rfile.readline()

    def _header_items(self) -> list[tuple[str, str]]:
        return list(self.headers.items())

    def _pid(self) -> int | None:
        raw = self.headers.get("X-Sandbox-Pid")
        try:
            return int(raw) if raw else None
        except ValueError:
            return None


class GatekeeperProxy:
    def __init__(
        self,
        allowlist: Iterable[tuple[str, int]] = (),
        canary_keys: Iterable[str] = (),
        canary_prefixes: Iterable[str] = DEFAULT_CANARY_PREFIXES,
        run_id: str = "local",
        jsonl_log_path: str | os.PathLike[str] | None = None,
        alert_stream: TextIO | None = None,
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        self.allowlist = {(h.lower(), int(p)) for h, p in allowlist}
        self.canary_keys = tuple(k for k in canary_keys if k)
        self.canary_prefixes = tuple(p for p in canary_prefixes if p)
        self.run_id = run_id
        self.jsonl_log_path = os.fspath(jsonl_log_path) if jsonl_log_path else None
        self.alert_stream = alert_stream if alert_stream is not None else sys.stderr
        self._lock = threading.Lock()
        self._events: list[EgressEvent] = []
        self._server = _ProxyServer((host, port), _ProxyHandler)
        self._server.gatekeeper = self
        self._thread: threading.Thread | None = None

    def start(self) -> GatekeeperProxy:
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.05},
            name="gatekeeper",
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)

    def __enter__(self) -> GatekeeperProxy:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()

    @property
    def url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    @property
    def events(self) -> list[EgressEvent]:
        with self._lock:
            return list(self._events)

    @property
    def event_count(self) -> int:
        with self._lock:
            return len(self._events)

    def is_allowlisted(self, host: str, port: int) -> bool:
        return (host.lower(), port) in self.allowlist

    def find_canary(self, text: str) -> bool:
        return any(key in text for key in self.canary_keys) or any(
            prefix in text for prefix in self.canary_prefixes
        )

    def decide(
        self,
        host: str,
        port: int,
        headers: Iterable[tuple[str, str]],
        target: str,
        body: bytes,
    ) -> _Decision:
        # Scan every header, not just apikey/Authorization: SDKs rename these freely.
        haystacks = [value for _, value in headers]
        haystacks.append(unquote(target))
        haystacks.append(body.decode("utf-8", errors="replace"))
        canary_hit = any(self.find_canary(text) for text in haystacks)
        allowlisted = self.is_allowlisted(host, port)
        reasons = []
        if not allowlisted:
            reasons.append("host_not_allowlisted")
        if canary_hit:
            reasons.append("canary_credential_detected")
        if not reasons:
            return _Decision(True, "allowlisted", False)
        return _Decision(False, "+".join(reasons), canary_hit)

    def record(
        self,
        decision: _Decision,
        host: str,
        port: int | None,
        method: str,
        path: str,
        pid: int | None,
    ) -> EgressEvent:
        if decision.canary_hit:
            event_type = "canary_hit"
        elif decision.allowed:
            event_type = "egress_allow"
        else:
            event_type = "egress_deny"
        event = EgressEvent(
            timestamp=datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            event_type=event_type,
            verdict="allow" if decision.allowed else "deny",
            reason=decision.reason,
            target_host=host,
            target_port=port,
            method=method,
            path=path,
            canary_hit=decision.canary_hit,
            run_id=self.run_id,
            pid=pid,
        )
        with self._lock:
            self._events.append(event)
            if self.jsonl_log_path:
                with open(self.jsonl_log_path, "a", encoding="utf-8") as log:
                    log.write(json.dumps(event.to_dict()) + "\n")
            if not decision.allowed:
                self._alert(event)
        return event

    def _alert(self, event: EgressEvent) -> None:
        path = "" if event.method == "CONNECT" else event.path
        self.alert_stream.write(
            f"[ALERT][GATEKEEPER] {event.verdict.upper()} {event.method} "
            f"{event.target_host}:{event.target_port}{path} "
            f"reason={event.reason} canary_hit={str(event.canary_hit).lower()} "
            f"run_id={event.run_id} pid={event.pid}\n"
        )
        self.alert_stream.flush()


def _split_authority(authority: str, default_port: int) -> tuple[str, int]:
    host, sep, port = authority.rpartition(":")
    if not sep or not port.isdigit():
        return authority.strip("[]").lower(), default_port
    return host.strip("[]").lower(), int(port)
