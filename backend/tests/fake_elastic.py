"""A tiny local HTTP server that answers like Elasticsearch ``_search``.

Tests point the adapter at this server so the real urllib request path (headers,
redirect refusal, timeout, response-size limit and JSON parsing) is exercised
without network access or a running Elasticsearch cluster.
"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Self


class FakeElasticServer:
    """Start a loopback HTTP server; use it as a context manager."""

    def __init__(
        self,
        *,
        status: int = 200,
        response: dict[str, Any] | None = None,
        raw_body: bytes | None = None,
        delay: float = 0.0,
        redirect_to: str | None = None,
    ) -> None:
        self.status = status
        self.response = response if response is not None else search_response([])
        self.raw_body = raw_body
        self.delay = delay
        self.redirect_to = redirect_to
        self.requests: list[dict[str, Any]] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port = 0

    def __enter__(self) -> Self:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or 0)
                body = self.rfile.read(length) if length else b""
                try:
                    parsed = json.loads(body) if body else None
                except json.JSONDecodeError:
                    parsed = None
                parent.requests.append(
                    {
                        "method": "POST",
                        "path": self.path,
                        "headers": dict(self.headers.items()),
                        "body": parsed,
                    }
                )
                if parent.delay:
                    time.sleep(parent.delay)
                if parent.redirect_to:
                    self.send_response(302)
                    self.send_header("Location", parent.redirect_to)
                    self.end_headers()
                    return
                payload = (
                    parent.raw_body
                    if parent.raw_body is not None
                    else json.dumps(parent.response).encode("utf-8")
                )
                try:
                    self.send_response(parent.status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def log_message(self, format: str, *args: Any) -> None:
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.02},
            daemon=True,
        )
        self._thread.start()
        return self

    def __exit__(self, *exc_info: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def host_entry(self) -> str:
        return f"127.0.0.1:{self.port}"


def hit(
    *,
    index: str = "logs-security",
    doc_id: str = "doc-1",
    source: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "_index": index,
        "_id": doc_id,
        "_score": 1.0,
        "_source": source
        if source is not None
        else {
            "@timestamp": "2026-12-24T10:00:00Z",
            "event": {"category": "network"},
            "message": "admin share access from 203.0.113.5",
        },
    }


def search_response(
    hits: list[dict[str, Any]],
    *,
    total: int | None = None,
    took: int = 3,
    timed_out: bool = False,
) -> dict[str, Any]:
    return {
        "took": took,
        "timed_out": timed_out,
        "hits": {
            "total": {
                "value": len(hits) if total is None else total,
                "relation": "eq",
            },
            "hits": hits,
        },
    }
