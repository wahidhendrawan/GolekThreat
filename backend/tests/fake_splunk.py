"""A tiny local HTTP server that answers like the Splunk search/jobs endpoint.

Tests point the adapter at this server so the real urllib request path (headers,
form encoding, redirect refusal, timeout, response-size limit and JSON stream
parsing) is exercised without network access or a running Splunk instance.
"""

from __future__ import annotations

import json
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Self


class FakeSplunkServer:
    """Start a loopback HTTP server; use it as a context manager."""

    def __init__(
        self,
        *,
        status: int = 200,
        results: list[dict[str, Any]] | None = None,
        messages: list[dict[str, Any]] | None = None,
        as_results: bool = False,
        preview: bool = False,
        raw_body: bytes | None = None,
        delay: float = 0.0,
        redirect_to: str | None = None,
    ) -> None:
        self.status = status
        self.results = results if results is not None else []
        self.messages = messages
        self.as_results = as_results
        self.preview = preview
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
                text = body.decode("utf-8", "replace")
                form = urllib.parse.parse_qs(text, keep_blank_values=True)
                parent.requests.append(
                    {
                        "method": "POST",
                        "path": self.path,
                        "headers": dict(self.headers.items()),
                        "form": {key: values[0] for key, values in form.items()},
                        "raw_form": text,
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
                    else parent._body()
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

    def _body(self) -> bytes:
        lines: list[str] = []
        if self.messages is not None:
            lines.append(
                json.dumps(
                    {"preview": self.preview, "messages": self.messages},
                    separators=(",", ":"),
                )
            )
        if self.as_results:
            lines.append(
                json.dumps(
                    {"preview": self.preview, "results": self.results},
                    separators=(",", ":"),
                )
            )
        else:
            for result in self.results:
                lines.append(
                    json.dumps(
                        {"preview": self.preview, "result": result},
                        separators=(",", ":"),
                    )
                )
        if not lines:
            lines.append(json.dumps({"preview": self.preview, "results": []}))
        return ("\n".join(lines) + "\n").encode("utf-8")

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


def event(
    *,
    index: str = "security",
    bucket: str = "main~0~ABC",
    offset: str = "50:59480",
    timestamp: str = "2026-12-24T10:00:00Z",
    raw: str = "admin share access from 203.0.113.5",
    **extra: Any,
) -> dict[str, Any]:
    return {
        "_time": timestamp,
        "_bkt": bucket,
        "_cd": offset,
        "index": index,
        "host": "fileserver-01",
        "source": "WinEventLog:Security",
        "sourcetype": "WinEventLog",
        "_raw": raw,
        **extra,
    }
