"""Second SIEM query adapter: bounded, allowlisted Splunk searches.

The endpoint never comes from a request. It is configured once through
``GOLEK_SPLUNK_URL`` and must match ``GOLEK_SPLUNK_ALLOWED_HOSTS`` (an exact
``host`` or ``host:port`` entry), so an analyst cannot point GolekThreat at an
arbitrary internal service. Redirects and environment proxies are refused, and
every search is bounded by a timeout, a maximum result count, a maximum query
length and a maximum response size.

Only the standard library is used, so the hash-pinned image needs no new
dependency. Queries are submitted as form data to
``<base>/services/search/jobs`` using ``exec_mode=oneshot`` and
``output_mode=json``, which streams one JSON document per result. A read-only
Splunk token is strongly recommended; SPL commands that write data, send
messages, execute scripts, call REST endpoints or query databases are refused
before any request is made.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import math
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

# Playbook queries with one of these platform labels are run by the adapter.
SPLUNK_PLATFORMS = frozenset({"splunk", "spl"})
DEFAULT_PORTS = {"http": 80, "https": 443}
SEARCH_PATH = "/services/search/jobs"
MAX_URL_LENGTH = 2048
MAX_ERROR_CHARS = 400
MAX_HITS_TOTAL = 1_000_000
TRUNCATION_MARKER = "... [truncated]"

# SPL commands with side effects or server-side reach beyond the search index.
# A read-only token is still the primary control; this list stops an analyst from
# turning a hunt schedule into a write, script, mail or REST call.
DANGEROUS_SPL_COMMANDS = frozenset(
    {
        "archive",
        "collect",
        "copy",
        "crawl",
        "dbxquery",
        "delete",
        "dump",
        "inputcsv",
        "loadjob",
        "localop",
        "map",
        "mcollect",
        "meventcollect",
        "move",
        "outputcsv",
        "outputlookup",
        "rest",
        "runshellscript",
        "script",
        "sendalert",
        "sendemail",
        "summary",
        "tscollect",
    }
)


class SplunkError(Exception):
    """Base class for Splunk adapter failures."""


class SplunkConfigError(SplunkError):
    """The adapter is not configured safely (bad URL, allowlist, token, limits...)."""


class SplunkQueryError(SplunkError):
    """A search string is empty, too long or uses a refused SPL command."""


class SplunkRequestError(SplunkError):
    """A request could not be sent or answered safely."""


@dataclass(frozen=True)
class SplunkHit:
    index: str
    id: str
    source: dict[str, Any]
    timestamp: Any = None

    @property
    def reference(self) -> str:
        index = urllib.parse.quote(self.index, safe="._-~")
        event_id = urllib.parse.quote(self.id, safe="._:-~")
        return f"splunk://{index}/{event_id}"


@dataclass(frozen=True)
class SplunkSearchResult:
    total: int
    took_ms: int | None
    hits: tuple[SplunkHit, ...]


@dataclass(frozen=True)
class SplunkConfig:
    url: str | None
    allowed_hosts: tuple[str, ...]
    token: str | None
    timeout_seconds: float
    max_results: int
    max_response_bytes: int
    max_queries_per_run: int
    max_query_chars: int

    @classmethod
    def from_settings(cls, settings: Any) -> SplunkConfig:
        return cls(
            url=(settings.golek_splunk_url or "").strip() or None,
            allowed_hosts=tuple(settings.splunk_allowed_host_list),
            token=(settings.golek_splunk_token or "").strip() or None,
            timeout_seconds=settings.golek_splunk_timeout_seconds,
            max_results=settings.golek_splunk_max_results,
            max_response_bytes=settings.golek_splunk_max_response_bytes,
            max_queries_per_run=settings.golek_splunk_max_queries_per_run,
            max_query_chars=settings.golek_splunk_max_query_chars,
        )


def _split_pipes(query: str) -> list[str]:
    """Split an SPL string on pipe characters outside quoted strings."""
    segments: list[str] = []
    current: list[str] = []
    quote: str | None = None
    index = 0
    while index < len(query):
        char = query[index]
        if quote is not None:
            current.append(char)
            if char == "\\" and index + 1 < len(query):
                current.append(query[index + 1])
                index += 2
                continue
            if char == quote:
                quote = None
        elif char in ("'", '"'):
            quote = char
            current.append(char)
        elif char == "|":
            segments.append("".join(current))
            current = []
        else:
            current.append(char)
        index += 1
    segments.append("".join(current))
    return segments


def _command_name(segment: str) -> str:
    words = segment.strip().split(None, 1)
    return words[0].lower() if words else ""


def validate_spl_query(query: str, max_chars: int) -> str:
    """Validate an SPL query and return it stripped, without sending anything."""
    if not isinstance(query, str) or not query.strip():
        raise SplunkQueryError("Splunk query must not be empty")
    if len(query) > max_chars:
        raise SplunkQueryError(
            f"Splunk query is longer than {max_chars} characters"
        )
    if "\x00" in query:
        raise SplunkQueryError("Splunk query must not contain NUL bytes")
    if any(ord(char) < 32 and char not in "\n\t" for char in query):
        raise SplunkQueryError("Splunk query must not contain control characters")
    for segment in _split_pipes(query):
        command = _command_name(segment)
        if command in DANGEROUS_SPL_COMMANDS:
            raise SplunkQueryError(
                f"SPL command {command!r} is not allowed by the read-only Splunk adapter"
            )
    return query.strip()


def normalize_spl_query(query: str) -> str:
    """Make an SPL query explicit for the search/jobs ``search`` parameter."""
    text = query.strip()
    if text.startswith("|"):
        return text
    lowered = text.lower()
    if lowered == "search" or lowered.startswith(("search ", "search\t", "search\n")):
        return text
    return f"search {text}"


def _parse_port(text: str, *, source: str) -> int:
    if not text.isdigit():
        raise SplunkConfigError(f"Invalid port in {source}: {text!r}")
    port = int(text)
    if port < 1 or port > 65535:
        raise SplunkConfigError(f"Port in {source} must be between 1 and 65535")
    return port


def _parse_allowed_hosts(entries: tuple[str, ...]) -> tuple[tuple[str, int | None], ...]:
    parsed: list[tuple[str, int | None]] = []
    for entry in entries:
        raw = entry.strip()
        if not raw:
            continue
        if any(char.isspace() or char in "/@?#" for char in raw):
            raise SplunkConfigError(f"Invalid allowlist entry: {entry!r}")
        host: str
        port: int | None = None
        if raw.startswith("["):
            host, separator, rest = raw[1:].partition("]")
            if not separator or not host:
                raise SplunkConfigError(f"Invalid allowlist entry: {entry!r}")
            if rest:
                if not rest.startswith(":") or not rest[1:]:
                    raise SplunkConfigError(f"Invalid allowlist entry: {entry!r}")
                port = _parse_port(rest[1:], source="GOLEK_SPLUNK_ALLOWED_HOSTS")
        elif raw.count(":") == 1:
            host, _, port_text = raw.partition(":")
            if not host or not port_text:
                raise SplunkConfigError(f"Invalid allowlist entry: {entry!r}")
            port = _parse_port(port_text, source="GOLEK_SPLUNK_ALLOWED_HOSTS")
        elif ":" in raw:
            raise SplunkConfigError(
                f"Invalid allowlist entry {entry!r}: wrap IPv6 addresses in [brackets]"
            )
        else:
            host = raw
        parsed.append((host.lower(), port))
    return tuple(parsed)


def _normalize_base_url(url: str) -> tuple[str, str, str, int, str]:
    """Validate and normalize GOLEK_SPLUNK_URL; return the parts used for checks."""
    if any(char.isspace() or ord(char) < 32 for char in url):
        raise SplunkConfigError("GOLEK_SPLUNK_URL must not contain whitespace")
    if len(url) > MAX_URL_LENGTH:
        raise SplunkConfigError(f"GOLEK_SPLUNK_URL is longer than {MAX_URL_LENGTH} characters")
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise SplunkConfigError(f"GOLEK_SPLUNK_URL is not a valid URL: {exc}") from None
    scheme = parsed.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        raise SplunkConfigError("GOLEK_SPLUNK_URL must use http:// or https://")
    if parsed.username is not None or parsed.password is not None:
        raise SplunkConfigError(
            "GOLEK_SPLUNK_URL must not embed credentials; use GOLEK_SPLUNK_TOKEN"
        )
    if parsed.query or parsed.fragment:
        raise SplunkConfigError("GOLEK_SPLUNK_URL must not contain a query string or fragment")
    try:
        hostname = (parsed.hostname or "").lower()
    except ValueError as exc:
        raise SplunkConfigError(f"GOLEK_SPLUNK_URL has an invalid hostname: {exc}") from None
    if not hostname:
        raise SplunkConfigError("GOLEK_SPLUNK_URL must include a hostname")
    try:
        port = parsed.port or DEFAULT_PORTS[scheme]
    except ValueError as exc:
        raise SplunkConfigError(f"GOLEK_SPLUNK_URL has an invalid port: {exc}") from None
    path = parsed.path.rstrip("/")
    # Check the decoded form too so "%2e%2e" cannot smuggle a dot segment.
    if ".." in path.split("/") or ".." in urllib.parse.unquote(path).split("/"):
        raise SplunkConfigError("GOLEK_SPLUNK_URL path must not contain '..'")
    host_for_url = f"[{hostname}]" if ":" in hostname else hostname
    default_port = DEFAULT_PORTS[scheme]
    netloc = host_for_url if port == default_port else f"{host_for_url}:{port}"
    normalized = urllib.parse.urlunsplit((scheme, netloc, path, "", ""))
    return normalized, scheme, hostname, port, path


def _host_is_allowed(
    scheme: str,
    hostname: str,
    port: int,
    allowed: tuple[tuple[str, int | None], ...],
) -> bool:
    for host, allowed_port in allowed:
        if host != hostname:
            continue
        if allowed_port is None:
            if port == DEFAULT_PORTS[scheme]:
                return True
        elif allowed_port == port:
            return True
    return False


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so an allowed host cannot forward to another endpoint."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise SplunkRequestError(
            f"Splunk redirect (HTTP {code}) refused; the endpoint must answer directly"
        )


class SplunkAdapter:
    """A configured Splunk search connection with hard safety limits."""

    def __init__(self, config: SplunkConfig) -> None:
        if not config.url:
            raise SplunkConfigError("GOLEK_SPLUNK_URL is not set")
        normalized, scheme, hostname, port, path = _normalize_base_url(config.url)
        allowed = _parse_allowed_hosts(config.allowed_hosts)
        if not allowed:
            raise SplunkConfigError(
                "GOLEK_SPLUNK_ALLOWED_HOSTS is empty; list the exact host[:port] to allow"
            )
        if not _host_is_allowed(scheme, hostname, port, allowed):
            raise SplunkConfigError(
                f"GOLEK_SPLUNK_URL host {hostname}:{port} is not in GOLEK_SPLUNK_ALLOWED_HOSTS"
            )
        if not config.token:
            raise SplunkConfigError(
                "GOLEK_SPLUNK_TOKEN is not set; Splunk searches need an authentication token"
            )
        if any(char in config.token for char in "\r\n\x00"):
            raise SplunkConfigError("GOLEK_SPLUNK_TOKEN must be a single-line value")
        if any(ord(char) < 32 or ord(char) > 126 for char in config.token):
            raise SplunkConfigError(
                "GOLEK_SPLUNK_TOKEN must contain only printable ASCII characters"
            )
        if not (0 < config.timeout_seconds <= 30):
            raise SplunkConfigError("GOLEK_SPLUNK_TIMEOUT_SECONDS must be between 0 and 30")
        if not (1 <= config.max_results <= 1000):
            raise SplunkConfigError("GOLEK_SPLUNK_MAX_RESULTS must be between 1 and 1000")
        if not (1024 <= config.max_response_bytes <= 20_000_000):
            raise SplunkConfigError(
                "GOLEK_SPLUNK_MAX_RESPONSE_BYTES must be between 1024 and 20000000"
            )
        if not (1 <= config.max_queries_per_run <= 50):
            raise SplunkConfigError("GOLEK_SPLUNK_MAX_QUERIES_PER_RUN must be between 1 and 50")
        if not (1 <= config.max_query_chars <= 50_000):
            raise SplunkConfigError("GOLEK_SPLUNK_MAX_QUERY_CHARS must be between 1 and 50000")

        self.config = config
        self.endpoint = normalized
        self.path_prefix = path
        parts = urllib.parse.urlsplit(normalized)
        self._base_url = urllib.parse.urlunsplit((parts.scheme, parts.netloc, "", "", ""))
        self._search_url = f"{self._base_url}{self.path_prefix}{SEARCH_PATH}"
        self._opener = urllib.request.build_opener(
            # Direct connections only: an environment proxy must not see queries or
            # route them past the allowlist.
            urllib.request.ProxyHandler({}),
            _NoRedirects(),
            urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        )

    def validate_query(self, query: str) -> str:
        """Validate an SPL query without sending it; returns the stripped query."""
        return validate_spl_query(query, self.config.max_query_chars)

    def search(
        self,
        query: str,
        *,
        lookback_hours: int = 24,
        size: int | None = None,
    ) -> SplunkSearchResult:
        validated = self.validate_query(query)
        if lookback_hours < 1 or lookback_hours > 720:
            raise SplunkQueryError("lookback_hours must be between 1 and 720")
        if size is not None and size < 1:
            raise SplunkQueryError("size must be at least 1")
        requested = self.config.max_results if size is None else size
        effective_size = max(1, min(requested, self.config.max_results))
        form = {
            "search": normalize_spl_query(validated),
            "exec_mode": "oneshot",
            "output_mode": "json",
            "earliest_time": f"-{lookback_hours}h",
            "latest_time": "now",
            "max_count": str(effective_size),
            "max_time": str(max(1, math.ceil(self.config.timeout_seconds))),
        }
        raw = self._post(self._search_url, form)
        return self._parse_response(raw, size=effective_size)

    def _headers(self) -> dict[str, str]:
        return {
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": "GolekThreat/0.1 SplunkAdapter",
            "Authorization": f"Bearer {self.config.token}",
        }

    def _sanitize(self, message: object) -> str:
        text = str(message)
        token = self.config.token
        if token:
            text = text.replace(token, "[redacted]")
        flattened = " ".join(text.split())
        if len(flattened) > MAX_ERROR_CHARS:
            return flattened[: MAX_ERROR_CHARS - len(TRUNCATION_MARKER)].rstrip() + TRUNCATION_MARKER
        return flattened

    def _post(self, url: str, form: dict[str, str]) -> bytes:
        payload = urllib.parse.urlencode(form).encode("utf-8")
        request = urllib.request.Request(
            url,
            data=payload,
            headers=self._headers(),
            method="POST",
        )
        deadline = time.monotonic() + self.config.timeout_seconds
        try:
            with self._opener.open(request, timeout=self.config.timeout_seconds) as response:
                return self._read_limited(
                    response, self.config.max_response_bytes, deadline=deadline
                )
        except SplunkError:
            raise
        except urllib.error.HTTPError as exc:
            raise SplunkRequestError(self._http_error(exc)) from None
        except TimeoutError:
            raise SplunkRequestError(
                f"Splunk request timed out after {self.config.timeout_seconds:g}s"
            ) from None
        except urllib.error.URLError as exc:
            reason = exc.reason
            if isinstance(reason, (TimeoutError, socket.timeout)):
                raise SplunkRequestError(
                    f"Splunk request timed out after {self.config.timeout_seconds:g}s"
                ) from None
            raise SplunkRequestError(self._sanitize(f"Splunk request failed: {reason}"))
        except (OSError, http.client.HTTPException) as exc:
            raise SplunkRequestError(
                self._sanitize(f"Splunk request failed: {type(exc).__name__}: {exc}")
            ) from None

    @staticmethod
    def _read_limited(response: Any, max_bytes: int, *, deadline: float | None = None) -> bytes:
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            if deadline is not None and time.monotonic() > deadline:
                raise SplunkRequestError("Splunk request exceeded the total timeout")
            chunk = response.read(min(65_536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        if deadline is not None and time.monotonic() > deadline:
            raise SplunkRequestError("Splunk request exceeded the total timeout")
        data = b"".join(chunks)
        if len(data) > max_bytes:
            raise SplunkRequestError(f"Splunk response exceeded the {max_bytes}-byte limit")
        return data

    def _http_error(self, exc: urllib.error.HTTPError) -> str:
        detail = ""
        try:
            raw = exc.read(4096)
            decoded = raw.decode("utf-8", "replace")
            try:
                payload = json.loads(decoded)
            except json.JSONDecodeError:
                detail = decoded.strip()
            else:
                detail = self._message_detail(payload)
        except (OSError, ValueError, TypeError):
            # Error bodies are untrusted; never fail while reporting a failure.
            detail = ""
        message = f"Splunk returned HTTP {exc.code}"
        if detail:
            message += f": {self._sanitize(detail)}"
        return self._sanitize(message)

    @staticmethod
    def _message_detail(payload: Any) -> str:
        if not isinstance(payload, dict):
            return ""
        messages = payload.get("messages")
        if isinstance(messages, list):
            parts: list[str] = []
            for message in messages[:5]:
                if isinstance(message, dict):
                    text = message.get("text") or message.get("type") or ""
                else:
                    text = message
                if text:
                    parts.append(str(text))
            if parts:
                return "; ".join(parts)
        error = payload.get("error")
        if isinstance(error, dict):
            return str(error.get("reason") or error.get("type") or "")
        if isinstance(error, str):
            return error
        message = payload.get("message")
        return str(message) if message else ""

    def _parse_response(self, raw: bytes, *, size: int) -> SplunkSearchResult:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise SplunkRequestError("Splunk returned a response that is not UTF-8 JSON") from None
        if not text.strip():
            # A search with no matches can return an empty stream.
            return SplunkSearchResult(total=0, took_ms=None, hits=())
        documents = self._json_documents(text)
        events: list[dict[str, Any]] = []
        saw_preview = False
        saw_final = False
        for document in documents:
            if not isinstance(document, dict):
                raise SplunkRequestError("Splunk returned an unexpected JSON document")
            preview = document.get("preview")
            if isinstance(preview, bool):
                if preview:
                    saw_preview = True
                else:
                    saw_final = True
            messages = document.get("messages")
            if messages is not None:
                self._raise_on_error_messages(messages)
            if preview is True:
                continue
            if "result" in document:
                result = document["result"]
                if isinstance(result, dict):
                    events.append(result)
                elif result is not None:
                    raise SplunkRequestError("Splunk result is not an object")
            if "results" in document:
                results = document["results"]
                if isinstance(results, list):
                    for item in results:
                        if isinstance(item, dict):
                            events.append(item)
                        elif item is not None:
                            raise SplunkRequestError("Splunk results contain a non-object item")
                elif results is not None:
                    raise SplunkRequestError("Splunk results is not a list")
        if saw_preview and not saw_final:
            raise SplunkRequestError(
                "Splunk returned only preview results; the search did not finish"
            )
        total = len(events)
        if total > MAX_HITS_TOTAL:
            raise SplunkRequestError("Splunk returned an out-of-range number of results")
        hits: list[SplunkHit] = []
        for event in events[:size]:
            index = event.get("index")
            if not isinstance(index, str) or not index.strip():
                index = "splunk"
            timestamp = event.get("_time")
            hits.append(
                SplunkHit(
                    index=index,
                    id=self._event_id(event),
                    source=event,
                    timestamp=timestamp if isinstance(timestamp, str) else None,
                )
            )
        return SplunkSearchResult(total=total, took_ms=None, hits=tuple(hits))

    def _raise_on_error_messages(self, messages: Any) -> None:
        if not isinstance(messages, list):
            raise SplunkRequestError("Splunk messages is not a list")
        for message in messages:
            if not isinstance(message, dict):
                continue
            kind = str(message.get("type") or "").upper()
            if kind in {"ERROR", "FATAL"}:
                text = str(message.get("text") or kind)
                raise SplunkRequestError(self._sanitize(f"Splunk search failed: {text}"))

    @staticmethod
    def _json_documents(text: str) -> list[Any]:
        stripped = text.strip()
        try:
            whole = json.loads(stripped)
        except json.JSONDecodeError:
            documents: list[Any] = []
            for line in stripped.splitlines():
                raw_line = line.strip()
                if not raw_line:
                    continue
                try:
                    documents.append(json.loads(raw_line))
                except json.JSONDecodeError:
                    raise SplunkRequestError(
                        "Splunk returned a response that is not JSON"
                    ) from None
            return documents
        if isinstance(whole, list):
            raise SplunkRequestError("Splunk returned an unexpected JSON document")
        return [whole]

    @staticmethod
    def _event_id(event: dict[str, Any]) -> str:
        bucket = event.get("_bkt")
        offset = event.get("_cd")
        if isinstance(bucket, str) and bucket.strip() and isinstance(offset, str) and offset.strip():
            return f"{bucket.strip()}:{offset.strip()}"
        serial = event.get("_serial")
        if isinstance(serial, (str, int)) and not isinstance(serial, bool) and str(serial):
            return f"serial:{serial}"
        canonical = json.dumps(
            event, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]


def build_splunk_adapter(settings: Any) -> SplunkAdapter | None:
    """Return a configured adapter, or None when no Splunk URL is set."""
    config = SplunkConfig.from_settings(settings)
    if config.url is None:
        return None
    return SplunkAdapter(config)


def splunk_integration_status(settings: Any) -> dict[str, Any]:
    """Describe the Splunk integration for GET /integrations/splunk.

    Never includes the token. A bad configuration is reported as an error string
    instead of failing the status request.
    """
    config = SplunkConfig.from_settings(settings)
    endpoint: str | None = None
    if config.url is not None:
        try:
            endpoint, *_rest = _normalize_base_url(config.url)
        except SplunkError:
            # Do not echo a malformed URL (it might embed credentials) in the status.
            endpoint = None
    status: dict[str, Any] = {
        "configured": config.url is not None,
        "endpoint": endpoint,
        "allowed_hosts": list(config.allowed_hosts),
        "timeout_seconds": config.timeout_seconds,
        "max_results": config.max_results,
        "max_queries_per_run": config.max_queries_per_run,
        "max_query_chars": config.max_query_chars,
        "max_response_bytes": config.max_response_bytes,
        "error": None,
    }
    if config.url is None:
        return status
    try:
        SplunkAdapter(config)
    except SplunkError as exc:
        status["error"] = str(exc)
    return status
