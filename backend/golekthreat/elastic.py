"""First SIEM query adapter: bounded, allowlisted Elasticsearch searches.

The endpoint never comes from a request. It is configured once through
``GOLEK_ELASTIC_URL`` and must match ``GOLEK_ELASTIC_ALLOWED_HOSTS`` (an exact
``host`` or ``host:port`` entry), so an analyst cannot point GolekThreat at an
arbitrary internal service. Redirects and environment proxies are refused, and
every query is bounded by a timeout, a maximum result size, a maximum query
length and a maximum response size.

Only the standard library is used, so the hash-pinned image needs no new
dependency. Queries are sent to ``<base>/<index>/_search`` as a POST body; the
index pattern comes from the schedule or configuration and is validated
against a strict character allowlist.
"""

from __future__ import annotations

import http.client
import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

# Playbook queries with one of these platform labels are run by the adapter.
ELASTIC_PLATFORMS = frozenset({"elastic", "elasticsearch", "es"})
DEFAULT_PORTS = {"http": 80, "https": 443}
INDEX_PATTERN = re.compile(r"^[A-Za-z0-9_.*][A-Za-z0-9_.*-]{0,254}$")
TIMESTAMP_FIELD_PATTERN = re.compile(r"^[A-Za-z0-9_@.-]{1,128}$")
MAX_URL_LENGTH = 2048
MAX_ERROR_CHARS = 400
MAX_HITS_TOTAL = 10_000_000_000


class ElasticError(Exception):
    """Base class for Elasticsearch adapter failures."""


class ElasticConfigError(ElasticError):
    """The adapter is not configured safely (bad URL, allowlist, limits...)."""


class ElasticQueryError(ElasticError):
    """A request could not be sent or answered safely."""


class ElasticRequestError(ElasticError):
    """The Elasticsearch endpoint failed or answered with an error."""


@dataclass(frozen=True)
class ElasticHit:
    index: str
    id: str
    source: dict[str, Any]
    timestamp: Any = None

    @property
    def reference(self) -> str:
        return f"elasticsearch://{self.index}/{self.id}"


@dataclass(frozen=True)
class ElasticSearchResult:
    index: str
    total: int
    took_ms: int | None
    hits: tuple[ElasticHit, ...]


@dataclass(frozen=True)
class ElasticConfig:
    url: str | None
    allowed_hosts: tuple[str, ...]
    api_key: str | None
    default_index: str
    timestamp_field: str
    timeout_seconds: float
    max_results: int
    max_response_bytes: int
    max_queries_per_run: int
    max_query_chars: int

    @classmethod
    def from_settings(cls, settings: Any) -> ElasticConfig:
        return cls(
            url=(settings.golek_elastic_url or "").strip() or None,
            allowed_hosts=tuple(settings.elastic_allowed_host_list),
            api_key=(settings.golek_elastic_api_key or "").strip() or None,
            default_index=(settings.golek_elastic_index or "*").strip() or "*",
            timestamp_field=(settings.golek_elastic_timestamp_field or "@timestamp").strip(),
            timeout_seconds=settings.golek_elastic_timeout_seconds,
            max_results=settings.golek_elastic_max_results,
            max_response_bytes=settings.golek_elastic_max_response_bytes,
            max_queries_per_run=settings.golek_elastic_max_queries_per_run,
            max_query_chars=settings.golek_elastic_max_query_chars,
        )


def validate_index_pattern(value: str) -> str:
    """Validate an index or index pattern used in the request path."""
    text = value.strip() if isinstance(value, str) else ""
    if not text or not INDEX_PATTERN.fullmatch(text) or ".." in text:
        raise ElasticQueryError(
            "Invalid index pattern: use letters, digits, '_', '.', '*' and '-' "
            "(no spaces, slashes or '..')"
        )
    return text


def _parse_port(text: str, *, source: str) -> int:
    if not text.isdigit():
        raise ElasticConfigError(f"Invalid port in {source}: {text!r}")
    port = int(text)
    if port < 1 or port > 65535:
        raise ElasticConfigError(f"Port in {source} must be between 1 and 65535")
    return port


def _parse_allowed_hosts(entries: tuple[str, ...]) -> tuple[tuple[str, int | None], ...]:
    parsed: list[tuple[str, int | None]] = []
    for entry in entries:
        raw = entry.strip()
        if not raw:
            continue
        if any(char.isspace() or char in "/@?#" for char in raw):
            raise ElasticConfigError(f"Invalid allowlist entry: {entry!r}")
        host: str
        port: int | None = None
        if raw.startswith("["):
            host, separator, rest = raw[1:].partition("]")
            if not separator or not host:
                raise ElasticConfigError(f"Invalid allowlist entry: {entry!r}")
            if rest:
                if not rest.startswith(":") or not rest[1:]:
                    raise ElasticConfigError(f"Invalid allowlist entry: {entry!r}")
                port = _parse_port(rest[1:], source="GOLEK_ELASTIC_ALLOWED_HOSTS")
        elif raw.count(":") == 1:
            host, _, port_text = raw.partition(":")
            if not host or not port_text:
                raise ElasticConfigError(f"Invalid allowlist entry: {entry!r}")
            port = _parse_port(port_text, source="GOLEK_ELASTIC_ALLOWED_HOSTS")
        elif ":" in raw:
            raise ElasticConfigError(
                f"Invalid allowlist entry {entry!r}: wrap IPv6 addresses in [brackets]"
            )
        else:
            host = raw
        parsed.append((host.lower(), port))
    return tuple(parsed)


def _normalize_base_url(url: str) -> tuple[str, str, str, int, str]:
    """Validate and normalize GOLEK_ELASTIC_URL; return the parts used for checks."""
    if any(char.isspace() or ord(char) < 32 for char in url):
        raise ElasticConfigError("GOLEK_ELASTIC_URL must not contain whitespace")
    if len(url) > MAX_URL_LENGTH:
        raise ElasticConfigError(f"GOLEK_ELASTIC_URL is longer than {MAX_URL_LENGTH} characters")
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise ElasticConfigError(f"GOLEK_ELASTIC_URL is not a valid URL: {exc}") from None
    scheme = parsed.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        raise ElasticConfigError("GOLEK_ELASTIC_URL must use http:// or https://")
    if parsed.username is not None or parsed.password is not None:
        raise ElasticConfigError(
            "GOLEK_ELASTIC_URL must not embed credentials; use GOLEK_ELASTIC_API_KEY"
        )
    if parsed.query or parsed.fragment:
        raise ElasticConfigError("GOLEK_ELASTIC_URL must not contain a query string or fragment")
    try:
        hostname = (parsed.hostname or "").lower()
    except ValueError as exc:
        raise ElasticConfigError(f"GOLEK_ELASTIC_URL has an invalid hostname: {exc}") from None
    if not hostname:
        raise ElasticConfigError("GOLEK_ELASTIC_URL must include a hostname")
    try:
        port = parsed.port or DEFAULT_PORTS[scheme]
    except ValueError as exc:
        raise ElasticConfigError(f"GOLEK_ELASTIC_URL has an invalid port: {exc}") from None
    path = parsed.path.rstrip("/")
    # Check the decoded form too so "%2e%2e" cannot smuggle a dot segment.
    if ".." in path.split("/") or ".." in urllib.parse.unquote(path).split("/"):
        raise ElasticConfigError("GOLEK_ELASTIC_URL path must not contain '..'")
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
        raise ElasticRequestError(
            f"Elasticsearch redirect (HTTP {code}) refused; the endpoint must answer directly"
        )


class ElasticAdapter:
    """A configured Elasticsearch connection with hard safety limits."""

    def __init__(self, config: ElasticConfig) -> None:
        if not config.url:
            raise ElasticConfigError("GOLEK_ELASTIC_URL is not set")
        normalized, scheme, hostname, port, path = _normalize_base_url(config.url)
        allowed = _parse_allowed_hosts(config.allowed_hosts)
        if not allowed:
            raise ElasticConfigError(
                "GOLEK_ELASTIC_ALLOWED_HOSTS is empty; list the exact host[:port] to allow"
            )
        if not _host_is_allowed(scheme, hostname, port, allowed):
            raise ElasticConfigError(
                f"GOLEK_ELASTIC_URL host {hostname}:{port} is not in GOLEK_ELASTIC_ALLOWED_HOSTS"
            )
        if config.default_index:
            try:
                validate_index_pattern(config.default_index)
            except ElasticQueryError as exc:
                raise ElasticConfigError(f"GOLEK_ELASTIC_INDEX is invalid: {exc}") from None
        if not TIMESTAMP_FIELD_PATTERN.fullmatch(config.timestamp_field or ""):
            raise ElasticConfigError(
                "GOLEK_ELASTIC_TIMESTAMP_FIELD must be a field name such as @timestamp"
            )
        if config.api_key and any(char in config.api_key for char in "\r\n\x00"):
            raise ElasticConfigError("GOLEK_ELASTIC_API_KEY must be a single-line value")
        if not (0 < config.timeout_seconds <= 30):
            raise ElasticConfigError("GOLEK_ELASTIC_TIMEOUT_SECONDS must be between 0 and 30")
        if not (1 <= config.max_results <= 1000):
            raise ElasticConfigError("GOLEK_ELASTIC_MAX_RESULTS must be between 1 and 1000")
        if not (1024 <= config.max_response_bytes <= 20_000_000):
            raise ElasticConfigError(
                "GOLEK_ELASTIC_MAX_RESPONSE_BYTES must be between 1024 and 20000000"
            )
        if not (1 <= config.max_queries_per_run <= 50):
            raise ElasticConfigError("GOLEK_ELASTIC_MAX_QUERIES_PER_RUN must be between 1 and 50")
        if not (1 <= config.max_query_chars <= 50_000):
            raise ElasticConfigError("GOLEK_ELASTIC_MAX_QUERY_CHARS must be between 1 and 50000")

        self.config = config
        self.endpoint = normalized
        self.index_path = path
        parts = urllib.parse.urlsplit(normalized)
        # The search path is base + configured path prefix + validated index pattern.
        self._base_url = urllib.parse.urlunsplit((parts.scheme, parts.netloc, "", "", ""))
        self._opener = urllib.request.build_opener(
            # Direct connections only: an environment proxy must not see queries or
            # route them past the allowlist.
            urllib.request.ProxyHandler({}),
            _NoRedirects(),
            urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        )

    def search(
        self,
        query: str,
        *,
        index: str | None = None,
        lookback_hours: int = 24,
        size: int | None = None,
    ) -> ElasticSearchResult:
        if not isinstance(query, str) or not query.strip():
            raise ElasticQueryError("Elasticsearch query must not be empty")
        if len(query) > self.config.max_query_chars:
            raise ElasticQueryError(
                f"Elasticsearch query is longer than {self.config.max_query_chars} characters"
            )
        if "\x00" in query:
            raise ElasticQueryError("Elasticsearch query must not contain NUL bytes")
        if lookback_hours < 1 or lookback_hours > 720:
            raise ElasticQueryError("lookback_hours must be between 1 and 720")
        if size is not None and size < 1:
            raise ElasticQueryError("size must be at least 1")
        requested = self.config.max_results if size is None else size
        effective_size = max(1, min(requested, self.config.max_results))
        pattern = validate_index_pattern(index or self.config.default_index)
        timestamp_field = self.config.timestamp_field
        body = {
            "size": effective_size,
            "track_total_hits": True,
            "sort": [{timestamp_field: {"order": "desc", "unmapped_type": "date"}}],
            "query": {
                "bool": {
                    "filter": [
                        {
                            "range": {
                                timestamp_field: {
                                    "gte": f"now-{lookback_hours}h",
                                    "lte": "now",
                                }
                            }
                        }
                    ],
                    "must": [{"query_string": {"query": query}}],
                }
            },
        }
        url = (
            f"{self._base_url}{self.index_path}/{urllib.parse.quote(pattern, safe='*.-_')}"
            "/_search?ignore_unavailable=true&allow_no_indices=true"
        )
        raw = self._post(url, body)
        return self._parse_response(raw, pattern=pattern, size=effective_size)

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "GolekThreat/0.1 ElasticsearchAdapter",
        }
        if self.config.api_key:
            headers["Authorization"] = f"ApiKey {self.config.api_key}"
        return headers

    def _post(self, url: str, body: dict[str, Any]) -> bytes:
        payload = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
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
        except ElasticError:
            raise
        except urllib.error.HTTPError as exc:
            raise ElasticRequestError(self._http_error(exc)) from None
        except TimeoutError:
            raise ElasticRequestError(
                f"Elasticsearch request timed out after {self.config.timeout_seconds:g}s"
            ) from None
        except urllib.error.URLError as exc:
            reason = exc.reason
            if isinstance(reason, (TimeoutError, socket.timeout)):
                raise ElasticRequestError(
                    f"Elasticsearch request timed out after {self.config.timeout_seconds:g}s"
                ) from None
            raise ElasticRequestError(self._clean_error(f"Elasticsearch request failed: {reason}"))
        except (OSError, http.client.HTTPException) as exc:
            raise ElasticRequestError(
                self._clean_error(f"Elasticsearch request failed: {type(exc).__name__}: {exc}")
            ) from None

    @staticmethod
    def _read_limited(response: Any, max_bytes: int, *, deadline: float | None = None) -> bytes:
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            if deadline is not None and time.monotonic() > deadline:
                raise ElasticRequestError("Elasticsearch request exceeded the total timeout")
            chunk = response.read(min(65_536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        if deadline is not None and time.monotonic() > deadline:
            raise ElasticRequestError("Elasticsearch request exceeded the total timeout")
        data = b"".join(chunks)
        if len(data) > max_bytes:
            raise ElasticRequestError(f"Elasticsearch response exceeded the {max_bytes}-byte limit")
        return data

    @staticmethod
    def _clean_error(message: str) -> str:
        flattened = " ".join(str(message).split())
        if len(flattened) > MAX_ERROR_CHARS:
            return flattened[: MAX_ERROR_CHARS - 3].rstrip() + "..."
        return flattened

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
                error = payload.get("error") if isinstance(payload, dict) else None
                if isinstance(error, dict):
                    detail = str(error.get("reason") or error.get("type") or "")
                elif isinstance(error, str):
                    detail = error
                elif isinstance(payload, dict):
                    detail = str(payload.get("message") or "")
        except (OSError, ValueError, TypeError):
            # Error bodies are untrusted; never fail while reporting a failure.
            detail = ""
        message = f"Elasticsearch returned HTTP {exc.code}"
        if detail:
            message += f": {self._clean_error(detail)}"
        return self._clean_error(message)

    def _parse_response(self, raw: bytes, *, pattern: str, size: int) -> ElasticSearchResult:
        try:
            document = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ElasticRequestError(
                "Elasticsearch returned a response that is not JSON"
            ) from None
        if not isinstance(document, dict):
            raise ElasticRequestError("Elasticsearch returned an unexpected JSON document")
        if document.get("timed_out") is True:
            raise ElasticRequestError(
                "Elasticsearch reported a server-side timeout; narrow the query or lookback"
            )
        hits_section = document.get("hits")
        if not isinstance(hits_section, dict):
            raise ElasticRequestError("Elasticsearch response has no hits object")
        raw_hits = hits_section.get("hits", [])
        if not isinstance(raw_hits, list):
            raise ElasticRequestError("Elasticsearch response hits.hits is not a list")
        total = self._parse_total(hits_section.get("total"), len(raw_hits))
        took = document.get("took")
        took_ms = took if isinstance(took, int) and not isinstance(took, bool) else None

        hits: list[ElasticHit] = []
        for item in raw_hits[:size]:
            if not isinstance(item, dict):
                continue
            index = item.get("_index")
            doc_id = item.get("_id")
            if not isinstance(index, str) or not isinstance(doc_id, str):
                continue
            source = item.get("_source")
            if not isinstance(source, dict):
                source = {}
            timestamp = None
            for key in (self.config.timestamp_field, "@timestamp"):
                if isinstance(source.get(key), str):
                    timestamp = source[key]
                    break
            hits.append(
                ElasticHit(
                    index=index,
                    id=doc_id,
                    source=source,
                    timestamp=timestamp,
                )
            )
        return ElasticSearchResult(index=pattern, total=total, took_ms=took_ms, hits=tuple(hits))

    @staticmethod
    def _parse_total(value: Any, fallback: int) -> int:
        if isinstance(value, bool):
            raise ElasticRequestError("Elasticsearch response has an invalid hits.total")
        if isinstance(value, int):
            total = value
        elif isinstance(value, dict):
            candidate = value.get("value")
            if isinstance(candidate, bool) or not isinstance(candidate, int):
                raise ElasticRequestError("Elasticsearch response has an invalid hits.total")
            total = candidate
        elif value is None:
            total = fallback
        else:
            raise ElasticRequestError("Elasticsearch response has an invalid hits.total")
        if total < 0 or total > MAX_HITS_TOTAL:
            raise ElasticRequestError("Elasticsearch response has an out-of-range hits.total")
        return total


def build_elastic_adapter(settings: Any) -> ElasticAdapter | None:
    """Return a configured adapter, or None when no Elasticsearch URL is set."""
    config = ElasticConfig.from_settings(settings)
    if config.url is None:
        return None
    return ElasticAdapter(config)


def elastic_integration_status(settings: Any) -> dict[str, Any]:
    """Describe the Elasticsearch integration for GET /integrations/elasticsearch.

    Never includes the API key. A bad configuration is reported as an error
    string instead of failing the status request.
    """
    config = ElasticConfig.from_settings(settings)
    endpoint: str | None = None
    if config.url is not None:
        try:
            endpoint, *_rest = _normalize_base_url(config.url)
        except ElasticError:
            # Do not echo a malformed URL (it might embed credentials) in the status.
            endpoint = None
    status: dict[str, Any] = {
        "configured": config.url is not None,
        "endpoint": endpoint,
        "allowed_hosts": list(config.allowed_hosts),
        "default_index": config.default_index,
        "timestamp_field": config.timestamp_field,
        "timeout_seconds": config.timeout_seconds,
        "max_results": config.max_results,
        "max_queries_per_run": config.max_queries_per_run,
        "max_query_chars": config.max_query_chars,
        "max_response_bytes": config.max_response_bytes,
        "scheduler_enabled": bool(settings.golek_scheduler_enabled),
        "scheduler_interval_seconds": settings.golek_scheduler_interval_seconds,
        "error": None,
    }
    if config.url is None:
        return status
    try:
        ElasticAdapter(config)
    except ElasticError as exc:
        status["error"] = str(exc)
    return status
