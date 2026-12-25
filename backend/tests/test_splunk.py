"""Splunk adapter: safe request construction, parsing and hard limits."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from golekthreat.config import Settings
from golekthreat.splunk import (
    DANGEROUS_SPL_COMMANDS,
    SPLUNK_PLATFORMS,
    SplunkAdapter,
    SplunkConfig,
    SplunkConfigError,
    SplunkQueryError,
    SplunkRequestError,
    build_splunk_adapter,
    normalize_spl_query,
    splunk_integration_status,
    validate_spl_query,
)


def make_config(url: str | None, host_entry: str, **overrides) -> SplunkConfig:
    values = {
        "url": url,
        "allowed_hosts": (host_entry,) if host_entry else (),
        "token": "test-splunk-token",
        "timeout_seconds": 2.0,
        "max_results": 50,
        "max_response_bytes": 20_000,
        "max_queries_per_run": 5,
        "max_query_chars": 1_000,
    }
    values.update(overrides)
    return SplunkConfig(**values)


def test_search_builds_a_bounded_oneshot_request_and_parses_hits() -> None:
    from fake_splunk import FakeSplunkServer, event

    results = [
        event(raw="admin share access 1"),
        event(raw="admin share access 2", bucket="main~0~XYZ", offset="51:120"),
    ]
    with FakeSplunkServer(results=results) as server:
        adapter = SplunkAdapter(
            make_config(server.url, server.host_entry, token="s3cret")
        )
        result = adapter.search("index=* powershell", lookback_hours=6, size=10)

        assert result.total == 2
        assert result.took_ms is None
        assert [hit.id for hit in result.hits] == [
            "main~0~ABC:50:59480",
            "main~0~XYZ:51:120",
        ]
        assert result.hits[0].index == "security"
        assert result.hits[0].reference == (
            "splunk://security/main~0~ABC:50:59480"
        )
        assert result.hits[0].timestamp == "2026-12-24T10:00:00Z"
        assert result.hits[0].source["_raw"] == "admin share access 1"

        [request] = server.requests
        assert request["method"] == "POST"
        assert request["path"] == "/services/search/jobs"
        assert request["headers"]["Authorization"] == "Bearer s3cret"
        assert (
            request["headers"]["Content-Type"] == "application/x-www-form-urlencoded"
        )
        assert request["form"] == {
            "search": "search index=* powershell",
            "exec_mode": "oneshot",
            "output_mode": "json",
            "earliest_time": "-6h",
            "latest_time": "now",
            "max_count": "10",
            "max_time": "2",
        }


def test_size_is_capped_by_config_and_query_prefixing_is_idempotent() -> None:
    from fake_splunk import FakeSplunkServer, event

    with FakeSplunkServer(results=[event()]) as server:
        adapter = SplunkAdapter(make_config(server.url, server.host_entry, max_results=25))
        adapter.search("index=* | head 5", size=10_000)
        adapter.search("search index=*", size=10)
        adapter.search("| tstats count where index=*", size=1)
        forms = [request["form"] for request in server.requests]
        assert [form["max_count"] for form in forms] == ["25", "10", "1"]
        assert [form["search"] for form in forms] == [
            "search index=* | head 5",
            "search index=*",
            "| tstats count where index=*",
        ]


def test_search_path_prefix_and_ipv6_allowlist() -> None:
    from fake_splunk import FakeSplunkServer

    with FakeSplunkServer() as server:
        url = f"{server.url}/splunk"
        adapter = SplunkAdapter(make_config(url, server.host_entry))
        assert adapter.endpoint == url
        adapter.search("index=*")
        [request] = server.requests
        assert request["path"] == "/splunk/services/search/jobs"

    https = SplunkAdapter(make_config("https://splunk.example:8089", "splunk.example:8089"))
    assert https.endpoint == "https://splunk.example:8089"
    assert https._search_url == "https://splunk.example:8089/services/search/jobs"
    ipv6 = SplunkAdapter(make_config("https://[::1]:8089", "[::1]:8089"))
    assert ipv6.endpoint == "https://[::1]:8089"
    # A bare allowlist host only matches the scheme's default port.
    assert SplunkAdapter(make_config("https://splunk.example", "splunk.example")).endpoint == (
        "https://splunk.example"
    )
    with pytest.raises(SplunkConfigError, match="brackets"):
        SplunkAdapter(make_config("http://[::1]:8089", "::1:8089"))


def test_results_array_messages_and_empty_stream() -> None:
    from fake_splunk import FakeSplunkServer, event

    with FakeSplunkServer(results=[event()], as_results=True) as server:
        adapter = SplunkAdapter(make_config(server.url, server.host_entry))
        result = adapter.search("index=*")
        assert result.total == 1
        assert result.hits[0].reference == "splunk://security/main~0~ABC:50:59480"

    warning = [{"type": "WARN", "text": "subsearch truncated"}]
    with FakeSplunkServer(results=[event()], messages=warning) as server:
        result = SplunkAdapter(make_config(server.url, server.host_entry)).search("index=*")
        assert result.total == 1

    with FakeSplunkServer(raw_body=b"") as server:
        result = SplunkAdapter(make_config(server.url, server.host_entry)).search("index=*")
        assert result.total == 0
        assert result.hits == ()


def test_events_without_splunk_metadata_get_stable_fallback_ids() -> None:
    from fake_splunk import FakeSplunkServer

    payload = {"message": "no index or bucket", "host": "h1"}
    with FakeSplunkServer(results=[payload, payload]) as server:
        adapter = SplunkAdapter(make_config(server.url, server.host_entry))
        result = adapter.search("index=*")
    assert [hit.id for hit in result.hits] == [result.hits[0].id, result.hits[0].id]
    assert len(result.hits[0].id) == 24
    assert result.hits[0].index == "splunk"
    assert result.hits[0].reference.startswith("splunk://splunk/")
    assert result.hits[0].timestamp is None


@pytest.mark.parametrize(
    ("overrides", "fragment"),
    [
        ({"allowed_hosts": ()}, "GOLEK_SPLUNK_ALLOWED_HOSTS is empty"),
        ({"allowed_hosts": ("other.example:8089",)}, "is not in GOLEK_SPLUNK_ALLOWED_HOSTS"),
        # A bare allowlist host only matches the scheme's default port.
        ({"url": "http://splunk.example:8089", "allowed_hosts": ("splunk.example",)}, "not in"),
        ({"url": "ftp://splunk.example"}, "must use http:// or https://"),
        (
            {"url": "http://user:pass@splunk.example:8089", "allowed_hosts": ("splunk.example:8089",)},
            "credentials",
        ),
        (
            {"url": "http://splunk.example:8089?x=1", "allowed_hosts": ("splunk.example:8089",)},
            "query string",
        ),
        (
            {"url": "http://splunk.example:8089#frag", "allowed_hosts": ("splunk.example:8089",)},
            "fragment",
        ),
        (
            {"url": "http://splunk.example:8089/../admin", "allowed_hosts": ("splunk.example:8089",)},
            "..",
        ),
        (
            {"url": "http://splunk.example:99999", "allowed_hosts": ("splunk.example:99999",)},
            "65535",
        ),
        ({"url": "http://[::1", "allowed_hosts": ("[::1]:8089",)}, "not a valid URL"),
        (
            {
                "url": "http://splunk.example:8089/path/%2e%2e/admin",
                "allowed_hosts": ("splunk.example:8089",),
            },
            "..",
        ),
        ({"token": None}, "GOLEK_SPLUNK_TOKEN is not set"),
        ({"token": "line\nbreak"}, "single-line"),
        ({"token": "t\u00f6ken"}, "printable ASCII"),
        ({"timeout_seconds": 0}, "TIMEOUT"),
        ({"max_results": 0}, "MAX_RESULTS"),
        ({"max_response_bytes": 100}, "MAX_RESPONSE_BYTES"),
        ({"max_queries_per_run": 0}, "MAX_QUERIES"),
        ({"max_query_chars": 0}, "MAX_QUERY_CHARS"),
    ],
)
def test_unsafe_or_incomplete_config_is_rejected(overrides: dict, fragment: str) -> None:
    url = overrides.pop("url", "http://splunk.example:8089")
    allowed = overrides.pop("allowed_hosts", ("splunk.example:8089",))
    config = make_config(url, "", **overrides, allowed_hosts=allowed)
    with pytest.raises(SplunkConfigError, match=fragment):
        SplunkAdapter(config)


@pytest.mark.parametrize(
    "query",
    [
        "| delete index=security",
        "search index=* | delete",
        "search index=* | outputlookup watchlist.csv",
        "search index=* | outputcsv /tmp/out.csv",
        "search index=* | script python evil.py",
        "search index=* | runshellscript evil.sh",
        "search index=* | collect index=summary",
        "search index=* | sendemail to=evil@example.invalid",
        "search index=* | sendalert my_alert",
        "search index=* | map search index=*",
        "search index=* | rest /services/server/info",
        "search index=* | dbxquery query=\"select 1\"",
        "search index=* [| delete index=security]",
        "search index=* | tscollect",
        "search index=* | inputcsv /etc/passwd",
        "search index=* | loadjob savedsearch_123",
        "search index=* | archive index=security",
    ],
)
def test_dangerous_spl_commands_are_refused(query: str) -> None:
    adapter = SplunkAdapter(make_config("http://splunk.example:8089", "splunk.example:8089"))
    with pytest.raises(SplunkQueryError, match="not allowed"):
        adapter.search(query)


def test_command_validation_respects_quotes_and_allows_read_only_commands() -> None:
    allowed = [
        'search index=* | eval note="| delete" | head 10',
        "search index=* | lookup watchlist host OUTPUT risk",
        "search index=* | inputlookup watchlist.csv",
        "search index=* | stats count by host | sort -count",
        "| tstats count where index=security by host",
        "search index=* | where match(_raw, \"(delete|collect)\")",
    ]
    for query in allowed:
        assert validate_spl_query(query, 1_000) == query.strip()
    assert {"delete", "script", "collect", "outputlookup", "rest"} <= DANGEROUS_SPL_COMMANDS
    assert normalize_spl_query("index=*") == "search index=*"
    assert normalize_spl_query("search index=*") == "search index=*"
    assert normalize_spl_query("| tstats count where index=*") == "| tstats count where index=*"


@pytest.mark.parametrize(
    ("kwargs", "fragment"),
    [
        ({"query": ""}, "must not be empty"),
        ({"query": "search " + "x" * 1000}, "longer than 1000"),
        ({"query": "search a\x00b"}, "NUL"),
        ({"query": "search a\x07b"}, "control characters"),
        ({"query": "search index=* | delete"}, "not allowed"),
        ({"query": "search index=*", "lookback_hours": 0}, "lookback_hours"),
        ({"query": "search index=*", "lookback_hours": 721}, "lookback_hours"),
        ({"query": "search index=*", "size": 0}, "size must be at least 1"),
    ],
)
def test_search_input_validation(kwargs: dict, fragment: str) -> None:
    adapter = SplunkAdapter(make_config("http://splunk.example:8089", "splunk.example:8089"))
    with pytest.raises(SplunkQueryError, match=fragment):
        adapter.search(**kwargs)


def test_http_error_is_reported_without_the_token() -> None:
    from fake_splunk import FakeSplunkServer

    error = {
        "messages": [{"type": "ERROR", "text": "Search failed for index=security"}],
    }
    with FakeSplunkServer(status=500, results=[], raw_body=json.dumps(error).encode()) as server:
        adapter = SplunkAdapter(
            make_config(server.url, server.host_entry, token="super-secret-token")
        )
        with pytest.raises(SplunkRequestError) as excinfo:
            adapter.search("index=*")
    message = str(excinfo.value)
    assert "HTTP 500" in message and "Search failed for index=security" in message
    assert "super-secret-token" not in message

    # A server that echoes the token in an error body must not leak it into the run error.
    echoed = {"messages": [{"type": "ERROR", "text": "bad token super-secret-token"}]}
    with FakeSplunkServer(status=403, raw_body=json.dumps(echoed).encode()) as server:
        adapter = SplunkAdapter(
            make_config(server.url, server.host_entry, token="super-secret-token")
        )
        with pytest.raises(SplunkRequestError) as excinfo:
            adapter.search("index=*")
    message = str(excinfo.value)
    assert "super-secret-token" not in message
    assert "[redacted]" in message


def test_redirects_are_refused() -> None:
    from fake_splunk import FakeSplunkServer

    with (
        FakeSplunkServer() as target,
        FakeSplunkServer(redirect_to=f"{target.url}/moved") as server,
    ):
        adapter = SplunkAdapter(make_config(server.url, server.host_entry))
        with pytest.raises(SplunkRequestError, match="redirect"):
            adapter.search("index=*")
        assert len(server.requests) == 1
        assert target.requests == []


def test_timeout_is_enforced() -> None:
    from fake_splunk import FakeSplunkServer

    with FakeSplunkServer(delay=0.6) as server:
        adapter = SplunkAdapter(
            make_config(server.url, server.host_entry, timeout_seconds=0.1)
        )
        with pytest.raises(SplunkRequestError, match="timed out"):
            adapter.search("index=*")


def test_response_size_limit_is_enforced() -> None:
    from fake_splunk import FakeSplunkServer

    with FakeSplunkServer(raw_body=b'{"results": "' + b"x" * 4_000 + b'"}') as server:
        adapter = SplunkAdapter(
            make_config(server.url, server.host_entry, max_response_bytes=1_024)
        )
        with pytest.raises(SplunkRequestError, match="exceeded the 1024-byte limit"):
            adapter.search("index=*")


@pytest.mark.parametrize(
    ("raw_body", "fragment"),
    [
        (b"not json", "not JSON"),
        (b"[]", "unexpected JSON document"),
        (b'{"result": "nope"}', "result is not an object"),
        (b'{"results": "nope"}', "results is not a list"),
        (b'{"messages": "nope"}', "messages is not a list"),
        (b'{"messages": [{"type": "ERROR", "text": "bad search"}]}', "search failed: bad search"),
        (b'{"preview": true, "result": {"index": "security"}}', "only preview results"),
        (b'{"preview": true, "result": {"index": "security"}}\n', "only preview results"),
    ],
)
def test_malformed_responses_are_errors(raw_body: bytes, fragment: str) -> None:
    from fake_splunk import FakeSplunkServer

    with FakeSplunkServer(raw_body=raw_body) as server:
        adapter = SplunkAdapter(make_config(server.url, server.host_entry))
        with pytest.raises(SplunkRequestError, match=fragment):
            adapter.search("index=*")


def test_adapter_is_optional_and_status_never_leaks_the_token() -> None:
    unset = Settings(
        _env_file=None,
        golek_api_token="test-token-0123456789",
        golek_splunk_url="",
        golek_splunk_token="",
    )
    assert build_splunk_adapter(unset) is None
    status = splunk_integration_status(unset)
    assert status["configured"] is False
    assert status["endpoint"] is None
    assert status["error"] is None
    assert status["allowed_hosts"] == []

    bad = Settings(
        _env_file=None,
        golek_api_token="test-token-0123456789",
        golek_splunk_url="http://127.0.0.1:8089",
        golek_splunk_allowed_hosts="splunk.example:8089",
        golek_splunk_token="do-not-print-me",
    )
    status = splunk_integration_status(bad)
    assert status["configured"] is True
    assert "not in GOLEK_SPLUNK_ALLOWED_HOSTS" in status["error"]
    assert "do-not-print-me" not in json.dumps(status)

    missing_token = Settings(
        _env_file=None,
        golek_api_token="test-token-0123456789",
        golek_splunk_url="http://127.0.0.1:8089",
        golek_splunk_allowed_hosts="127.0.0.1:8089",
        golek_splunk_token="",
    )
    status = splunk_integration_status(missing_token)
    assert status["error"] == (
        "GOLEK_SPLUNK_TOKEN is not set; Splunk searches need an authentication token"
    )

    good = Settings(
        _env_file=None,
        golek_api_token="test-token-0123456789",
        golek_splunk_url="http://127.0.0.1:8089",
        golek_splunk_allowed_hosts="127.0.0.1:8089",
        golek_splunk_token="do-not-print-me",
    )
    status = splunk_integration_status(good)
    assert status["configured"] is True
    assert status["error"] is None
    assert status["endpoint"] == "http://127.0.0.1:8089"
    assert status["allowed_hosts"] == ["127.0.0.1:8089"]
    assert "do-not-print-me" not in json.dumps(status)
    assert build_splunk_adapter(good) is not None

    # A malformed URL that embeds credentials is never echoed back to viewers.
    embedded = Settings(
        _env_file=None,
        golek_api_token="test-token-0123456789",
        golek_splunk_url="http://user:pass@127.0.0.1:8089",
        golek_splunk_allowed_hosts="127.0.0.1:8089",
        golek_splunk_token="do-not-print-me",
    )
    status = splunk_integration_status(embedded)
    assert status["endpoint"] is None
    assert "credentials" in status["error"]
    rendered = json.dumps(status)
    assert "user:pass" not in rendered and "do-not-print-me" not in rendered


def test_platform_labels_and_config_defaults() -> None:
    assert {"splunk", "spl"} <= SPLUNK_PLATFORMS
    default = Settings(_env_file=None, golek_api_token="test-token-0123456789")
    assert default.golek_splunk_url is None
    assert default.golek_splunk_allowed_hosts == ""
    assert default.golek_splunk_token is None
    assert default.golek_splunk_timeout_seconds == 10.0
    assert default.golek_splunk_max_results == 100
    assert default.golek_splunk_max_response_bytes == 5_000_000
    assert default.golek_splunk_max_queries_per_run == 10
    assert default.golek_splunk_max_query_chars == 10_000
    assert default.golek_threatdock_handoff_token is None
    assert default.golek_scheduler_lease_seconds == 300
    with pytest.raises(ValueError):
        Settings(
            _env_file=None,
            golek_api_token="test-token-0123456789",
            golek_splunk_timeout_seconds=31,
        )
    with pytest.raises(ValueError):
        Settings(
            _env_file=None,
            golek_api_token="test-token-0123456789",
            golek_splunk_max_results=1001,
        )
    with pytest.raises(ValueError):
        Settings(
            _env_file=None,
            golek_api_token="test-token-0123456789",
            golek_scheduler_lease_seconds=5,
        )
    with pytest.raises(ValueError):
        Settings(
            _env_file=None,
            golek_api_token="test-token-0123456789",
            golek_threatdock_handoff_token="short",
        )
    blank = Settings(
        _env_file=None,
        golek_api_token="test-token-0123456789",
        golek_splunk_url="  ",
        golek_splunk_token="  ",
        golek_threatdock_handoff_token="  ",
    )
    assert blank.golek_splunk_url is None
    assert blank.golek_splunk_token is None
    assert blank.golek_threatdock_handoff_token is None


def test_config_is_immutable() -> None:
    config = make_config("http://splunk.example:8089", "splunk.example:8089")
    assert replace(config, max_results=10).max_results == 10
    with pytest.raises(AttributeError):
        config.max_results = 999  # type: ignore[misc]
