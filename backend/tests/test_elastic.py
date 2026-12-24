"""Elasticsearch adapter: safe request construction, parsing and hard limits."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from golekthreat.config import Settings
from golekthreat.elastic import (
    ELASTIC_PLATFORMS,
    ElasticAdapter,
    ElasticConfig,
    ElasticConfigError,
    ElasticQueryError,
    ElasticRequestError,
    build_elastic_adapter,
    elastic_integration_status,
)


def make_config(url: str | None, host_entry: str, **overrides) -> ElasticConfig:
    values = {
        "url": url,
        "allowed_hosts": (host_entry,) if host_entry else (),
        "api_key": "test-api-key",
        "default_index": "logs-*",
        "timestamp_field": "@timestamp",
        "timeout_seconds": 2.0,
        "max_results": 50,
        "max_response_bytes": 20_000,
        "max_queries_per_run": 5,
        "max_query_chars": 1_000,
    }
    values.update(overrides)
    return ElasticConfig(**values)


def test_search_builds_a_bounded_query_and_parses_hits() -> None:
    from fake_elastic import FakeElasticServer, hit, search_response

    hits = [
        hit(doc_id="doc-a", source={"@timestamp": "2026-12-24T10:00:00Z", "message": "first"}),
        hit(doc_id="doc-b", index="logs-auth", source={"message": "no timestamp"}),
    ]
    with FakeElasticServer(response=search_response(hits, total=42, took=7)) as server:
        adapter = ElasticAdapter(make_config(server.url, server.host_entry, api_key="s3cret"))
        result = adapter.search("event.category:network", lookback_hours=6, size=10)

        assert result.index == "logs-*"
        assert result.total == 42
        assert result.took_ms == 7
        assert [item.id for item in result.hits] == ["doc-a", "doc-b"]
        assert result.hits[0].reference == "elasticsearch://logs-security/doc-a"
        assert result.hits[0].timestamp == "2026-12-24T10:00:00Z"
        assert result.hits[1].timestamp is None
        assert result.hits[1].source == {"message": "no timestamp"}

        [request] = server.requests
        assert request["method"] == "POST"
        assert request["path"] == ("/logs-*/_search?ignore_unavailable=true&allow_no_indices=true")
        assert request["headers"]["Authorization"] == "ApiKey s3cret"
        assert request["headers"]["Content-Type"] == "application/json"
        body = request["body"]
        assert body["size"] == 10
        assert body["track_total_hits"] is True
        assert body["sort"] == [{"@timestamp": {"order": "desc", "unmapped_type": "date"}}]
        query = body["query"]["bool"]
        assert query["must"] == [{"query_string": {"query": "event.category:network"}}]
        assert query["filter"] == [
            {
                "range": {
                    "@timestamp": {
                        "gte": "now-6h",
                        "lte": "now",
                    }
                }
            }
        ]


def test_size_is_capped_by_config_and_defaults_to_max_results() -> None:
    from fake_elastic import FakeElasticServer, search_response

    with FakeElasticServer(response=search_response([])) as server:
        adapter = ElasticAdapter(make_config(server.url, server.host_entry, max_results=25))
        adapter.search("a:b", size=10_000)
        adapter.search("a:b")
        assert [request["body"]["size"] for request in server.requests] == [25, 25]


def test_schedule_index_override_and_path_prefix_are_used() -> None:
    from fake_elastic import FakeElasticServer, search_response

    with FakeElasticServer(response=search_response([])) as server:
        url = f"{server.url}/es"
        adapter = ElasticAdapter(
            make_config(url, server.host_entry, default_index="logs-*", api_key=None)
        )
        assert adapter.endpoint == url
        adapter.search("a:b", index=".ds-logs-*")
        [request] = server.requests
        assert request["path"] == (
            "/es/.ds-logs-*/_search?ignore_unavailable=true&allow_no_indices=true"
        )
        assert "Authorization" not in request["headers"]
        # The configured prefix is not duplicated.
        assert request["path"].count("/es/") == 1


def test_legacy_integer_total_and_timed_out_response() -> None:
    from fake_elastic import FakeElasticServer, hit

    legacy = {
        "took": 2,
        "timed_out": False,
        "hits": {"total": 3, "hits": [hit(doc_id="only-one")]},
    }
    with FakeElasticServer(response=legacy) as server:
        adapter = ElasticAdapter(make_config(server.url, server.host_entry))
        result = adapter.search("a:b")
        assert result.total == 3
        assert len(result.hits) == 1

    timed_out = {
        "took": 2,
        "timed_out": True,
        "hits": {"total": {"value": 0}, "hits": []},
    }
    with FakeElasticServer(response=timed_out) as server:
        adapter = ElasticAdapter(make_config(server.url, server.host_entry))
        with pytest.raises(ElasticRequestError, match="server-side timeout"):
            adapter.search("a:b")


@pytest.mark.parametrize(
    ("overrides", "fragment"),
    [
        ({"allowed_hosts": ()}, "GOLEK_ELASTIC_ALLOWED_HOSTS is empty"),
        ({"allowed_hosts": ("other.example:9200",)}, "is not in GOLEK_ELASTIC_ALLOWED_HOSTS"),
        # A bare allowlist host only matches the scheme's default port.
        ({"url": "http://es.example:9200", "allowed_hosts": ("es.example",)}, "not in"),
        ({"url": "ftp://es.example"}, "must use http:// or https://"),
        (
            {"url": "http://user:pass@es.example:9200", "allowed_hosts": ("es.example:9200",)},
            "credentials",
        ),
        (
            {"url": "http://es.example:9200?x=1", "allowed_hosts": ("es.example:9200",)},
            "query string",
        ),
        ({"url": "http://es.example:9200#frag", "allowed_hosts": ("es.example:9200",)}, "fragment"),
        ({"url": "http://es.example:9200/../admin", "allowed_hosts": ("es.example:9200",)}, ".."),
        ({"url": "http://es.example:99999", "allowed_hosts": ("es.example:99999",)}, "65535"),
        ({"url": "http://[::1", "allowed_hosts": ("[::1]:9200",)}, "not a valid URL"),
        (
            {
                "url": "http://es.example:9200/path/%2e%2e/admin",
                "allowed_hosts": ("es.example:9200",),
            },
            "..",
        ),
        ({"default_index": "logs/../*"}, "GOLEK_ELASTIC_INDEX"),
        ({"default_index": "logs/*"}, "GOLEK_ELASTIC_INDEX"),
        ({"timestamp_field": "@time stamp"}, "GOLEK_ELASTIC_TIMESTAMP_FIELD"),
        ({"api_key": "line\nbreak"}, "single-line"),
        ({"timeout_seconds": 0}, "TIMEOUT"),
        ({"max_results": 0}, "MAX_RESULTS"),
        ({"max_response_bytes": 100}, "MAX_RESPONSE_BYTES"),
        ({"max_queries_per_run": 0}, "MAX_QUERIES"),
        ({"max_query_chars": 0}, "MAX_QUERY_CHARS"),
    ],
)
def test_unsafe_or_incomplete_config_is_rejected(overrides: dict, fragment: str) -> None:
    url = overrides.pop("url", "http://es.example:9200")
    allowed = overrides.pop("allowed_hosts", ("es.example:9200",))
    config = make_config(url, "", **overrides, allowed_hosts=allowed)
    with pytest.raises(ElasticConfigError, match=fragment):
        ElasticAdapter(config)


def test_default_port_allowlist_and_ipv6_forms() -> None:
    # A bare host matches only the default port for the scheme.
    assert ElasticAdapter(make_config("https://es.example", "es.example")).endpoint == (
        "https://es.example"
    )
    assert ElasticAdapter(make_config("http://es.example", "es.example")).endpoint == (
        "http://es.example"
    )
    adapter = ElasticAdapter(make_config("https://[::1]:9200", "[::1]:9200"))
    assert adapter.endpoint == "https://[::1]:9200"
    with pytest.raises(ElasticConfigError, match="brackets"):
        ElasticAdapter(make_config("http://[::1]:9200", "::1:9200"))


@pytest.mark.parametrize(
    ("kwargs", "fragment"),
    [
        ({"query": ""}, "must not be empty"),
        ({"query": "x" * 1001}, "longer than 1000"),
        ({"query": "a\x00b"}, "NUL"),
        ({"query": "a:b", "index": "../_cat"}, "index pattern"),
        ({"query": "a:b", "index": "logs/*,other"}, "index pattern"),
        ({"query": "a:b", "lookback_hours": 0}, "lookback_hours"),
        ({"query": "a:b", "lookback_hours": 721}, "lookback_hours"),
        ({"query": "a:b", "size": 0}, "size must be at least 1"),
    ],
)
def test_search_input_validation(kwargs: dict, fragment: str) -> None:
    adapter = ElasticAdapter(make_config("http://es.example:9200", "es.example:9200"))
    with pytest.raises(ElasticQueryError, match=fragment):
        adapter.search(**kwargs)


def test_http_error_is_reported_without_the_api_key() -> None:
    from fake_elastic import FakeElasticServer

    error = {
        "error": {
            "type": "search_phase_execution_exception",
            "reason": "all shards failed",
        },
        "status": 500,
    }
    with FakeElasticServer(status=500, response=error) as server:
        adapter = ElasticAdapter(
            make_config(server.url, server.host_entry, api_key="super-secret-key")
        )
        with pytest.raises(ElasticRequestError) as excinfo:
            adapter.search("a:b")
    message = str(excinfo.value)
    assert "HTTP 500" in message and "all shards failed" in message
    assert "super-secret-key" not in message


def test_redirects_are_refused() -> None:
    from fake_elastic import FakeElasticServer, search_response

    with (
        FakeElasticServer(response=search_response([])) as target,
        FakeElasticServer(redirect_to=f"{target.url}/moved") as server,
    ):
        adapter = ElasticAdapter(make_config(server.url, server.host_entry))
        with pytest.raises(ElasticRequestError, match="redirect"):
            adapter.search("a:b")
        assert len(server.requests) == 1
        assert target.requests == []


def test_timeout_is_enforced() -> None:
    from fake_elastic import FakeElasticServer, search_response

    with FakeElasticServer(response=search_response([]), delay=0.6) as server:
        adapter = ElasticAdapter(make_config(server.url, server.host_entry, timeout_seconds=0.1))
        with pytest.raises(ElasticRequestError, match="timed out"):
            adapter.search("a:b")


def test_response_size_limit_is_enforced() -> None:
    from fake_elastic import FakeElasticServer

    with FakeElasticServer(raw_body=b'{"hits": "' + b"x" * 4_000 + b'"}') as server:
        adapter = ElasticAdapter(
            make_config(server.url, server.host_entry, max_response_bytes=1_024)
        )
        with pytest.raises(ElasticRequestError, match="exceeded the 1024-byte limit"):
            adapter.search("a:b")


@pytest.mark.parametrize(
    ("raw_body", "fragment"),
    [
        (b"not json", "not JSON"),
        (b"[]", "unexpected JSON document"),
        (b'{"hits": []}', "no hits object"),
        (b'{"hits": {"total": {"value": true}, "hits": []}}', "invalid hits.total"),
        (b'{"hits": {"total": {"value": -1}, "hits": []}}', "out-of-range"),
        (b'{"hits": {"total": {"value": 0}, "hits": "nope"}}', "not a list"),
    ],
)
def test_malformed_responses_are_errors(raw_body: bytes, fragment: str) -> None:
    from fake_elastic import FakeElasticServer

    with FakeElasticServer(raw_body=raw_body) as server:
        adapter = ElasticAdapter(make_config(server.url, server.host_entry))
        with pytest.raises(ElasticRequestError, match=fragment):
            adapter.search("a:b")


def test_adapter_is_optional_and_status_never_leaks_the_api_key() -> None:
    unset = Settings(
        _env_file=None,
        golek_api_token="test-token-0123456789",
        golek_elastic_url="",
        golek_elastic_api_key="",
    )
    assert build_elastic_adapter(unset) is None
    status = elastic_integration_status(unset)
    assert status["configured"] is False
    assert status["error"] is None
    assert status["scheduler_enabled"] is False
    assert status["scheduler_interval_seconds"] == 60
    assert status["allowed_hosts"] == []

    bad = Settings(
        _env_file=None,
        golek_api_token="test-token-0123456789",
        golek_elastic_url="http://127.0.0.1:9200",
        golek_elastic_allowed_hosts="es.example:9200",
        golek_elastic_api_key="do-not-print-me",
    )
    status = elastic_integration_status(bad)
    assert status["configured"] is True
    assert "not in GOLEK_ELASTIC_ALLOWED_HOSTS" in status["error"]
    assert "do-not-print-me" not in json.dumps(status)

    good = Settings(
        _env_file=None,
        golek_api_token="test-token-0123456789",
        golek_elastic_url="http://127.0.0.1:9200",
        golek_elastic_allowed_hosts="127.0.0.1:9200",
        golek_elastic_api_key="do-not-print-me",
        golek_elastic_index="logs-*",
    )
    status = elastic_integration_status(good)
    assert status["configured"] is True
    assert status["error"] is None
    assert status["endpoint"] == "http://127.0.0.1:9200"
    assert status["allowed_hosts"] == ["127.0.0.1:9200"]
    assert "do-not-print-me" not in json.dumps(status)
    assert build_elastic_adapter(good) is not None

    # A malformed URL that embeds credentials is never echoed back to viewers.
    embedded = Settings(
        _env_file=None,
        golek_api_token="test-token-0123456789",
        golek_elastic_url="http://user:pass@127.0.0.1:9200",
        golek_elastic_allowed_hosts="127.0.0.1:9200",
        golek_elastic_api_key="do-not-print-me",
    )
    status = elastic_integration_status(embedded)
    assert status["endpoint"] is None
    assert "credentials" in status["error"]
    rendered = json.dumps(status)
    assert "user:pass" not in rendered and "do-not-print-me" not in rendered


def test_platform_labels_cover_elastic_and_elasticsearch() -> None:
    assert {"elastic", "elasticsearch", "es"} <= ELASTIC_PLATFORMS


def test_config_is_immutable() -> None:
    config = make_config("http://es.example:9200", "es.example:9200")
    assert replace(config, max_results=10).max_results == 10
    with pytest.raises(AttributeError):
        config.max_results = 999  # type: ignore[misc]
