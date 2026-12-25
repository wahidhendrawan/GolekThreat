"""Scheduled hunts with the Splunk adapter and the integrations status endpoint."""

from __future__ import annotations

import json
from collections.abc import Generator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from golekthreat.config import settings
from golekthreat.db import get_db
from golekthreat.main import app
from golekthreat.models import HuntSchedule, SchedulerLease

AUTH = {"Authorization": f"Bearer {settings.golek_api_token}"}
PASSWORD = "correct-horse-battery"
BOOK = {
    "slug": "gt-splunk-playbook",
    "title": "Splunk Admin Share Hunt",
    "hypothesis": "An attacker may use admin shares to stage tools.",
    "severity": "high",
    "tactic": "Lateral Movement",
    "technique": "SMB/Windows Admin Shares",
    "technique_id": "T1021.002",
    "data_sources": "Splunk Windows Security logs",
    "expected_evidence": "C$ and ADMIN$ access from unusual hosts.",
    "false_positives": "Software deployment and backup jobs.",
    "response": "Validate the account and isolate the source host.",
    "steps": [
        {"title": "Find admin share access", "instruction": "Search for C$ and ADMIN$ access."},
        {"title": "Correlate file writes", "instruction": "Look for files written before execution."},
    ],
    "queries": [
        {"platform": "Splunk", "query": "index=security user=svc-backup"},
        {"platform": "KQL", "query": "DeviceProcessEvents | take 1"},
    ],
}


@pytest.fixture()
def client(db: Session) -> Generator[TestClient, None, None]:
    app.dependency_overrides[get_db] = lambda: db
    yield TestClient(app)
    app.dependency_overrides.clear()


def configure_splunk(monkeypatch: pytest.MonkeyPatch, server, **overrides) -> None:
    values = {
        "golek_splunk_url": server.url,
        "golek_splunk_allowed_hosts": server.host_entry,
        "golek_splunk_token": "test-splunk-token",
        "golek_splunk_timeout_seconds": 2.0,
        "golek_splunk_max_results": 50,
        "golek_splunk_max_response_bytes": 200_000,
        "golek_splunk_max_queries_per_run": 5,
        "golek_splunk_max_query_chars": 1_000,
    }
    values.update(overrides)
    for key, value in values.items():
        monkeypatch.setattr(settings, key, value)


def configure_elastic(monkeypatch: pytest.MonkeyPatch, server) -> None:
    for key, value in {
        "golek_elastic_url": server.url,
        "golek_elastic_allowed_hosts": server.host_entry,
        "golek_elastic_api_key": "test-elastic-key",
        "golek_elastic_index": "logs-*",
        "golek_elastic_timestamp_field": "@timestamp",
        "golek_elastic_timeout_seconds": 2.0,
        "golek_elastic_max_results": 50,
        "golek_elastic_max_response_bytes": 200_000,
        "golek_elastic_max_queries_per_run": 5,
        "golek_elastic_max_query_chars": 1_000,
    }.items():
        monkeypatch.setattr(settings, key, value)


def _create_playbook(client: TestClient, **overrides) -> dict:
    response = client.post("/playbooks", json=BOOK | overrides, headers=AUTH)
    assert response.status_code == 201, response.text
    return response.json()


def _create_schedule(client: TestClient, playbook_id: int, **overrides) -> dict:
    payload = {
        "playbook_id": playbook_id,
        "name": "Splunk admin share hunt",
        "cron": "*/5 * * * *",
        "timezone": "UTC",
        "analyst": "Splunk Analyst",
        "scope": "Windows servers",
        "index_pattern": "logs-*",
        "lookback_hours": 6,
        "max_results": 5,
        "enabled": True,
    }
    payload.update(overrides)
    response = client.post("/schedules", json=payload, headers=AUTH)
    assert response.status_code == 201, response.text
    return response.json()


def _make_due(db: Session, schedule_id: int) -> None:
    schedule = db.get(HuntSchedule, schedule_id)
    assert schedule is not None
    schedule.next_run_at = datetime.now(UTC) - timedelta(minutes=1)
    db.commit()


def test_splunk_run_stores_hits_as_evidence(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fake_splunk import FakeSplunkServer, event

    results = [
        event(raw="admin share access 1"),
        event(raw="admin share access 2", bucket="main~0~XYZ", offset="51:120"),
    ]
    with FakeSplunkServer(results=results) as server:
        configure_splunk(monkeypatch, server)
        playbook = _create_playbook(client)
        schedule = _create_schedule(client, playbook["id"])
        original_next = schedule["next_run_at"]

        run = client.post(f"/schedules/{schedule['id']}/run", headers=AUTH)
        assert run.status_code == 201, run.text
        body = run.json()
        assert body["status"] == "completed"
        assert body["error"] == ""
        assert body["queries_executed"] == 1
        assert body["matched_total"] == 2
        assert body["evidence_created"] == 2
        assert body["message"] == "Executed 1 Splunk query; 2 hits matched and 2 stored as evidence."

        session = client.get(f"/sessions/{body['session_id']}", headers=AUTH).json()
        assert session["status"] == "completed"
        assert session["title"] == "Hunt: Splunk Admin Share Hunt (Splunk admin share hunt)"
        assert [item["artifact_ref"] for item in session["evidence"]] == [
            "splunk://security/main~0~ABC:50:59480",
            "splunk://security/main~0~XYZ:51:120",
        ]
        first = session["evidence"][0]
        assert first["title"] == "Splunk: security/main~0~ABC:50:59480"
        assert "Splunk hunt hit" in first["note"]
        assert "query: index=security user=svc-backup" in first["note"]
        assert "lookback: 6h" in first["note"]
        assert "matched total: 2" in first["note"]
        assert "admin share access 1" in first["note"]

        [request] = server.requests
        assert request["path"] == "/services/search/jobs"
        assert request["headers"]["Authorization"] == "Bearer test-splunk-token"
        assert request["form"] == {
            "search": "search index=security user=svc-backup",
            "exec_mode": "oneshot",
            "output_mode": "json",
            "earliest_time": "-6h",
            "latest_time": "now",
            "max_count": "5",
            "max_time": "2",
        }
        # A manual run does not move the schedule cadence.
        stored = client.get(f"/schedules/{schedule['id']}", headers=AUTH).json()
        assert stored["next_run_at"] == original_next
        assert stored["last_run_at"] is not None

        markdown = client.get(f"/sessions/{body['session_id']}/report.md", headers=AUTH).text
        assert "Splunk: security/main~0~ABC:50:59480" in markdown
        assert "admin share access 1" in markdown


def test_splunk_tick_runs_due_schedule_and_releases_the_lease(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, db: Session
) -> None:
    from fake_splunk import FakeSplunkServer, event

    with FakeSplunkServer(results=[event()]) as server:
        configure_splunk(monkeypatch, server)
        playbook = _create_playbook(client)
        schedule = _create_schedule(client, playbook["id"], cron="*/5 * * * *")
        _make_due(db, schedule["id"])

        tick = client.post("/schedules/tick", headers=AUTH)
        assert tick.status_code == 200, tick.text
        body = tick.json()
        assert body["busy"] is False
        assert body["ran"] == 1
        [run] = body["runs"]
        assert run["trigger"] == "scheduled"
        assert run["status"] == "completed"
        assert run["evidence_created"] == 1
        assert db.query(SchedulerLease).count() == 0

        session = client.get(f"/sessions/{run['session_id']}", headers=AUTH).json()
        assert session["status"] == "completed"
        assert [item["artifact_ref"] for item in session["evidence"]] == [
            "splunk://security/main~0~ABC:50:59480"
        ]
        updated = client.get(f"/schedules/{schedule['id']}", headers=AUTH).json()
        next_run = datetime.fromisoformat(updated["next_run_at"])
        if next_run.tzinfo is None:
            next_run = next_run.replace(tzinfo=UTC)
        assert next_run > datetime.now(UTC) - timedelta(seconds=1)
        assert client.post("/schedules/tick", headers=AUTH).json()["ran"] == 0


def test_splunk_failure_marks_run_failed_and_writes_no_evidence(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fake_splunk import FakeSplunkServer

    error = {"messages": [{"type": "ERROR", "text": "Search failed for index=security"}]}
    with FakeSplunkServer(status=503, raw_body=json.dumps(error).encode()) as server:
        configure_splunk(monkeypatch, server)
        playbook = _create_playbook(client)
        schedule = _create_schedule(client, playbook["id"])
        body = client.post(f"/schedules/{schedule['id']}/run", headers=AUTH).json()
        assert body["status"] == "failed"
        assert body["error"] == "Splunk returned HTTP 503: Search failed for index=security"
        assert body["evidence_created"] == 0
        assert body["session_id"] is not None
        session = client.get(f"/sessions/{body['session_id']}", headers=AUTH).json()
        assert session["status"] == "running"
        assert session["evidence"] == []
        assert len(server.requests) == 1


def test_splunk_not_configured_keeps_manual_behaviour(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    for key in (
        "golek_splunk_url",
        "golek_splunk_allowed_hosts",
        "golek_splunk_token",
    ):
        monkeypatch.setattr(settings, key, None if key != "golek_splunk_allowed_hosts" else "")
    playbook = _create_playbook(client, slug="gt-splunk-manual", queries=[
        {"platform": "Splunk", "query": "index=security user=svc-backup"}
    ])
    schedule = _create_schedule(client, playbook["id"])
    body = client.post(f"/schedules/{schedule['id']}/run", headers=AUTH).json()
    assert body["status"] == "completed"
    assert body["queries_executed"] == 0
    assert body["evidence_created"] == 0
    assert "Splunk is not configured" in body["message"]
    assert "manual execution" in body["message"]
    session = client.get(f"/sessions/{body['session_id']}", headers=AUTH).json()
    assert session["status"] == "running"
    assert session["evidence"] == []


def test_mixed_playbook_runs_configured_adapter_and_reports_skipped_splunk(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fake_elastic import FakeElasticServer, hit, search_response

    monkeypatch.setattr(settings, "golek_splunk_url", None)
    monkeypatch.setattr(settings, "golek_splunk_allowed_hosts", "")
    monkeypatch.setattr(settings, "golek_splunk_token", None)
    with FakeElasticServer(response=search_response([hit(doc_id="doc-1")], total=1)) as server:
        configure_elastic(monkeypatch, server)
        playbook = _create_playbook(
            client,
            slug="gt-mixed-splunk-unconfigured",
            queries=[
                {"platform": "Splunk", "query": "index=security user=svc-backup"},
                {"platform": "Elastic", "query": "event.category:network"},
            ],
        )
        schedule = _create_schedule(client, playbook["id"])
        body = client.post(f"/schedules/{schedule['id']}/run", headers=AUTH).json()
        assert body["status"] == "completed"
        assert body["queries_executed"] == 1
        assert body["evidence_created"] == 1
        assert "Executed 1 Elasticsearch query" in body["message"]
        assert "Splunk is not configured; 1 Splunk query left for manual execution." in body["message"]
        session = client.get(f"/sessions/{body['session_id']}", headers=AUTH).json()
        assert [item["artifact_ref"] for item in session["evidence"]] == [
            "elasticsearch://logs-security/doc-1"
        ]
        assert len(server.requests) == 1


def test_mixed_playbook_runs_elasticsearch_and_splunk_together(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fake_elastic import FakeElasticServer, hit, search_response
    from fake_splunk import FakeSplunkServer, event

    with (
        FakeElasticServer(response=search_response([hit(doc_id="doc-1")], total=1)) as elastic,
        FakeSplunkServer(results=[event(raw="splunk hit")]) as splunk,
    ):
        configure_elastic(monkeypatch, elastic)
        configure_splunk(monkeypatch, splunk)
        playbook = _create_playbook(
            client,
            slug="gt-mixed-both",
            queries=[
                {"platform": "Splunk", "query": "index=security user=svc-backup"},
                {"platform": "Elastic", "query": "event.category:network"},
                {"platform": "KQL", "query": "ignored"},
            ],
        )
        schedule = _create_schedule(client, playbook["id"])
        body = client.post(f"/schedules/{schedule['id']}/run", headers=AUTH).json()
        assert body["status"] == "completed"
        assert body["queries_executed"] == 2
        assert body["matched_total"] == 2
        assert body["evidence_created"] == 2
        assert body["message"] == (
            "Executed 2 queries (1 Elasticsearch, 1 Splunk); "
            "2 hits matched and 2 stored as evidence."
        )
        session = client.get(f"/sessions/{body['session_id']}", headers=AUTH).json()
        # Evidence follows playbook query order.
        assert [item["artifact_ref"] for item in session["evidence"]] == [
            "splunk://security/main~0~ABC:50:59480",
            "elasticsearch://logs-security/doc-1",
        ]
        assert len(elastic.requests) == 1
        assert len(splunk.requests) == 1


def test_identical_splunk_hits_from_two_queries_are_stored_once(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fake_splunk import FakeSplunkServer, event

    with FakeSplunkServer(results=[event()]) as server:
        configure_splunk(monkeypatch, server)
        playbook = _create_playbook(
            client,
            slug="gt-splunk-duplicate",
            queries=[
                {"platform": "Splunk", "query": "index=security user=svc-backup"},
                {"platform": "SPL", "query": "index=security host=fileserver-01"},
            ],
        )
        schedule = _create_schedule(client, playbook["id"], max_results=10)
        body = client.post(f"/schedules/{schedule['id']}/run", headers=AUTH).json()
        assert body["status"] == "completed"
        assert body["queries_executed"] == 2
        assert body["matched_total"] == 2
        assert body["evidence_created"] == 1
        session = client.get(f"/sessions/{body['session_id']}", headers=AUTH).json()
        assert len(session["evidence"]) == 1
        assert len(server.requests) == 2


def test_splunk_limits_and_unsafe_spl_are_enforced_before_any_request(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fake_splunk import FakeSplunkServer

    with FakeSplunkServer() as server:
        configure_splunk(monkeypatch, server, golek_splunk_max_queries_per_run=2)
        too_many = _create_playbook(
            client,
            slug="gt-splunk-many",
            queries=[{"platform": "Splunk", "query": f"index=security id={index}"} for index in range(3)],
        )
        schedule = _create_schedule(client, too_many["id"])
        body = client.post(f"/schedules/{schedule['id']}/run", headers=AUTH).json()
        assert body["status"] == "failed"
        assert "3 Splunk queries; the limit is 2" in body["error"]
        assert server.requests == []

        configure_splunk(monkeypatch, server, golek_splunk_max_query_chars=20)
        too_long = _create_playbook(
            client,
            slug="gt-splunk-long",
            queries=[
                {"platform": "Splunk", "query": "index=security"},
                {"platform": "Splunk", "query": "search " + "x" * 25},
            ],
        )
        long_schedule = _create_schedule(client, too_long["id"])
        second = client.post(f"/schedules/{long_schedule['id']}/run", headers=AUTH).json()
        assert second["status"] == "failed"
        assert "longer than 20 characters" in second["error"]
        # Even the valid first query is not sent when a later query is invalid.
        assert server.requests == []

        configure_splunk(monkeypatch, server, golek_splunk_max_query_chars=1_000)
        unsafe = _create_playbook(
            client,
            slug="gt-splunk-unsafe",
            queries=[{"platform": "Splunk", "query": "index=security | delete index=security"}],
        )
        unsafe_schedule = _create_schedule(client, unsafe["id"])
        third = client.post(f"/schedules/{unsafe_schedule['id']}/run", headers=AUTH).json()
        assert third["status"] == "failed"
        assert "Invalid Splunk query" in third["error"]
        assert "not allowed" in third["error"]
        assert server.requests == []

        blank = _create_playbook(
            client,
            slug="gt-splunk-blank",
            queries=[{"platform": "Splunk", "query": "   "}],
        )
        blank_schedule = _create_schedule(client, blank["id"])
        blank_run = client.post(f"/schedules/{blank_schedule['id']}/run", headers=AUTH).json()
        assert blank_run["status"] == "failed"
        assert blank_run["error"] == "A Splunk query in the playbook is empty."
        assert server.requests == []


def test_invalid_splunk_config_fails_the_run_cleanly(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "golek_splunk_url", "http://127.0.0.1:8089")
    monkeypatch.setattr(settings, "golek_splunk_allowed_hosts", "splunk.example:8089")
    monkeypatch.setattr(settings, "golek_splunk_token", "test-splunk-token")
    playbook = _create_playbook(client)
    schedule = _create_schedule(client, playbook["id"])
    body = client.post(f"/schedules/{schedule['id']}/run", headers=AUTH).json()
    assert body["status"] == "failed"
    assert "GOLEK_SPLUNK_ALLOWED_HOSTS" in body["error"]
    assert body["session_id"] is not None


def test_splunk_status_endpoint_and_roles(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fake_splunk import FakeSplunkServer

    for role in ("viewer", "analyst"):
        created = client.post(
            "/users",
            json={"username": f"splunk-{role}", "password": PASSWORD, "role": role},
            headers=AUTH,
        )
        assert created.status_code == 201, created.text

    def login(username: str) -> dict[str, str]:
        response = client.post("/auth/login", json={"username": username, "password": PASSWORD})
        assert response.status_code == 200, response.text
        return {"Authorization": f"Bearer {response.json()['token']}"}

    viewer, analyst = login("splunk-viewer"), login("splunk-analyst")
    with FakeSplunkServer() as server:
        configure_splunk(monkeypatch, server, golek_splunk_token="do-not-return-me")
        response = client.get("/integrations/splunk", headers=viewer)
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["configured"] is True
        assert body["endpoint"] == server.url
        assert body["allowed_hosts"] == [server.host_entry]
        assert body["max_results"] == 50
        assert body["timeout_seconds"] == 2.0
        assert body["error"] is None
        assert "do-not-return-me" not in response.text
        assert client.get("/integrations/splunk", headers=AUTH).status_code == 200
        assert client.post("/schedules/tick", headers=viewer).status_code == 403

    monkeypatch.setattr(settings, "golek_splunk_url", None)
    monkeypatch.setattr(settings, "golek_splunk_allowed_hosts", "")
    monkeypatch.setattr(settings, "golek_splunk_token", None)
    unconfigured = client.get("/integrations/splunk", headers=AUTH).json()
    assert unconfigured["configured"] is False
    assert unconfigured["endpoint"] is None
    assert unconfigured["error"] is None
    assert client.get("/integrations/splunk", headers=analyst).status_code == 200
