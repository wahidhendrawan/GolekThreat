"""Scheduled hunts: schedule CRUD, run history, safe Elasticsearch execution and ticking."""

from __future__ import annotations

import asyncio
from collections.abc import Generator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from golekthreat import scheduling
from golekthreat.config import Settings, settings
from golekthreat.db import get_db
from golekthreat.main import app
from golekthreat.models import HuntRun, HuntSchedule

AUTH = {"Authorization": f"Bearer {settings.golek_api_token}"}
PASSWORD = "correct-horse-battery"
BOOK = {
    "slug": "gt-schedule-playbook",
    "title": "Admin Share Hunt",
    "hypothesis": "An attacker may use admin shares to stage tools.",
    "severity": "high",
    "tactic": "Lateral Movement",
    "technique": "SMB/Windows Admin Shares",
    "technique_id": "T1021.002",
    "data_sources": "Windows Security logs, SMB telemetry",
    "expected_evidence": "C$ and ADMIN$ access from unusual hosts.",
    "false_positives": "Software deployment and backup jobs.",
    "response": "Validate the account and isolate the source host.",
    "steps": [
        {"title": "Find admin share access", "instruction": "Search for C$ and ADMIN$ access."},
        {
            "title": "Correlate file writes",
            "instruction": "Look for files written before execution.",
        },
    ],
    "queries": [
        {"platform": "Elastic", "query": "event.category:network and file.path:(*\\\\C$\\\\*)"},
        {"platform": "KQL", "query": "DeviceProcessEvents | take 1"},
    ],
}
ELASTIC_QUERY = {"platform": "Elastic", "query": "event.category:network"}


@pytest.fixture()
def client(db: Session) -> Generator[TestClient, None, None]:
    app.dependency_overrides[get_db] = lambda: db
    yield TestClient(app)
    app.dependency_overrides.clear()


def configure_elastic(monkeypatch: pytest.MonkeyPatch, server, **overrides) -> None:
    values = {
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
    }
    values.update(overrides)
    for key, value in values.items():
        monkeypatch.setattr(settings, key, value)


def _create_playbook(client: TestClient, **overrides) -> dict:
    response = client.post("/playbooks", json=BOOK | overrides, headers=AUTH)
    assert response.status_code == 201, response.text
    return response.json()


def _schedule_payload(playbook_id: int, **overrides) -> dict:
    payload = {
        "playbook_id": playbook_id,
        "name": "Hourly admin share hunt",
        "cron": "0 * * * *",
        "timezone": "UTC",
        "analyst": "Scheduled Analyst",
        "scope": "Windows servers",
        "index_pattern": "logs-*",
        "lookback_hours": 24,
        "max_results": 10,
        "enabled": True,
    }
    payload.update(overrides)
    return payload


def _create_schedule(client: TestClient, playbook_id: int, **overrides) -> dict:
    response = client.post(
        "/schedules", json=_schedule_payload(playbook_id, **overrides), headers=AUTH
    )
    assert response.status_code == 201, response.text
    return response.json()


def _parse_dt(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _make_due(db: Session, schedule_id: int, when: datetime | None = None) -> None:
    schedule = db.get(HuntSchedule, schedule_id)
    assert schedule is not None
    schedule.next_run_at = when or datetime.now(UTC) - timedelta(minutes=1)
    db.commit()


def _run(client: TestClient, schedule_id: int) -> dict:
    response = client.post(f"/schedules/{schedule_id}/run", headers=AUTH)
    assert response.status_code == 201, response.text
    return response.json()


def test_schedule_crud_and_next_run_management(client: TestClient) -> None:
    playbook = _create_playbook(client)
    before = datetime.now(UTC)
    created = client.post(
        "/schedules",
        json=_schedule_payload(
            playbook["id"],
            name="Weekday morning hunt",
            cron="0 9 * * mon-fri",
            timezone="+07:00",
            lookback_hours=12,
            max_results=25,
        ),
        headers=AUTH,
    )
    assert created.status_code == 201, created.text
    schedule = created.json()
    assert schedule["playbook_id"] == playbook["id"]
    assert schedule["name"] == "Weekday morning hunt"
    assert schedule["cron"] == "0 9 * * mon-fri"
    assert schedule["timezone"] == "+07:00"
    assert schedule["index_pattern"] == "logs-*"
    assert schedule["lookback_hours"] == 12
    assert schedule["max_results"] == 25
    assert schedule["enabled"] is True
    assert schedule["last_run_at"] is None
    assert schedule["playbook"]["slug"] == BOOK["slug"]
    next_run = _parse_dt(schedule["next_run_at"])
    # 09:00 in +07:00 is 02:00 UTC.
    assert (next_run.hour, next_run.minute, next_run.second) == (2, 0, 0)
    assert next_run > before
    assert next_run.weekday() < 5

    listed = client.get("/schedules", headers=AUTH)
    assert listed.status_code == 200
    assert [item["id"] for item in listed.json()] == [schedule["id"]]
    assert client.get(f"/schedules/{schedule['id']}", headers=AUTH).json()["id"] == schedule["id"]

    # Renaming does not move the next run.
    renamed = client.patch(
        f"/schedules/{schedule['id']}",
        json=_schedule_payload(
            playbook["id"],
            name="Renamed hunt",
            cron="0 9 * * mon-fri",
            timezone="+07:00",
            lookback_hours=12,
            max_results=25,
        ),
        headers=AUTH,
    )
    assert renamed.status_code == 200, renamed.text
    assert renamed.json()["name"] == "Renamed hunt"
    assert renamed.json()["next_run_at"] == schedule["next_run_at"]

    # Changing the cadence and timezone recomputes it; 09:00 UTC is a different slot
    # from 09:00 +07:00 (02:00 UTC), so this never coincides with the old next run.
    recadenced = client.patch(
        f"/schedules/{schedule['id']}",
        json=_schedule_payload(
            playbook["id"],
            name="Renamed hunt",
            cron="0 9 * * *",
            timezone="UTC",
            lookback_hours=12,
            max_results=25,
        ),
        headers=AUTH,
    )
    assert recadenced.status_code == 200, recadenced.text
    moved = _parse_dt(recadenced.json()["next_run_at"])
    assert moved != next_run
    assert (moved.hour, moved.minute, moved.second) == (9, 0, 0)

    # Disabling clears next_run_at; re-enabling schedules a new one.
    disabled = client.patch(
        f"/schedules/{schedule['id']}",
        json=_schedule_payload(
            playbook["id"],
            name="Renamed hunt",
            cron="0 9 * * *",
            timezone="UTC",
            enabled=False,
        ),
        headers=AUTH,
    )
    assert disabled.status_code == 200, disabled.text
    assert disabled.json()["next_run_at"] is None
    assert disabled.json()["enabled"] is False

    enabled = client.patch(
        f"/schedules/{schedule['id']}",
        json=_schedule_payload(
            playbook["id"],
            name="Renamed hunt",
            cron="0 9 * * *",
            timezone="UTC",
            enabled=True,
        ),
        headers=AUTH,
    )
    assert enabled.status_code == 200, enabled.text
    assert enabled.json()["next_run_at"] is not None

    assert client.delete(f"/schedules/{schedule['id']}", headers=AUTH).status_code == 204
    assert client.get(f"/schedules/{schedule['id']}", headers=AUTH).status_code == 404
    assert client.get("/schedules", headers=AUTH).json() == []


@pytest.mark.parametrize(
    ("override", "status", "fragment"),
    [
        ({"cron": "not a cron"}, 422, "cron"),
        ({"cron": "* * * *"}, 422, "five fields"),
        ({"cron": "0 0 31 2 *"}, 422, "no occurrence"),  # parses, but can never fire
        ({"timezone": "Asia/Jakarta"}, 422, "Timezone"),
        ({"index_pattern": "logs/*"}, 422, "index_pattern"),
        ({"index_pattern": "logs/../*"}, 422, "index_pattern"),
        ({"lookback_hours": 0}, 422, "lookback_hours"),
        ({"lookback_hours": 721}, 422, "lookback_hours"),
        ({"max_results": 0}, 422, "max_results"),
        ({"max_results": 1001}, 422, "max_results"),
        ({"name": ""}, 422, "name"),
        ({"name": "x" * 201}, 422, "name"),
        ({"playbook_id": 999}, 404, "Playbook not found"),
    ],
)
def test_schedule_validation(
    client: TestClient, override: dict, status: int, fragment: str
) -> None:
    playbook = _create_playbook(client)
    payload = _schedule_payload(playbook["id"])
    payload.update(override)
    response = client.post("/schedules", json=payload, headers=AUTH)
    assert response.status_code == status, response.text
    if fragment:
        assert fragment in response.text


def test_schedule_endpoints_are_404_for_unknown_ids(client: TestClient) -> None:
    assert client.get("/schedules/999", headers=AUTH).status_code == 404
    assert (
        client.patch("/schedules/999", json=_schedule_payload(1), headers=AUTH).status_code == 404
    )
    assert client.delete("/schedules/999", headers=AUTH).status_code == 404
    assert client.post("/schedules/999/run", headers=AUTH).status_code == 404
    assert client.get("/schedules/999/runs", headers=AUTH).status_code == 404
    assert client.get("/runs/999", headers=AUTH).status_code == 404


def test_manual_run_without_elastic_queries_creates_a_session_for_manual_work(
    client: TestClient,
) -> None:
    playbook = _create_playbook(
        client,
        slug="gt-manual-playbook",
        queries=[{"platform": "KQL", "query": "DeviceProcessEvents | take 1"}],
    )
    schedule = _create_schedule(client, playbook["id"], name="Manual-only schedule")
    original_next = schedule["next_run_at"]

    run = _run(client, schedule["id"])
    assert run["trigger"] == "manual"
    assert run["status"] == "completed"
    assert run["session_id"] is not None
    assert run["queries_executed"] == 0
    assert run["matched_total"] == 0
    assert run["evidence_created"] == 0
    assert run["error"] == ""
    assert "manual execution" in run["message"]
    assert _parse_dt(run["finished_at"]) >= _parse_dt(run["started_at"])

    session = client.get(f"/sessions/{run['session_id']}", headers=AUTH).json()
    assert session["title"] == "Hunt: Admin Share Hunt (Manual-only schedule)"
    assert session["analyst"] == "Scheduled Analyst"
    assert session["scope"] == "Windows servers"
    assert session["status"] == "running"  # analyst still has to work the steps
    assert len(session["steps"]) == 2
    assert session["evidence"] == []

    stored_schedule = client.get(f"/schedules/{schedule['id']}", headers=AUTH).json()
    assert stored_schedule["last_run_at"] is not None
    assert stored_schedule["next_run_at"] == original_next  # manual runs do not move cadence
    assert client.get(f"/runs/{run['id']}", headers=AUTH).json() == run

    # A second manual run is appended; history is newest first.
    second = _run(client, schedule["id"])
    assert second["id"] != run["id"]
    assert second["session_id"] != run["session_id"]
    history = client.get(f"/schedules/{schedule['id']}/runs", headers=AUTH).json()
    assert [item["id"] for item in history] == [second["id"], run["id"]]
    again = client.get(f"/schedules/{schedule['id']}", headers=AUTH).json()
    assert again["next_run_at"] == original_next


def test_elastic_run_stores_hits_as_evidence(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fake_elastic import FakeElasticServer, hit, search_response

    hits = [
        hit(
            doc_id=f"doc-{index}",
            source={
                "@timestamp": f"2026-12-24T10:0{index}:00Z",
                "event": {"category": "network"},
                "message": f"admin share access {index}",
            },
        )
        for index in range(1, 7)
    ]
    with FakeElasticServer(response=search_response(hits, total=42, took=11)) as server:
        configure_elastic(monkeypatch, server)
        playbook = _create_playbook(client)
        schedule = _create_schedule(
            client,
            playbook["id"],
            name="Hourly elastic hunt",
            index_pattern="logs-security",
            lookback_hours=12,
            max_results=5,
        )
        original_next = schedule["next_run_at"]
        run = _run(client, schedule["id"])

        assert run["status"] == "completed"
        assert run["error"] == ""
        assert run["queries_executed"] == 1
        assert run["matched_total"] == 42
        assert run["evidence_created"] == 5
        assert "42 hits matched, 5 stored as evidence" in run["message"]
        assert run["session_id"] is not None

        session = client.get(f"/sessions/{run['session_id']}", headers=AUTH).json()
        assert session["status"] == "completed"
        assert len(session["evidence"]) == 5
        first = session["evidence"][0]
        assert first["title"] == "Elasticsearch: logs-security/doc-1"
        assert first["artifact_ref"] == "elasticsearch://logs-security/doc-1"
        assert "event.category:network and file.path:(*\\\\C$\\\\*)" in first["note"]
        assert "admin share access 1" in first["note"]
        assert "matched total: 42" in first["note"]
        assert "lookback: 12h" in first["note"]
        assert "Hunt: Admin Share Hunt (Hourly elastic hunt)" == session["title"]

        [request] = server.requests
        assert request["path"] == (
            "/logs-security/_search?ignore_unavailable=true&allow_no_indices=true"
        )
        assert request["body"]["size"] == 5
        assert request["body"]["query"]["bool"]["filter"] == [
            {"range": {"@timestamp": {"gte": "now-12h", "lte": "now"}}}
        ]
        assert request["headers"]["Authorization"] == "ApiKey test-elastic-key"

        stored_schedule = client.get(f"/schedules/{schedule['id']}", headers=AUTH).json()
        assert stored_schedule["next_run_at"] == original_next
        assert stored_schedule["last_run_at"] is not None

        markdown = client.get(f"/sessions/{run['session_id']}/report.md", headers=AUTH).text
        assert "Elasticsearch: logs-security/doc-1" in markdown
        assert "admin share access 1" in markdown
        html = client.get(f"/sessions/{run['session_id']}/report.html", headers=AUTH).text
        assert "Elasticsearch: logs-security/doc-1" in html
        assert "admin share access 1" in html


def test_identical_hits_from_two_queries_are_stored_once(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fake_elastic import FakeElasticServer, hit, search_response

    response = search_response([hit(doc_id="shared-doc")], total=1)
    with FakeElasticServer(response=response) as server:
        configure_elastic(monkeypatch, server)
        playbook = _create_playbook(
            client,
            slug="gt-two-queries",
            queries=[
                {"platform": "Elastic", "query": "event.category:network"},
                {"platform": "Elasticsearch", "query": "user.name:admin"},
                {"platform": "KQL", "query": "ignored"},
            ],
        )
        schedule = _create_schedule(client, playbook["id"], max_results=10)
        run = _run(client, schedule["id"])
        assert run["status"] == "completed"
        assert run["queries_executed"] == 2
        assert run["matched_total"] == 2
        assert run["evidence_created"] == 1
        assert len(server.requests) == 2
        session = client.get(f"/sessions/{run['session_id']}", headers=AUTH).json()
        assert len(session["evidence"]) == 1


def test_elastic_failure_marks_run_failed_and_writes_no_evidence(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fake_elastic import FakeElasticServer

    error = {"error": {"type": "search_phase_execution_exception", "reason": "boom"}, "status": 500}
    with FakeElasticServer(status=500, response=error) as server:
        configure_elastic(monkeypatch, server)
        playbook = _create_playbook(client)
        schedule = _create_schedule(client, playbook["id"])
        run = _run(client, schedule["id"])

        assert run["status"] == "failed"
        assert run["error"] == "Elasticsearch returned HTTP 500: boom"
        assert run["evidence_created"] == 0
        assert run["finished_at"] is not None
        assert run["session_id"] is not None

        session = client.get(f"/sessions/{run['session_id']}", headers=AUTH).json()
        assert session["status"] == "running"  # left for the analyst to investigate
        assert session["evidence"] == []
        assert len(server.requests) == 1


def test_missing_or_unsafe_elastic_config_fails_cleanly(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "golek_elastic_url", None)
    monkeypatch.setattr(settings, "golek_elastic_allowed_hosts", "")
    playbook = _create_playbook(client)
    schedule = _create_schedule(client, playbook["id"])

    unconfigured = _run(client, schedule["id"])
    assert unconfigured["status"] == "failed"
    assert "not configured" in unconfigured["error"]

    # A URL set to a host that is not allowlisted is refused before any request.
    monkeypatch.setattr(settings, "golek_elastic_url", "http://127.0.0.1:9200")
    monkeypatch.setattr(settings, "golek_elastic_allowed_hosts", "es.example:9200")
    refused = _run(client, schedule["id"])
    assert refused["status"] == "failed"
    assert "GOLEK_ELASTIC_ALLOWED_HOSTS" in refused["error"]
    assert refused["session_id"] is not None


def test_query_count_and_length_limits_are_enforced_before_any_request(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fake_elastic import FakeElasticServer, search_response

    with FakeElasticServer(response=search_response([])) as server:
        configure_elastic(monkeypatch, server, golek_elastic_max_queries_per_run=2)
        many = _create_playbook(
            client,
            slug="gt-many-queries",
            queries=[{"platform": "Elastic", "query": f"a:{index}"} for index in range(3)],
        )
        schedule = _create_schedule(client, many["id"])
        run = _run(client, schedule["id"])
        assert run["status"] == "failed"
        assert "3 Elasticsearch queries; the limit is 2" in run["error"]
        assert server.requests == []

        configure_elastic(monkeypatch, server, golek_elastic_max_query_chars=20)
        long_query = _create_playbook(
            client,
            slug="gt-long-query",
            queries=[
                {"platform": "Elastic", "query": "a:b"},
                {"platform": "Elastic", "query": "a" * 25},
            ],
        )
        long_schedule = _create_schedule(client, long_query["id"])
        second = _run(client, long_schedule["id"])
        assert second["status"] == "failed"
        # Even the valid first query is not sent when a later query is invalid.
        assert "longer than 20 characters" in second["error"]
        assert server.requests == []


def test_tick_runs_due_schedules_once_and_advances_next_run(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, db: Session
) -> None:
    from fake_elastic import FakeElasticServer, hit, search_response

    response = search_response([hit(doc_id="tick-doc")], total=1)
    with FakeElasticServer(response=response) as server:
        configure_elastic(monkeypatch, server)
        playbook = _create_playbook(client)
        due = _create_schedule(client, playbook["id"], name="Due schedule", cron="*/5 * * * *")
        future = _create_schedule(client, playbook["id"], name="Future schedule", cron="0 0 1 1 *")
        paused = _create_schedule(
            client, playbook["id"], name="Paused schedule", cron="*/5 * * * *", enabled=False
        )
        _make_due(db, due["id"], datetime.now(UTC) - timedelta(minutes=2))

        before = datetime.now(UTC)
        tick = client.post("/schedules/tick", headers=AUTH)
        assert tick.status_code == 200, tick.text
        body = tick.json()
        assert body["busy"] is False
        assert body["ran"] == 1
        assert len(body["runs"]) == 1
        run = body["runs"][0]
        assert run["schedule_id"] == due["id"]
        assert run["trigger"] == "scheduled"
        assert run["status"] == "completed"
        assert run["evidence_created"] == 1
        assert run["session_id"] is not None
        assert len(server.requests) == 1

        session = client.get(f"/sessions/{run['session_id']}", headers=AUTH).json()
        assert session["status"] == "completed"
        assert [item["artifact_ref"] for item in session["evidence"]] == [
            "elasticsearch://logs-security/tick-doc"
        ]

        updated = client.get(f"/schedules/{due['id']}", headers=AUTH).json()
        next_run = _parse_dt(updated["next_run_at"])
        assert next_run > before
        assert next_run.minute % 5 == 0
        assert _parse_dt(updated["last_run_at"]) >= before - timedelta(seconds=1)

        assert client.get(f"/schedules/{future['id']}", headers=AUTH).json()["next_run_at"]
        assert client.get(f"/schedules/{paused['id']}", headers=AUTH).json()["next_run_at"] is None
        assert client.get(f"/schedules/{paused['id']}/runs", headers=AUTH).json() == []

        # The same slot is not run twice.
        second = client.post("/schedules/tick", headers=AUTH).json()
        assert second["ran"] == 0
        assert second["runs"] == []
        assert len(server.requests) == 1


def test_tick_records_failures_and_keeps_going(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, db: Session
) -> None:
    from fake_elastic import FakeElasticServer

    error = {"error": {"type": "search_phase_execution_exception", "reason": "boom"}, "status": 503}
    with FakeElasticServer(status=503, response=error) as server:
        configure_elastic(monkeypatch, server)
        playbook = _create_playbook(client)
        schedule = _create_schedule(client, playbook["id"])
        second_schedule = _create_schedule(client, playbook["id"], name="Second failing schedule")
        _make_due(db, schedule["id"], datetime.now(UTC) - timedelta(minutes=1))
        _make_due(db, second_schedule["id"], datetime.now(UTC) - timedelta(minutes=1))
        tick = client.post("/schedules/tick", headers=AUTH).json()
        assert tick["ran"] == 2
        assert [run["status"] for run in tick["runs"]] == ["failed", "failed"]
        for run in tick["runs"]:
            assert "HTTP 503: boom" in run["error"]
            assert run["session_id"] is not None
            session = client.get(f"/sessions/{run['session_id']}", headers=AUTH).json()
            assert session["status"] == "running"
            assert session["evidence"] == []
        assert len(server.requests) == 2
        # next_run_at moved forward even though the run failed; it will retry next slot.
        updated = client.get(f"/schedules/{schedule['id']}", headers=AUTH).json()
        assert _parse_dt(updated["next_run_at"]) > datetime.now(UTC) - timedelta(seconds=1)


def test_tick_reports_busy_instead_of_overlapping(client: TestClient, monkeypatch) -> None:
    acquired = scheduling._TICK_LOCK.acquire(blocking=False)
    assert acquired
    try:
        response = client.post("/schedules/tick", headers=AUTH)
        assert response.status_code == 200
        assert response.json()["busy"] is True
        assert response.json()["ran"] == 0
        assert response.json()["runs"] == []
    finally:
        scheduling._TICK_LOCK.release()


def test_playbook_with_schedules_cannot_be_deleted(client: TestClient, db: Session) -> None:
    playbook = _create_playbook(client)
    schedule = _create_schedule(client, playbook["id"])
    blocked = client.delete(f"/playbooks/{playbook['id']}", headers=AUTH)
    assert blocked.status_code == 409
    assert "hunt schedules" in blocked.json()["detail"]
    assert client.delete(f"/schedules/{schedule['id']}", headers=AUTH).status_code == 204
    assert client.delete(f"/playbooks/{playbook['id']}", headers=AUTH).status_code == 204


def test_deleting_a_schedule_keeps_sessions_and_removes_runs(
    client: TestClient, db: Session
) -> None:
    playbook = _create_playbook(
        client,
        slug="gt-delete-schedule",
        queries=[{"platform": "KQL", "query": "DeviceProcessEvents | take 1"}],
    )
    schedule = _create_schedule(client, playbook["id"])
    run = _run(client, schedule["id"])
    session_id = run["session_id"]

    assert client.delete(f"/schedules/{schedule['id']}", headers=AUTH).status_code == 204
    assert client.get(f"/runs/{run['id']}", headers=AUTH).status_code == 404
    assert db.query(HuntRun).filter(HuntRun.id == run["id"]).count() == 0
    assert client.get(f"/sessions/{session_id}", headers=AUTH).status_code == 200
    # The playbook is still protected by the session it produced.
    blocked = client.delete(f"/playbooks/{playbook['id']}", headers=AUTH)
    assert blocked.status_code == 409


def test_deleting_a_session_keeps_run_history_without_a_session(
    client: TestClient, db: Session
) -> None:
    playbook = _create_playbook(
        client,
        slug="gt-delete-session",
        queries=[{"platform": "KQL", "query": "DeviceProcessEvents | take 1"}],
    )
    schedule = _create_schedule(client, playbook["id"])
    run = _run(client, schedule["id"])
    session_id = run["session_id"]

    deleted = client.delete(f"/sessions/{session_id}", headers=AUTH)
    assert deleted.status_code == 204, deleted.text
    history = client.get(f"/runs/{run['id']}", headers=AUTH)
    assert history.status_code == 200
    assert history.json()["session_id"] is None
    assert history.json()["status"] == "completed"
    assert db.query(HuntRun).filter(HuntRun.id == run["id"]).count() == 1
    assert db.query(HuntRun).filter(HuntRun.session_id == session_id).count() == 0


def test_elastic_status_endpoint_reports_configuration_without_the_api_key(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from fake_elastic import FakeElasticServer

    with FakeElasticServer() as server:
        configure_elastic(monkeypatch, server, golek_elastic_api_key="do-not-return-me")
        response = client.get("/integrations/elasticsearch", headers=AUTH)
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["configured"] is True
        assert body["endpoint"] == server.url
        assert body["allowed_hosts"] == [server.host_entry]
        assert body["default_index"] == "logs-*"
        assert body["timeout_seconds"] == 2.0
        assert body["max_results"] == 50
        assert body["max_queries_per_run"] == 5
        assert body["max_query_chars"] == 1_000
        assert body["scheduler_enabled"] is False
        assert body["error"] is None
        assert "do-not-return-me" not in response.text

    monkeypatch.setattr(settings, "golek_elastic_url", None)
    monkeypatch.setattr(settings, "golek_elastic_allowed_hosts", "")
    monkeypatch.setattr(settings, "golek_elastic_api_key", None)
    unconfigured = client.get("/integrations/elasticsearch", headers=AUTH).json()
    assert unconfigured["configured"] is False
    assert unconfigured["endpoint"] is None


def test_schedule_roles(client: TestClient) -> None:
    for role in ("viewer", "analyst"):
        created = client.post(
            "/users",
            json={"username": role, "password": PASSWORD, "role": role},
            headers=AUTH,
        )
        assert created.status_code == 201, created.text

    def login(username: str) -> dict[str, str]:
        response = client.post("/auth/login", json={"username": username, "password": PASSWORD})
        assert response.status_code == 200, response.text
        return {"Authorization": f"Bearer {response.json()['token']}"}

    viewer, analyst = login("viewer"), login("analyst")
    playbook = _create_playbook(client)
    payload = _schedule_payload(playbook["id"])

    assert client.get("/schedules", headers=viewer).status_code == 200
    assert client.get("/integrations/elasticsearch", headers=viewer).status_code == 200
    assert client.post("/schedules", json=payload, headers=viewer).status_code == 403
    assert client.post("/schedules/tick", headers=viewer).status_code == 403

    schedule = client.post("/schedules", json=payload, headers=analyst)
    assert schedule.status_code == 201, schedule.text
    schedule_id = schedule.json()["id"]
    assert client.get(f"/schedules/{schedule_id}", headers=viewer).status_code == 200
    assert client.get(f"/schedules/{schedule_id}/runs", headers=viewer).status_code == 200
    assert (
        client.patch(f"/schedules/{schedule_id}", json=payload, headers=viewer).status_code == 403
    )
    assert client.post(f"/schedules/{schedule_id}/run", headers=viewer).status_code == 403
    assert client.delete(f"/schedules/{schedule_id}", headers=viewer).status_code == 403

    run = client.post(f"/schedules/{schedule_id}/run", headers=analyst)
    assert run.status_code == 201, run.text
    assert client.get(f"/runs/{run.json()['id']}", headers=viewer).status_code == 200
    assert client.delete(f"/schedules/{schedule_id}", headers=analyst).status_code == 204


def test_scheduler_settings_default_to_off_and_validate_bounds() -> None:
    default = Settings(_env_file=None, golek_api_token="test-token-0123456789")
    assert default.golek_scheduler_enabled is False
    assert default.golek_scheduler_interval_seconds == 60
    assert default.golek_elastic_index == "*"
    assert default.golek_elastic_timeout_seconds == 10.0
    assert default.golek_elastic_max_results == 100
    with pytest.raises(ValueError):
        Settings(
            _env_file=None,
            golek_api_token="test-token-0123456789",
            golek_scheduler_interval_seconds=1,
        )
    with pytest.raises(ValueError):
        Settings(
            _env_file=None,
            golek_api_token="test-token-0123456789",
            golek_elastic_timeout_seconds=31,
        )
    blank = Settings(
        _env_file=None,
        golek_api_token="test-token-0123456789",
        golek_elastic_url="  ",
        golek_elastic_api_key="  ",
    )
    assert blank.golek_elastic_url is None
    assert blank.golek_elastic_api_key is None


def test_scheduler_loop_runs_a_tick_and_stops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    async def run() -> None:
        stop_event = asyncio.Event()

        def fake_tick() -> int:
            calls.append("tick")
            stop_event.set()
            return 1

        monkeypatch.setattr(scheduling, "_tick_once", fake_tick)
        await asyncio.wait_for(scheduling.scheduler_loop(stop_event), timeout=2)

    asyncio.run(run())
    assert calls == ["tick"]
