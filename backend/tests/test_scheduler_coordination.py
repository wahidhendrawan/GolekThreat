"""Multi-replica scheduler coordination: database lease and conditional slot claim."""

from __future__ import annotations

from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from golekthreat import scheduling
from golekthreat.config import settings
from golekthreat.db import get_db
from golekthreat.main import app
from golekthreat.models import HuntSchedule, SchedulerLease

AUTH = {"Authorization": f"Bearer {settings.golek_api_token}"}
BOOK = {
    "slug": "gt-lease-playbook",
    "title": "Lease Coordination Hunt",
    "hypothesis": "A schedule must run once even when several API replicas tick.",
    "severity": "medium",
    "tactic": "Discovery",
    "technique": "System Information Discovery",
    "technique_id": "T1082",
    "data_sources": "Splunk or Elasticsearch telemetry",
    "expected_evidence": "One hunt session per due slot.",
    "false_positives": "Not applicable to the coordination test.",
    "response": "Review the single session created for the slot.",
    "steps": [{"title": "Review the run", "instruction": "Confirm one session was created."}],
    "queries": [{"platform": "KQL", "query": "DeviceProcessEvents | take 1"}],
}


@pytest.fixture()
def client(db: Session) -> Generator[TestClient, None, None]:
    app.dependency_overrides[get_db] = lambda: db
    yield TestClient(app)
    app.dependency_overrides.clear()


def _create_due_schedule(client: TestClient, db: Session) -> dict:
    playbook = client.post("/playbooks", json=BOOK, headers=AUTH)
    assert playbook.status_code == 201, playbook.text
    create = client.post(
        "/schedules",
        json={
            "playbook_id": playbook.json()["id"],
            "name": "Lease coordination schedule",
            "cron": "*/5 * * * *",
            "timezone": "UTC",
            "analyst": "Scheduled Analyst",
            "scope": "Test scope",
            "lookback_hours": 24,
            "max_results": 10,
            "enabled": True,
        },
        headers=AUTH,
    )
    assert create.status_code == 201, create.text
    schedule = create.json()
    row = db.get(HuntSchedule, schedule["id"])
    assert row is not None
    row.next_run_at = datetime.now(UTC) - timedelta(minutes=1)
    db.commit()
    return schedule


def _parse_dt(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def test_tick_reports_busy_when_another_replica_holds_the_lease(
    client: TestClient, db: Session
) -> None:
    schedule = _create_due_schedule(client, db)
    assert scheduling.acquire_tick_lease(db, "other-replica", ttl_seconds=300)
    try:
        busy = client.post("/schedules/tick", headers=AUTH)
        assert busy.status_code == 200, busy.text
        assert busy.json()["busy"] is True
        assert busy.json()["ran"] == 0
        assert busy.json()["runs"] == []
        assert client.get(f"/schedules/{schedule['id']}/runs", headers=AUTH).json() == []
        lease = db.get(SchedulerLease, scheduling.TICK_LEASE_NAME)
        assert lease is not None
        assert lease.owner == "other-replica"
    finally:
        db.rollback()
        scheduling.release_tick_lease(db, "other-replica")

    # Once the lease is released the same due slot is available again.
    tick = client.post("/schedules/tick", headers=AUTH)
    assert tick.status_code == 200, tick.text
    assert tick.json()["busy"] is False
    assert tick.json()["ran"] == 1
    assert db.query(SchedulerLease).count() == 0
    runs = client.get(f"/schedules/{schedule['id']}/runs", headers=AUTH).json()
    assert len(runs) == 1
    assert runs[0]["trigger"] == "scheduled"


def test_expired_lease_is_taken_over_and_released(client: TestClient, db: Session) -> None:
    _create_due_schedule(client, db)
    stale_now = datetime.now(UTC) - timedelta(minutes=10)
    assert scheduling.acquire_tick_lease(
        db, "crashed-replica", now=stale_now, ttl_seconds=60
    )
    tick = client.post("/schedules/tick", headers=AUTH)
    assert tick.status_code == 200, tick.text
    assert tick.json()["busy"] is False
    assert tick.json()["ran"] == 1
    assert db.query(SchedulerLease).count() == 0


def test_lease_acquire_renew_and_release_are_owner_scoped(db: Session) -> None:
    assert scheduling.acquire_tick_lease(db, "replica-a", ttl_seconds=120)
    assert not scheduling.acquire_tick_lease(db, "replica-b", ttl_seconds=120)
    lease = db.get(SchedulerLease, scheduling.TICK_LEASE_NAME)
    assert lease is not None
    assert lease.owner == "replica-a"

    assert not scheduling.renew_tick_lease(db, "replica-b", ttl_seconds=120)
    assert scheduling.renew_tick_lease(db, "replica-a", ttl_seconds=600)
    db.refresh(lease)
    assert lease.owner == "replica-a"

    assert not scheduling.release_tick_lease(db, "replica-b")
    assert scheduling.release_tick_lease(db, "replica-a")
    assert db.query(SchedulerLease).count() == 0

    # An expired lease can be taken over by another owner.
    assert scheduling.acquire_tick_lease(db, "replica-a", now=datetime.now(UTC) - timedelta(hours=1))
    assert scheduling.acquire_tick_lease(db, "replica-b")
    lease = db.get(SchedulerLease, scheduling.TICK_LEASE_NAME)
    assert lease is not None
    assert lease.owner == "replica-b"
    assert scheduling.release_tick_lease(db, "replica-b")


def test_conditional_claim_rejects_a_stale_replica(client: TestClient, db: Session) -> None:
    schedule = _create_due_schedule(client, db)
    row = db.get(HuntSchedule, schedule["id"])
    assert row is not None
    due = datetime.now(UTC) - timedelta(minutes=1)
    row.next_run_at = due
    db.commit()
    first_next = due + timedelta(minutes=5)
    second_next = due + timedelta(minutes=10)
    now = datetime.now(UTC)

    # Replica A loaded the slot while it was due and claims it.
    replica_a = SimpleNamespace(id=schedule["id"], next_run_at=due)
    assert scheduling._claim_schedule(db, replica_a, first_next, now)
    db.commit()

    # Replica B still has the old due time in memory; its update matches no row.
    replica_b = SimpleNamespace(id=schedule["id"], next_run_at=due)
    assert not scheduling._claim_schedule(db, replica_b, second_next, now)
    db.rollback()

    fresh = db.get(HuntSchedule, schedule["id"])
    assert fresh is not None
    assert _parse_dt(fresh.next_run_at.isoformat()) == _parse_dt(first_next.isoformat())


def test_conditional_claim_skips_a_disabled_schedule(client: TestClient, db: Session) -> None:
    schedule = _create_due_schedule(client, db)
    row = db.get(HuntSchedule, schedule["id"])
    assert row is not None
    due = row.next_run_at
    assert due is not None
    row.enabled = False
    db.commit()
    stale = SimpleNamespace(id=schedule["id"], next_run_at=due)
    assert not scheduling._claim_schedule(
        db, stale, datetime.now(UTC) + timedelta(minutes=5), datetime.now(UTC)
    )
    db.rollback()


def test_tick_releases_the_lease_even_though_a_manual_run_has_no_queries(
    client: TestClient, db: Session
) -> None:
    schedule = _create_due_schedule(client, db)
    tick = client.post("/schedules/tick", headers=AUTH).json()
    assert tick["ran"] == 1
    assert db.query(SchedulerLease).count() == 0
    assert client.get(f"/schedules/{schedule['id']}/runs", headers=AUTH).json()[0][
        "status"
    ] == "completed"
