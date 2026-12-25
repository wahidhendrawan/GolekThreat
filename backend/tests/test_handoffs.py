"""ThreatDock case handoff receiver: auth, idempotency, validation and mapping."""

from __future__ import annotations

import json
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from golekthreat.config import settings
from golekthreat.db import get_db
from golekthreat.main import app
from golekthreat.models import CaseHandoff, HuntSession, Playbook

AUTH = {"Authorization": f"Bearer {settings.golek_api_token}"}
PASSWORD = "correct-horse-battery"
CASE_KEY = "TD-20261224-A1B2C3"
HANDOFF_TOKEN = "handoff-secret-0123456789"


@pytest.fixture()
def client(db: Session) -> Generator[TestClient, None, None]:
    app.dependency_overrides[get_db] = lambda: db
    yield TestClient(app)
    app.dependency_overrides.clear()


def make_envelope(**overrides) -> dict:
    from test_findings_import import make_bundle

    handoff = {
        "version": "1.0",
        "case_key": CASE_KEY,
        "title": "CVE-2026-1111",
        "destination": "golekthreat",
        "notes": "Escalated from triage",
        "severity": "critical",
        "created_at": "2026-12-24T12:00:00.000Z",
        "created_by": "Test Analyst",
        "alert_count": 2,
        "source_alert_ids": [42, 43],
        "summary": {"total": 2},
        "filters": {"group_key": "cve:CVE-2026-1111"},
        "source": {
            "tool": "ThreatDock",
            "version": "1.0.0",
            "url": "https://github.com/wahidhendrawan/ThreatDock",
        },
    }
    handoff.update(overrides.pop("handoff", {}))
    envelope = {
        "event": "threatdock.case.handoff",
        "handoff": handoff,
        "bundle": make_bundle(),
    }
    envelope.update(overrides)
    return envelope


def _empty_bundle() -> dict:
    return {
        "schema_version": "0.1",
        "generated_at": "2026-12-24T00:00:00Z",
        "source": {"tool": "ThreatDock", "version": "1.0.0"},
        "findings": [],
        "evidence": [],
        "summary": {
            "total": 0,
            "by_status": {
                "open": 0,
                "triaged": 0,
                "in_progress": 0,
                "resolved": 0,
                "accepted": 0,
                "false_positive": 0,
            },
            "by_severity": {"info": 0, "low": 0, "medium": 0, "high": 0, "critical": 0},
        },
    }


def _login(client: TestClient, username: str, role: str) -> dict[str, str]:
    created = client.post(
        "/users",
        json={"username": username, "password": PASSWORD, "role": role},
        headers=AUTH,
    )
    assert created.status_code == 201, created.text
    response = client.post("/auth/login", json={"username": username, "password": PASSWORD})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['token']}"}


def test_handoff_creates_case_session_and_evidence_once(client: TestClient, db: Session) -> None:
    from test_findings_import import CRITICAL_ID, HIGH_ID

    first = client.post(
        "/integrations/threatdock/handoffs", json=make_envelope(), headers=AUTH
    )
    assert first.status_code == 201, first.text
    created = first.json()
    assert created["status"] == "created"
    assert created["case_key"] == CASE_KEY
    assert created["source"] == "ThreatDock"
    assert created["destination"] == "golekthreat"
    assert created["severity"] == "critical"
    assert created["title"] == "CVE-2026-1111"
    assert created["findings_total"] == 2
    assert created["evidence_created"] == 2
    assert created["evidence_skipped"] == 0
    assert created["received_by"] == "api-token"
    assert created["session_id"] is not None
    session_id = created["session_id"]

    session = client.get(f"/sessions/{session_id}", headers=AUTH)
    assert session.status_code == 200, session.text
    body = session.json()
    assert body["title"] == f"ThreatDock {CASE_KEY}: CVE-2026-1111"
    assert body["analyst"] == "Test Analyst"
    assert body["status"] == "running"
    assert CASE_KEY in body["scope"]
    assert "destination: golekthreat" in body["scope"]
    assert "source alerts: 2" in body["scope"]
    assert "source alert ids: 42, 43" in body["scope"]
    assert "notes: Escalated from triage" in body["scope"]
    assert body["playbook"]["slug"] == "threatdock-case-handoff"
    assert [step["title"] for step in body["steps"]] == [
        "Review the handoff bundle",
        "Validate affected assets and indicators",
        "Record triage and response",
    ]
    assert [item["artifact_ref"] for item in body["evidence"]] == [
        f"security-findings:{CRITICAL_ID}",
        f"security-findings:{HIGH_ID}",
    ]
    assert body["evidence"][0]["title"] == (
        "[critical] Cloud Storage bucket IAM is not public"
    )
    assert "public_members=allUsers" in body["evidence"][0]["note"]

    # The dedicated handoff playbook is created once and has no executable queries.
    playbooks = client.get("/playbooks", headers=AUTH).json()
    handoff_playbooks = [item for item in playbooks if item["slug"] == "threatdock-case-handoff"]
    assert len(handoff_playbooks) == 1
    assert handoff_playbooks[0]["queries"] == []
    assert handoff_playbooks[0]["severity"] == "high"

    # A redelivered webhook is idempotent by case_key.
    duplicate = client.post(
        "/integrations/threatdock/handoffs", json=make_envelope(), headers=AUTH
    )
    assert duplicate.status_code == 200, duplicate.text
    again = duplicate.json()
    assert again["status"] == "duplicate"
    assert again["id"] == created["id"]
    assert again["session_id"] == session_id
    assert db.query(CaseHandoff).count() == 1
    assert db.query(HuntSession).count() == 1
    assert db.query(Playbook).filter(Playbook.slug == "threatdock-case-handoff").count() == 1

    # A later delivery with the same case key does not overwrite the stored case.
    changed = client.post(
        "/integrations/threatdock/handoffs",
        json=make_envelope(
            handoff={"title": "Changed title", "notes": "Changed notes"},
            bundle=_empty_bundle(),
        ),
        headers=AUTH,
    )
    assert changed.status_code == 200, changed.text
    assert changed.json()["title"] == "CVE-2026-1111"
    assert changed.json()["session_id"] == session_id
    stored = client.get(f"/integrations/threatdock/handoffs/{CASE_KEY}", headers=AUTH)
    assert stored.status_code == 200, stored.text
    detail = stored.json()
    assert detail["payload"]["handoff"]["notes"] == "Escalated from triage"
    assert detail["payload"]["event"] == "threatdock.case.handoff"
    assert detail["payload"]["bundle"]["summary"]["total"] == 2

    listed = client.get("/integrations/threatdock/handoffs", headers=AUTH)
    assert listed.status_code == 200, listed.text
    assert [item["case_key"] for item in listed.json()] == [CASE_KEY]
    assert "payload" not in listed.json()[0]
    assert client.get("/integrations/threatdock/handoffs/TD-UNKNOWN", headers=AUTH).status_code == 404


def test_handoff_accepts_empty_bundle_and_defaults(client: TestClient) -> None:
    envelope = make_envelope(
        handoff={
            "case_key": "TD-20261224-EMPTY1",
            "title": "Empty handoff",
            "notes": None,
            "severity": None,
            "created_by": None,
            "alert_count": 0,
            "source_alert_ids": [],
            "source": None,
        },
        bundle=_empty_bundle(),
    )
    response = client.post("/integrations/threatdock/handoffs", json=envelope, headers=AUTH)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["findings_total"] == 0
    assert body["evidence_created"] == 0
    assert body["severity"] is None
    assert body["source"] == "ThreatDock"  # falls back to the bundle source tool
    session = client.get(f"/sessions/{body['session_id']}", headers=AUTH).json()
    assert session["analyst"] == "ThreatDock"
    assert session["evidence"] == []
    assert session["scope"] == "ThreatDock case TD-20261224-EMPTY1 | destination: golekthreat"


def test_handoff_auth_requires_analyst_or_dedicated_token(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = make_envelope()
    assert client.post("/integrations/threatdock/handoffs", json=payload).status_code == 401
    assert (
        client.post(
            "/integrations/threatdock/handoffs",
            json=payload,
            headers={"Authorization": "Bearer wrong-token"},
        ).status_code
        == 401
    )

    viewer = _login(client, "handoff-viewer", "viewer")
    analyst = _login(client, "handoff-analyst", "analyst")
    assert (
        client.post("/integrations/threatdock/handoffs", json=payload, headers=viewer).status_code
        == 403
    )
    assert (
        client.post(
            "/integrations/threatdock/handoffs",
            json=payload | {"handoff": payload["handoff"] | {"case_key": "TD-20261224-ANALYS"}},
            headers=analyst,
        ).status_code
        == 201
    )
    assert (
        client.get("/integrations/threatdock/handoffs", headers=viewer).status_code == 200
    )

    # A dedicated token is analyst-scoped and only accepted by the receiver route.
    monkeypatch.setattr(settings, "golek_threatdock_handoff_token", HANDOFF_TOKEN)
    dedicated = {"Authorization": f"Bearer {HANDOFF_TOKEN}"}
    second = client.post(
        "/integrations/threatdock/handoffs",
        json=make_envelope(handoff={"case_key": "TD-20261224-TOKEN1"}),
        headers=dedicated,
    )
    assert second.status_code == 201, second.text
    assert second.json()["received_by"] == "threatdock-handoff"
    assert client.post("/playbooks", json={"slug": "x"}, headers=dedicated).status_code == 401
    assert client.get("/integrations/threatdock/handoffs", headers=dedicated).status_code == 401
    assert client.get("/integrations/elasticsearch", headers=dedicated).status_code == 401
    assert (
        client.post(
            "/integrations/threatdock/handoffs",
            json=make_envelope(handoff={"case_key": "TD-20261224-TOKEN2"}),
            headers={"Authorization": "Bearer not-the-handoff-token"},
        ).status_code
        == 401
    )


@pytest.mark.parametrize(
    ("mutate", "fragment"),
    [
        (lambda e: e.update(event="threatdock.case.other"), "event"),
        (lambda e: e.pop("handoff"), "handoff"),
        (lambda e: e.update(bundle="not-an-object"), "bundle"),
        (lambda e: e["handoff"].update(case_key="bad key"), "case_key"),
        (lambda e: e["handoff"].update(case_key="x"), "case_key"),
        (lambda e: e["handoff"].update(version="2.0"), "version"),
        (lambda e: e["handoff"].update(created_at="2026-12-24T12:00:00"), "UTC offset"),
        (lambda e: e["handoff"].update(created_at="not-a-date"), "RFC 3339"),
        (lambda e: e["handoff"].update(alert_count=501), "alert_count"),
        (lambda e: e["handoff"].update(source_alert_ids=[0]), "source_alert_ids"),
        (lambda e: e["handoff"].update(title="   "), "title"),
        (lambda e: e["handoff"].update(notes="x" * 2001), "notes"),
        (lambda e: e.pop("event"), "event"),
    ],
)
def test_handoff_envelope_validation(client: TestClient, mutate, fragment: str) -> None:
    envelope = make_envelope()
    mutate(envelope)
    response = client.post("/integrations/threatdock/handoffs", json=envelope, headers=AUTH)
    assert response.status_code == 422, response.text
    assert fragment in response.text
    assert client.get("/integrations/threatdock/handoffs", headers=AUTH).json() == []


def test_invalid_bundle_writes_nothing(client: TestClient, db: Session) -> None:
    bad = make_envelope()
    bad["bundle"]["summary"]["total"] = 99
    response = client.post("/integrations/threatdock/handoffs", json=bad, headers=AUTH)
    assert response.status_code == 422, response.text
    assert "Invalid security-findings bundle" in response.json()["detail"]
    assert "summary.total" in response.json()["detail"]
    assert db.query(CaseHandoff).count() == 0
    assert db.query(HuntSession).count() == 0
    assert db.query(Playbook).count() == 0


def test_handoff_ignores_unknown_envelope_fields(client: TestClient) -> None:
    envelope = make_envelope(
        handoff={"case_key": "TD-20261224-EXTRA1", "future_field": "ignored"},
        future_top_level={"anything": True},
    )
    response = client.post("/integrations/threatdock/handoffs", json=envelope, headers=AUTH)
    assert response.status_code == 201, response.text
    assert response.json()["case_key"] == "TD-20261224-EXTRA1"


def test_deleting_the_session_keeps_the_case_trail(client: TestClient) -> None:
    created = client.post(
        "/integrations/threatdock/handoffs",
        json=make_envelope(handoff={"case_key": "TD-20261224-TRAIL1"}),
        headers=AUTH,
    ).json()
    session_id = created["session_id"]
    assert client.delete(f"/sessions/{session_id}", headers=AUTH).status_code == 204
    detail = client.get("/integrations/threatdock/handoffs/TD-20261224-TRAIL1", headers=AUTH)
    assert detail.status_code == 200, detail.text
    assert detail.json()["session_id"] is None
    assert detail.json()["payload"]["bundle"]["summary"]["total"] == 2
    assert client.get(f"/sessions/{session_id}", headers=AUTH).status_code == 404


def test_payload_built_by_threatdock_build_handoff_is_accepted(client: TestClient) -> None:
    """Compatibility check against a payload produced by ThreatDock's own helper."""
    fixture = Path(__file__).parent / "fixtures" / "threatdock-handoff.json"
    payload = json.loads(fixture.read_text(encoding="utf-8"))
    assert payload["handoff"]["source"]["name"] == "ThreatDock"

    response = client.post("/integrations/threatdock/handoffs", json=payload, headers=AUTH)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["case_key"] == "TD-20261224-9B6975"
    assert body["source"] == "ThreatDock"
    assert body["title"] == "CVE-2026-1111"
    assert body["findings_total"] == 2
    assert body["evidence_created"] == 2
    session = client.get(f"/sessions/{body['session_id']}", headers=AUTH).json()
    assert [item["artifact_ref"] for item in session["evidence"]] == [
        "security-findings:threatdock:alert:abdcd908502fd720",
        "security-findings:threatdock:alert:f5c3885a3bb5b8e3",
    ]
    assert "CVE-2026-1111" in session["evidence"][0]["note"]
    assert "GHSA-abcd-efgh-ijkl" in session["evidence"][1]["note"]
