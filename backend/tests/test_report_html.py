from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from golekthreat.config import settings
from golekthreat.db import get_db
from golekthreat.main import app

AUTH = {"Authorization": f"Bearer {settings.golek_api_token}"}
PASSWORD = "correct-horse-battery"
PLAYBOOK = {
    "slug": "gt-html-test",
    "title": "RDP Brute Force Hunt",
    "hypothesis": "Repeated failed RDP logons precede a successful session.",
    "severity": "high",
    "tactic": "Credential Access",
    "technique": "Brute Force: Password Guessing",
    "technique_id": "T1110.001",
    "data_sources": "Windows Security event logs",
    "expected_evidence": "4625 failures followed by a 4624 success.",
    "false_positives": "Vulnerability scanners and forgotten passwords.",
    "response": "Isolate the host and reset credentials.",
    "steps": [
        {"title": "Review 4625 failures", "instruction": "Group failures by source IP."},
        {"title": "Correlate successful logons", "instruction": "Check for a later 4624."},
    ],
    "queries": [{"platform": "KQL", "query": "SecurityEvent | where EventID == 4625"}],
}


@pytest.fixture()
def client(db: Session) -> Generator[TestClient, None, None]:
    app.dependency_overrides[get_db] = lambda: db
    yield TestClient(app)
    app.dependency_overrides.clear()


def _create_session(client: TestClient, playbook: dict | None = None) -> dict:
    payload = playbook or PLAYBOOK
    created = client.post("/playbooks", json=payload, headers=AUTH)
    assert created.status_code == 201, created.text
    session = client.post(
        "/sessions",
        json={
            "playbook_id": created.json()["id"],
            "analyst": "Analyst Test",
            "scope": "DC01 and jump hosts",
        },
        headers=AUTH,
    )
    assert session.status_code == 201, session.text
    return session.json()


def test_html_report_renders_session_content_and_download_headers(client: TestClient) -> None:
    session = _create_session(client)
    updated = client.patch(
        f"/sessions/{session['id']}",
        json={
            "title": "Hunt: RDP brute force - week 51",
            "analyst": "Analyst Test",
            "scope": "DC01 and jump hosts",
            "status": "completed",
        },
        headers=AUTH,
    )
    assert updated.status_code == 200
    step = session["steps"][0]["id"]
    assert (
        client.patch(
            f"/session-steps/{step}",
            json={"status": "evidence_found", "notes": "Three failures, then one success."},
            headers=AUTH,
        ).status_code
        == 200
    )
    evidence = client.post(
        f"/sessions/{session['id']}/evidence",
        json={
            "title": "RDP event export",
            "note": "Three failed logons followed by a successful one from 203.0.113.5.",
            "artifact_ref": "hunt-2026-0617.json",
        },
        headers=AUTH,
    )
    assert evidence.status_code == 201

    response = client.get(f"/sessions/{session['id']}/report.html", headers=AUTH)
    assert response.status_code == 200
    assert response.headers["content-type"] == "text/html; charset=utf-8"
    assert (
        response.headers["content-disposition"]
        == f'attachment; filename="golekthreat-session-{session["id"]}.html"'
    )
    html = response.text
    assert html.startswith("<!doctype html>")
    assert "<title>Hunt: RDP brute force - week 51 - GolekThreat report</title>" in html
    assert "Hunt: RDP brute force - week 51" in html
    assert "Analyst Test" in html
    assert "DC01 and jump hosts" in html
    assert "Credential Access" in html
    assert "T1110.001" in html
    assert "Repeated failed RDP logons precede a successful session." in html
    assert "Review 4625 failures" in html
    assert "Group failures by source IP." in html
    assert "evidence found" in html
    assert "Three failures, then one success." in html
    assert "RDP event export" in html
    assert "hunt-2026-0617.json" in html
    assert "4625 failures followed by a 4624 success." in html
    assert "Vulnerability scanners and forgotten passwords." in html
    assert "Isolate the host and reset credentials." in html
    assert "@media print" in html
    assert "<script" not in html.lower()
    assert "http://" not in html and "https://" not in html  # self-contained, offline friendly

    # The Markdown report still works next to the HTML export.
    markdown = client.get(f"/sessions/{session['id']}/report.md", headers=AUTH)
    assert markdown.status_code == 200
    assert "Hunt: RDP brute force - week 51" in markdown.text


def test_html_report_escapes_untrusted_text(client: TestClient) -> None:
    payload = PLAYBOOK | {
        "slug": "gt-html-escape",
        "title": '<script>alert("title")</script>',
        "hypothesis": '<img src=x onerror="alert(1)">',
        "steps": [
            {"title": "</h1><script>alert(2)</script>", "instruction": "<b>not bold</b>"},
        ],
    }
    session = _create_session(client, payload)
    assert (
        client.patch(
            f"/sessions/{session['id']}",
            json={
                "title": '<script>alert("session")</script>',
                "analyst": "<b>analyst</b>",
                "scope": "<i>scope</i>",
                "status": "running",
            },
            headers=AUTH,
        ).status_code
        == 200
    )
    assert (
        client.patch(
            f"/session-steps/{session['steps'][0]['id']}",
            json={"status": "running", "notes": "<svg onload=alert(3)>"},
            headers=AUTH,
        ).status_code
        == 200
    )
    created_evidence = client.post(
        f"/sessions/{session['id']}/evidence",
        json={
            "title": "<iframe src=evil>",
            "note": "<script>alert(4)</script>",
            "artifact_ref": "<img onerror=alert(5)>",
        },
        headers=AUTH,
    )
    assert created_evidence.status_code == 201

    html = client.get(f"/sessions/{session['id']}/report.html", headers=AUTH).text
    for raw in (
        '<script>alert("session")</script>',
        "<script>alert(2)</script>",
        '<img src=x onerror="alert(1)">',
        "<svg onload=alert(3)>",
        "<iframe src=evil>",
        "<script>alert(4)</script>",
        "<img onerror=alert(5)>",
        "<b>not bold</b>",
    ):
        assert raw not in html
    assert "&lt;script&gt;alert(&#34;session&#34;)&lt;/script&gt;" in html
    assert "&lt;img src=x onerror=&#34;alert(1)&#34;&gt;" in html
    assert "&lt;svg onload=alert(3)&gt;" in html
    assert "&lt;iframe src=evil&gt;" in html
    assert "&lt;b&gt;not bold&lt;/b&gt;" in html


def test_html_report_handles_empty_steps_and_evidence(client: TestClient) -> None:
    session = _create_session(client, PLAYBOOK | {"slug": "gt-html-empty", "steps": []})
    html = client.get(f"/sessions/{session['id']}/report.html", headers=AUTH).text
    assert "No steps recorded." in html
    assert "No evidence recorded." in html


def test_html_report_is_404_for_unknown_session(client: TestClient) -> None:
    response = client.get("/sessions/999/report.html", headers=AUTH)
    assert response.status_code == 404
    assert response.json()["detail"] == "Hunt session not found"


def test_html_report_is_available_to_viewers(client: TestClient) -> None:
    session = _create_session(client)
    created = client.post(
        "/users",
        json={"username": "viewer", "password": PASSWORD, "role": "viewer"},
        headers=AUTH,
    )
    assert created.status_code == 201
    login = client.post("/auth/login", json={"username": "viewer", "password": PASSWORD})
    assert login.status_code == 200
    headers = {"Authorization": f"Bearer {login.json()['token']}"}
    response = client.get(f"/sessions/{session['id']}/report.html", headers=headers)
    assert response.status_code == 200
    assert PLAYBOOK["title"] in response.text
