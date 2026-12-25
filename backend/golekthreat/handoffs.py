"""Inbound ThreatDock case handoff receiver.

ThreatDock delivers ``threatdock.case.handoff`` webhooks: a case envelope around a
``security-findings`` v0.1 bundle (see
https://github.com/wahidhendrawan/ThreatDock/blob/main/docs/ALERT_TRIAGE_HANDOFF.md).
GolekThreat validates the envelope and bundle, stores the case under its
``case_key`` and turns the findings into evidence on a new hunt session driven by
a dedicated handoff playbook.

The receiver is idempotent by ``case_key``: a redelivered webhook returns the
stored case and its session instead of creating duplicates. The full envelope is
kept as JSON for the audit trail; the original bundle remains the source of
truth.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any, Literal
from urllib.parse import urlsplit

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload

from .auth import Principal
from .findings_io import BundleValidationError, parse_bundle_import
from .models import (
    CaseHandoff,
    EvidenceItem,
    HuntSession,
    Playbook,
    PlaybookStep,
    SessionStatus,
    SessionStep,
    Severity,
)
from .schemas import TEXT
from .services import get_playbook

EVENT_NAME = "threatdock.case.handoff"
HANDOFF_PLAYBOOK_SLUG = "threatdock-case-handoff"
HANDOFF_MAX_CHARS = 2_500_000
HANDOFF_CASE_KEY_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,119}$"
MAX_TITLE_CHARS = 220
MAX_SESSION_ANALYST_CHARS = 120
MAX_SOURCE_CHARS = 80
MAX_ANALYST_CHARS = 120
TRUNCATION_MARKER = "... [truncated]"
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

HANDOFF_PLAYBOOK = {
    "title": "ThreatDock Case Handoff",
    "hypothesis": (
        "A ThreatDock alert handoff identifies findings that need triage and hunting follow-up."
    ),
    "severity": Severity.high,
    "tactic": "Discovery",
    "technique": "System Information Discovery",
    "technique_id": "T1082",
    "data_sources": "ThreatDock handoff bundle and linked alert findings",
    "expected_evidence": (
        "Validated findings from the handoff bundle, affected assets and alert snapshots."
    ),
    "false_positives": "Alerts already triaged, suppressed or accepted by the SOC.",
    "response": (
        "Review each imported finding, validate the affected assets and record triage decisions."
    ),
    "steps": [
        (
            "Review the handoff bundle",
            "Compare the imported findings with the ThreatDock case notes and source alerts.",
        ),
        (
            "Validate affected assets and indicators",
            "Confirm the assets, CVEs and alert context before escalating or closing.",
        ),
        (
            "Record triage and response",
            "Update step notes and evidence with the decision and next actions.",
        ),
    ],
}


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _clip(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    if limit <= len(TRUNCATION_MARKER):
        return text[:limit]
    return text[: limit - len(TRUNCATION_MARKER)].rstrip() + TRUNCATION_MARKER


def _validate_timestamp(value: str) -> str:
    text = value.strip() if isinstance(value, str) else ""
    if not text:
        raise ValueError("must be a non-empty RFC 3339 timestamp")
    candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        raise ValueError("must be an RFC 3339 timestamp with a UTC offset") from None
    if parsed.tzinfo is None:
        raise ValueError("must include a UTC offset")
    return text


def _validate_uri(value: str) -> str:
    parsed = urlsplit(value)
    if not parsed.scheme or any(char.isspace() for char in value):
        raise ValueError("must be an absolute URI")
    return value


def _strip_required(value: str) -> str:
    stripped = value.strip() if isinstance(value, str) else value
    if not stripped:
        raise ValueError("must not be empty")
    return stripped


def _strip_optional(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


class ThreatDockHandoffSource(BaseModel):
    """Tool metadata from the handoff envelope; unknown fields are ignored.

    ThreatDock's documented envelope uses ``tool``; its ``buildHandoff`` helper
    currently serialises the tool metadata object with ``name``. Both are accepted.
    """

    model_config = ConfigDict(extra="ignore")

    name: str | None = Field(default=None, min_length=1, max_length=128)
    tool: str | None = Field(default=None, min_length=1, max_length=128)
    version: str | None = Field(default=None, min_length=1, max_length=64)
    url: str | None = Field(default=None, min_length=1, max_length=2048)

    @model_validator(mode="after")
    def _needs_a_tool_name(self):
        if not (self.name or self.tool):
            raise ValueError("source must include tool or name")
        return self

    @field_validator("url")
    @classmethod
    def _url(cls, value: str | None) -> str | None:
        return None if value is None else _validate_uri(value)

    @property
    def tool_name(self) -> str:
        return self.tool or self.name or "ThreatDock"


class ThreatDockCaseHandoff(BaseModel):
    """The ``handoff`` block: case-level context around the findings bundle."""

    model_config = ConfigDict(extra="ignore")

    version: Literal["1.0"]
    case_key: str = Field(min_length=3, max_length=120, pattern=HANDOFF_CASE_KEY_PATTERN)
    title: str = Field(min_length=1, max_length=200)
    destination: str = Field(default="golekthreat", min_length=1, max_length=80)
    notes: str | None = Field(default=None, max_length=2000)
    severity: Literal["info", "low", "medium", "high", "critical"] | None = None
    created_at: str
    created_by: str | None = Field(default=None, max_length=200)
    alert_count: int = Field(default=0, ge=0, le=500)
    source_alert_ids: list[int] = Field(default_factory=list, max_length=500)
    summary: dict[str, Any] | None = None
    filters: dict[str, Any] | None = None
    source: ThreatDockHandoffSource | None = None

    @field_validator("title", "destination")
    @classmethod
    def _required_text(cls, value: str) -> str:
        return _strip_required(value)

    @field_validator("destination")
    @classmethod
    def _destination_lower(cls, value: str) -> str:
        return value.lower()

    @field_validator("notes", "created_by")
    @classmethod
    def _optional_text(cls, value: str | None) -> str | None:
        return _strip_optional(value)

    @field_validator("created_at")
    @classmethod
    def _created_at(cls, value: str) -> str:
        return _validate_timestamp(value)

    @field_validator("source_alert_ids")
    @classmethod
    def _alert_ids(cls, values: list[int]) -> list[int]:
        if any(isinstance(value, bool) or value <= 0 for value in values):
            raise ValueError("source_alert_ids must contain positive integers")
        return values


class ThreatDockHandoffEnvelope(BaseModel):
    """Request body delivered by ThreatDock for ``threatdock.case.handoff``."""

    model_config = ConfigDict(extra="ignore")

    event: Literal["threatdock.case.handoff"]
    handoff: ThreatDockCaseHandoff
    bundle: dict[str, Any]

    @model_validator(mode="after")
    def _payload_size(self):
        encoded = json.dumps(self.model_dump(), ensure_ascii=False, separators=(",", ":"))
        if len(encoded) > HANDOFF_MAX_CHARS:
            raise ValueError(f"handoff payload is larger than {HANDOFF_MAX_CHARS} characters")
        return self


def ensure_handoff_playbook(db: Session) -> Playbook:
    """Return the dedicated handoff playbook, creating it once on first use."""
    existing = (
        db.query(Playbook)
        .options(joinedload(Playbook.steps), joinedload(Playbook.queries))
        .filter(Playbook.slug == HANDOFF_PLAYBOOK_SLUG)
        .first()
    )
    if existing is not None:
        return existing

    playbook = Playbook(
        slug=HANDOFF_PLAYBOOK_SLUG,
        **{key: value for key, value in HANDOFF_PLAYBOOK.items() if key != "steps"},
    )
    for position, (title, instruction) in enumerate(HANDOFF_PLAYBOOK["steps"], start=1):
        playbook.steps.append(
            PlaybookStep(position=position, title=title, instruction=instruction)
        )
    db.add(playbook)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        existing = (
            db.query(Playbook)
            .options(joinedload(Playbook.steps), joinedload(Playbook.queries))
            .filter(Playbook.slug == HANDOFF_PLAYBOOK_SLUG)
            .first()
        )
        if existing is not None:
            return existing
        raise HTTPException(
            status_code=503,
            detail="Could not prepare the ThreatDock handoff playbook; retry the handoff.",
        ) from None
    return get_playbook(db, playbook.id)


def _find_handoff(db: Session, case_key: str) -> CaseHandoff | None:
    return db.query(CaseHandoff).filter(CaseHandoff.case_key == case_key).first()


def _highest_severity(bundle_severities: list[str], fallback: str | None) -> str | None:
    if fallback is not None:
        return fallback
    known = [severity for severity in bundle_severities if severity in SEVERITY_RANK]
    return max(known, key=lambda severity: SEVERITY_RANK[severity]) if known else None


def _session_scope(case: ThreatDockCaseHandoff) -> str:
    parts = [f"ThreatDock case {case.case_key}", f"destination: {case.destination}"]
    if case.alert_count:
        parts.append(f"source alerts: {case.alert_count}")
    if case.source_alert_ids:
        parts.append(
            "source alert ids: " + ", ".join(str(value) for value in case.source_alert_ids)
        )
    if case.notes:
        parts.append(f"notes: {case.notes}")
    return _clip(" | ".join(parts), TEXT)


def _session_title(case: ThreatDockCaseHandoff) -> str:
    return _clip(f"ThreatDock {case.case_key}: {case.title}", MAX_TITLE_CHARS)


def _session_analyst(case: ThreatDockCaseHandoff) -> str:
    return _clip(case.created_by or "ThreatDock", MAX_SESSION_ANALYST_CHARS)


def receive_handoff(
    db: Session,
    envelope: ThreatDockHandoffEnvelope,
    principal: Principal,
) -> tuple[CaseHandoff, bool]:
    """Store one handoff and create its hunt session + evidence.

    Returns ``(handoff, duplicate)``. A valid but repeated ``case_key`` returns the
    already stored case without modifying it or the linked session.
    """
    case = envelope.handoff
    existing = _find_handoff(db, case.case_key)
    if existing is not None:
        return existing, True

    try:
        bundle, mapped = parse_bundle_import(envelope.bundle)
    except BundleValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid security-findings bundle: {exc}",
        ) from None

    playbook = ensure_handoff_playbook(db)
    payload = envelope.model_dump(mode="json")
    payload_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    handoff = CaseHandoff(
        case_key=case.case_key,
        event=EVENT_NAME,
        source=_clip(
            case.source.tool_name if case.source else bundle.source.tool,
            MAX_SOURCE_CHARS,
        ),
        title=_clip(case.title, MAX_TITLE_CHARS),
        destination=_clip(case.destination, MAX_SOURCE_CHARS),
        severity=_highest_severity([finding.severity for finding in bundle.findings], case.severity),
        playbook_id=playbook.id,
        findings_total=len(bundle.findings),
        evidence_created=len(mapped),
        evidence_skipped=0,
        payload=payload_json,
        payload_sha256=hashlib.sha256(payload_json.encode("utf-8")).hexdigest(),
        received_by=_clip(principal.username, MAX_ANALYST_CHARS),
        received_at=_utc_now(),
    )
    db.add(handoff)
    try:
        # The unique case_key insert happens before any session rows are added, so
        # two racing deliveries cannot both create a session.
        db.flush()
    except IntegrityError:
        db.rollback()
        existing = _find_handoff(db, case.case_key)
        if existing is not None:
            return existing, True
        raise

    session = HuntSession(
        playbook_id=playbook.id,
        title=_session_title(case),
        analyst=_session_analyst(case),
        scope=_session_scope(case),
        status=SessionStatus.running,
    )
    db.add(session)
    db.flush()
    for step in playbook.steps:
        db.add(
            SessionStep(
                session_id=session.id,
                position=step.position,
                title=step.title,
                instruction=step.instruction,
            )
        )
    for _finding, evidence in mapped:
        db.add(
            EvidenceItem(
                session_id=session.id,
                title=evidence.title,
                note=evidence.note,
                artifact_ref=evidence.artifact_ref,
            )
        )
    handoff.session_id = session.id
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        existing = _find_handoff(db, case.case_key)
        if existing is not None:
            return existing, True
        raise
    db.refresh(handoff)
    return handoff, False


def list_handoffs(db: Session, *, limit: int = 100) -> list[CaseHandoff]:
    return (
        db.query(CaseHandoff)
        .order_by(CaseHandoff.received_at.desc(), CaseHandoff.id.desc())
        .limit(limit)
        .all()
    )


def get_handoff(db: Session, case_key: str) -> CaseHandoff:
    handoff = _find_handoff(db, case_key)
    if handoff is None:
        raise HTTPException(status_code=404, detail="ThreatDock handoff not found")
    return handoff


def handoff_payload(handoff: CaseHandoff) -> dict[str, Any]:
    try:
        payload = json.loads(handoff.payload)
    except (TypeError, ValueError):
        return {}
    return payload if isinstance(payload, dict) else {}
