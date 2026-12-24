from collections import Counter
from typing import Literal

from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload

from .findings_io import BundleValidationError, parse_bundle_import
from .models import (
    EvidenceItem,
    HuntSchedule,
    HuntSession,
    Playbook,
    PlaybookQuery,
    PlaybookStep,
    SessionStatus,
    SessionStep,
)
from .schemas import (
    EvidenceCreate,
    EvidenceUpdate,
    HuntSessionCreate,
    HuntSessionUpdate,
    ImportedFindingRead,
    ImportedPlaybook,
    PlaybookCreate,
    PlaybookImportResult,
    PlaybookUpdate,
    SecurityFindingsImportRequest,
    SecurityFindingsImportResult,
    SessionStepUpdate,
)


def list_playbooks(db: Session) -> list[Playbook]:
    return (
        db.query(Playbook)
        .options(joinedload(Playbook.steps), joinedload(Playbook.queries))
        .order_by(Playbook.severity.desc(), Playbook.title)
        .all()
    )


def get_playbook(db: Session, playbook_id: int) -> Playbook:
    playbook = (
        db.query(Playbook)
        .options(joinedload(Playbook.steps), joinedload(Playbook.queries))
        .filter(Playbook.id == playbook_id)
        .first()
    )
    if not playbook:
        raise HTTPException(status_code=404, detail="Playbook not found")
    return playbook


def create_playbook(db: Session, payload: PlaybookCreate) -> Playbook:
    if db.query(Playbook).filter(Playbook.slug == payload.slug).first():
        raise HTTPException(status_code=409, detail="Playbook slug already exists")

    playbook = Playbook()
    _apply_playbook_fields(playbook, payload)
    _append_steps_and_queries(playbook, payload)
    db.add(playbook)
    db.commit()
    db.refresh(playbook)
    return get_playbook(db, playbook.id)


def update_playbook(db: Session, playbook_id: int, payload: PlaybookUpdate) -> Playbook:
    playbook = get_playbook(db, playbook_id)
    duplicate = (
        db.query(Playbook).filter(Playbook.slug == payload.slug, Playbook.id != playbook_id).first()
    )
    if duplicate:
        raise HTTPException(status_code=409, detail="Playbook slug already exists")

    _apply_playbook_fields(playbook, payload)
    playbook.steps.clear()
    playbook.queries.clear()
    db.flush()
    _append_steps_and_queries(playbook, payload)
    db.commit()
    return get_playbook(db, playbook.id)


def _apply_playbook_fields(playbook: Playbook, payload: PlaybookCreate) -> None:
    for key, value in payload.model_dump(exclude={"steps", "queries"}).items():
        setattr(playbook, key, value)


def _append_steps_and_queries(playbook: Playbook, payload: PlaybookCreate) -> None:
    for index, step in enumerate(payload.steps, start=1):
        playbook.steps.append(
            PlaybookStep(
                position=index,
                title=step.title,
                instruction=step.instruction,
            )
        )

    for query in payload.queries:
        playbook.queries.append(
            PlaybookQuery(
                platform=query.platform,
                query=query.query,
            )
        )


def import_playbooks(
    db: Session,
    payloads: list[PlaybookCreate],
    on_conflict: Literal["fail", "skip", "update"] = "fail",
    dry_run: bool = False,
) -> PlaybookImportResult:
    """Create or update a batch of validated playbooks in one transaction.

    Slugs are the identity: existing slugs are a conflict unless ``on_conflict`` says
    to skip or update them. Nothing is written when a conflict is reported or when
    ``dry_run`` is set.
    """
    slugs = [payload.slug for payload in payloads]
    duplicates = sorted({slug for slug in slugs if slugs.count(slug) > 1})
    if duplicates:
        raise HTTPException(
            status_code=422,
            detail=f"Duplicate playbook slug in import: {', '.join(duplicates)}",
        )

    existing = {
        playbook.slug: playbook
        for playbook in db.query(Playbook).filter(Playbook.slug.in_(slugs)).all()
    }
    actions: list[tuple[str, str, Literal["created", "updated", "skipped"]]] = []
    for payload in payloads:
        if payload.slug not in existing:
            actions.append((payload.slug, payload.title, "created"))
        elif on_conflict == "skip":
            actions.append((payload.slug, payload.title, "skipped"))
        elif on_conflict == "update":
            actions.append((payload.slug, payload.title, "updated"))
        else:
            raise HTTPException(
                status_code=409,
                detail=(
                    f"Playbook slug already exists: {payload.slug}. "
                    "Use on_conflict=skip or on_conflict=update to import anyway."
                ),
            )

    if not dry_run:
        try:
            for payload, (_, _, action) in zip(payloads, actions, strict=True):
                if action == "skipped":
                    continue
                if action == "updated":
                    playbook = existing[payload.slug]
                    _apply_playbook_fields(playbook, payload)
                    playbook.steps.clear()
                    playbook.queries.clear()
                    db.flush()
                    _append_steps_and_queries(playbook, payload)
                else:
                    playbook = Playbook()
                    _apply_playbook_fields(playbook, payload)
                    _append_steps_and_queries(playbook, payload)
                    db.add(playbook)
            db.commit()
        except IntegrityError:
            db.rollback()
            raise HTTPException(
                status_code=409,
                detail="Import conflicted with existing playbooks; nothing was saved.",
            ) from None

    return PlaybookImportResult(
        created=sum(1 for _, _, action in actions if action == "created"),
        updated=sum(1 for _, _, action in actions if action == "updated"),
        skipped=sum(1 for _, _, action in actions if action == "skipped"),
        dry_run=dry_run,
        playbooks=[
            ImportedPlaybook(slug=slug, title=title, action=action)
            for slug, title, action in actions
        ],
    )


def delete_playbook(db: Session, playbook_id: int) -> None:
    playbook = get_playbook(db, playbook_id)
    if db.query(HuntSession).filter(HuntSession.playbook_id == playbook_id).first():
        raise HTTPException(
            status_code=409,
            detail=(
                "Playbook has hunt sessions. Delete those sessions before deleting the playbook."
            ),
        )
    if db.query(HuntSchedule).filter(HuntSchedule.playbook_id == playbook_id).first():
        raise HTTPException(
            status_code=409,
            detail=(
                "Playbook has hunt schedules. Delete those schedules before deleting the playbook."
            ),
        )
    db.delete(playbook)
    db.commit()


def start_session(
    db: Session, payload: HuntSessionCreate, *, title: str | None = None
) -> HuntSession:
    playbook = get_playbook(db, payload.playbook_id)
    session = HuntSession(
        playbook_id=playbook.id,
        title=title or f"Hunt: {playbook.title}",
        analyst=payload.analyst,
        scope=payload.scope,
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

    db.commit()
    return get_session(db, session.id)


def update_session(db: Session, session_id: int, payload: HuntSessionUpdate) -> HuntSession:
    session = get_session(db, session_id)
    session.title = payload.title
    session.analyst = payload.analyst
    session.scope = payload.scope
    session.status = payload.status
    db.commit()
    return get_session(db, session.id)


def delete_session(db: Session, session_id: int) -> None:
    session = get_session(db, session_id)
    db.delete(session)
    db.commit()


def list_sessions(db: Session) -> list[HuntSession]:
    return (
        db.query(HuntSession)
        .options(
            joinedload(HuntSession.playbook).joinedload(Playbook.steps),
            joinedload(HuntSession.playbook).joinedload(Playbook.queries),
            joinedload(HuntSession.steps),
            joinedload(HuntSession.evidence),
        )
        .order_by(HuntSession.started_at.desc())
        .all()
    )


def get_session(db: Session, session_id: int) -> HuntSession:
    session = (
        db.query(HuntSession)
        .options(
            joinedload(HuntSession.playbook).joinedload(Playbook.steps),
            joinedload(HuntSession.playbook).joinedload(Playbook.queries),
            joinedload(HuntSession.steps),
            joinedload(HuntSession.evidence),
        )
        .filter(HuntSession.id == session_id)
        .first()
    )
    if not session:
        raise HTTPException(status_code=404, detail="Hunt session not found")
    return session


def update_session_step(db: Session, step_id: int, payload: SessionStepUpdate) -> SessionStep:
    step = db.query(SessionStep).filter(SessionStep.id == step_id).first()
    if not step:
        raise HTTPException(status_code=404, detail="Session step not found")
    step.status = payload.status
    step.notes = payload.notes
    db.commit()
    db.refresh(step)
    return step


def add_evidence(db: Session, session_id: int, payload: EvidenceCreate) -> EvidenceItem:
    get_session(db, session_id)
    evidence = EvidenceItem(session_id=session_id, **payload.model_dump())
    db.add(evidence)
    db.commit()
    db.refresh(evidence)
    return evidence


def update_evidence(db: Session, evidence_id: int, payload: EvidenceUpdate) -> EvidenceItem:
    evidence = db.query(EvidenceItem).filter(EvidenceItem.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence not found")
    evidence.title = payload.title
    evidence.note = payload.note
    evidence.artifact_ref = payload.artifact_ref
    db.commit()
    db.refresh(evidence)
    return evidence


def delete_evidence(db: Session, evidence_id: int) -> None:
    evidence = db.query(EvidenceItem).filter(EvidenceItem.id == evidence_id).first()
    if not evidence:
        raise HTTPException(status_code=404, detail="Evidence not found")
    db.delete(evidence)
    db.commit()


def coverage(db: Session) -> list[dict[str, str | int]]:
    rows = db.query(Playbook.tactic, Playbook.technique_id, Playbook.technique).all()
    counter = Counter(tuple(row) for row in rows)
    return [
        {
            "tactic": tactic,
            "technique_id": technique_id,
            "technique": technique,
            "playbook_count": count,
        }
        for (tactic, technique_id, technique), count in sorted(counter.items())
    ]


def import_security_findings(
    db: Session,
    session_id: int,
    payload: SecurityFindingsImportRequest,
) -> SecurityFindingsImportResult:
    """Attach a validated security-findings v0.1 bundle to a session as evidence.

    One finding becomes one evidence item whose artifact reference is
    ``security-findings:<finding id>``. Findings already attached to the session
    (same artifact reference) are skipped, so re-importing a bundle is safe.
    ``dry_run`` validates and reports the planned actions without writing.
    """
    get_session(db, session_id)
    try:
        bundle, mapped = parse_bundle_import(payload.bundle)
    except BundleValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid security-findings bundle: {exc}",
        ) from None

    existing = {
        row[0]
        for row in db.query(EvidenceItem.artifact_ref).filter(EvidenceItem.session_id == session_id)
    }
    items: list[ImportedFindingRead] = []
    to_create: list[EvidenceItem] = []
    for finding, evidence in mapped:
        reference = evidence.artifact_ref
        if reference in existing:
            action = "skipped"
        else:
            action = "created"
            existing.add(reference)
            to_create.append(EvidenceItem(session_id=session_id, **evidence.model_dump()))
        items.append(
            ImportedFindingRead(
                finding_id=finding.id,
                title=finding.title,
                severity=finding.severity,
                artifact_ref=reference,
                action=action,
            )
        )

    if not payload.dry_run and to_create:
        db.add_all(to_create)
        db.commit()

    return SecurityFindingsImportResult(
        session_id=session_id,
        source_tool=bundle.source.tool,
        bundle_generated_at=bundle.generated_at,
        findings_total=len(bundle.findings),
        evidence_total=len(bundle.evidence),
        created=sum(1 for item in items if item.action == "created"),
        skipped=sum(1 for item in items if item.action == "skipped"),
        dry_run=payload.dry_run,
        items=items,
    )


def _markdown_evidence_line(item: EvidenceItem) -> str:
    reference = item.artifact_ref or "no artifact reference"
    lines = item.note.splitlines() or [""]
    if len(lines) == 1:
        return f"- **{item.title}**: {lines[0]} ({reference})"
    body = "\n".join(f"  {line}" for line in lines)
    return f"- **{item.title}**:\n{body}\n  ({reference})"


def render_markdown_report(session: HuntSession) -> str:
    evidence = (
        "\n".join(_markdown_evidence_line(item) for item in session.evidence)
        or "- No evidence recorded."
    )
    steps = "\n".join(
        f"- [{step.status.value}] **{step.title}** - {step.notes or step.instruction}"
        for step in session.steps
    )
    return f"""# {session.title}

## Executive Summary

Threat hunt executed by **{session.analyst}** against scope: `{session.scope}`.

## Hypothesis

{session.playbook.hypothesis}

## ATT&CK Mapping

- Tactic: {session.playbook.tactic}
- Technique: {session.playbook.technique_id} - {session.playbook.technique}

## Hunt Steps

{steps}

## Evidence

{evidence}

## Expected Evidence

{session.playbook.expected_evidence}

## False Positive Notes

{session.playbook.false_positives}

## Recommended Actions

{session.playbook.response}
"""
