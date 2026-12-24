"""Scheduled hunts: cron CRUD, run history and the bounded Elasticsearch runner.

A schedule belongs to a playbook and fires on a five-field cron expression.
Each firing (or a manual "run now") creates a normal hunt session plus a
``hunt_runs`` history row, executes the playbook's Elastic/Elasticsearch
queries through the allowlisted adapter and stores matching documents as
evidence. A run is all-or-nothing for evidence: if any query fails, the run is
marked failed and no evidence is written, so a partial result is never mistaken
for a complete hunt.

The in-process worker is opt-in (``GOLEK_SCHEDULER_ENABLED``); deployments that
prefer an external cron can call ``POST /schedules/tick`` instead. Both paths
advance ``next_run_at`` before executing, so a slow run is not started twice by
overlapping ticks.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
from datetime import UTC, datetime

from fastapi import HTTPException
from sqlalchemy.orm import Session, joinedload

from .config import settings
from .cron import CronError, next_run_at
from .db import SessionLocal
from .elastic import (
    ELASTIC_PLATFORMS,
    ElasticError,
    ElasticHit,
    ElasticSearchResult,
    build_elastic_adapter,
)
from .models import (
    EvidenceItem,
    HuntRun,
    HuntSchedule,
    HuntSession,
    Playbook,
    RunStatus,
    RunTrigger,
    SessionStatus,
)
from .schemas import (
    TEXT,
    HuntRunRead,
    HuntScheduleCreate,
    HuntScheduleUpdate,
    HuntSessionCreate,
    HuntTickResult,
)
from .services import get_playbook, start_session

logger = logging.getLogger(__name__)

MAX_DUE_PER_TICK = 20
MAX_ERROR_CHARS = 2_000
MAX_TITLE_CHARS = 200
MAX_ARTIFACT_REF_CHARS = 500
MAX_QUERY_IN_NOTE_CHARS = 3_000
MAX_SOURCE_IN_NOTE_CHARS = 8_000
TRUNCATION_MARKER = "... [truncated]"

_TICK_LOCK = threading.Lock()


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _clip(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    if limit <= len(TRUNCATION_MARKER):
        return text[:limit]
    return text[: limit - len(TRUNCATION_MARKER)].rstrip() + TRUNCATION_MARKER


def _schedule_options():
    return (
        joinedload(HuntSchedule.playbook).joinedload(Playbook.steps),
        joinedload(HuntSchedule.playbook).joinedload(Playbook.queries),
    )


def _next_run(cron: str, timezone_name: str, after: datetime) -> datetime:
    try:
        return next_run_at(cron, timezone_name, after)
    except CronError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


def list_schedules(db: Session) -> list[HuntSchedule]:
    return (
        db.query(HuntSchedule)
        .options(*_schedule_options())
        .order_by(HuntSchedule.name, HuntSchedule.id)
        .all()
    )


def get_schedule(db: Session, schedule_id: int) -> HuntSchedule:
    schedule = (
        db.query(HuntSchedule)
        .options(*_schedule_options())
        .filter(HuntSchedule.id == schedule_id)
        .first()
    )
    if not schedule:
        raise HTTPException(status_code=404, detail="Hunt schedule not found")
    return schedule


def create_schedule(db: Session, payload: HuntScheduleCreate) -> HuntSchedule:
    playbook = get_playbook(db, payload.playbook_id)
    now = _utc_now()
    schedule = HuntSchedule(
        playbook_id=playbook.id,
        name=payload.name,
        cron=payload.cron,
        timezone=payload.timezone,
        analyst=payload.analyst,
        scope=payload.scope,
        index_pattern=payload.index_pattern,
        lookback_hours=payload.lookback_hours,
        max_results=payload.max_results,
        enabled=payload.enabled,
        next_run_at=_next_run(payload.cron, payload.timezone, now) if payload.enabled else None,
    )
    db.add(schedule)
    db.commit()
    db.refresh(schedule)
    return get_schedule(db, schedule.id)


def update_schedule(db: Session, schedule_id: int, payload: HuntScheduleUpdate) -> HuntSchedule:
    schedule = get_schedule(db, schedule_id)
    playbook = get_playbook(db, payload.playbook_id)
    now = _utc_now()
    timing_changed = (
        payload.cron != schedule.cron
        or payload.timezone != schedule.timezone
        or payload.enabled != schedule.enabled
        or schedule.next_run_at is None
    )
    schedule.playbook_id = playbook.id
    schedule.name = payload.name
    schedule.cron = payload.cron
    schedule.timezone = payload.timezone
    schedule.analyst = payload.analyst
    schedule.scope = payload.scope
    schedule.index_pattern = payload.index_pattern
    schedule.lookback_hours = payload.lookback_hours
    schedule.max_results = payload.max_results
    schedule.enabled = payload.enabled
    if not payload.enabled:
        schedule.next_run_at = None
    elif timing_changed:
        # Renaming or retargeting a schedule does not move its next run; changing the
        # cadence or re-enabling it does.
        schedule.next_run_at = _next_run(payload.cron, payload.timezone, now)
    db.commit()
    return get_schedule(db, schedule.id)


def delete_schedule(db: Session, schedule_id: int) -> None:
    schedule = get_schedule(db, schedule_id)
    db.delete(schedule)
    db.commit()


def list_runs(db: Session, schedule_id: int) -> list[HuntRun]:
    get_schedule(db, schedule_id)
    return (
        db.query(HuntRun)
        .filter(HuntRun.schedule_id == schedule_id)
        .order_by(HuntRun.started_at.desc(), HuntRun.id.desc())
        .all()
    )


def get_run(db: Session, run_id: int) -> HuntRun:
    run = db.query(HuntRun).filter(HuntRun.id == run_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Hunt run not found")
    return run


def _evidence_from_hit(
    *,
    playbook: Playbook,
    query: str,
    result: ElasticSearchResult,
    hit: ElasticHit,
    lookback_hours: int,
) -> EvidenceItem:
    source = _clip(
        json.dumps(hit.source, ensure_ascii=False, indent=2, sort_keys=True, default=str),
        MAX_SOURCE_IN_NOTE_CHARS,
    )
    took = f"{result.took_ms}ms" if result.took_ms is not None else "unknown"
    note = "\n".join(
        [
            "Elasticsearch hunt hit",
            f"playbook: {playbook.title} ({playbook.slug})",
            f"query: {_clip(query, MAX_QUERY_IN_NOTE_CHARS)}",
            f"document: {hit.index}/{hit.id}",
            f"timestamp: {hit.timestamp or 'unknown'}",
            f"lookback: {lookback_hours}h | matched total: {result.total} | took: {took}",
            "source:",
            source,
        ]
    )
    return EvidenceItem(
        title=_clip(f"Elasticsearch: {hit.index}/{hit.id}", MAX_TITLE_CHARS),
        note=_clip(note, TEXT),
        artifact_ref=_clip(hit.reference, MAX_ARTIFACT_REF_CHARS),
    )


def _run_message(query_count: int, total_hits: int, kept: int, limit: int) -> str:
    noun = "query" if query_count == 1 else "queries"
    prefix = f"Executed {query_count} Elasticsearch {noun}"
    if total_hits == 0:
        return f"{prefix}; no matching hits."
    if kept < total_hits:
        return f"{prefix}; {total_hits} hits matched, {kept} stored as evidence (limit {limit})."
    return f"{prefix}; {total_hits} hits matched and {kept} stored as evidence."


def _fail_run(db: Session, run: HuntRun, error: str) -> None:
    run.status = RunStatus.failed
    run.error = _clip(error, MAX_ERROR_CHARS)
    run.finished_at = _utc_now()
    db.commit()


def _create_run(db: Session, schedule: HuntSchedule, trigger: RunTrigger, now: datetime) -> HuntRun:
    session = start_session(
        db,
        HuntSessionCreate(
            playbook_id=schedule.playbook_id,
            analyst=schedule.analyst,
            scope=schedule.scope,
        ),
        title=_clip(f"Hunt: {schedule.playbook.title} ({schedule.name})", 220),
    )
    run = HuntRun(
        schedule_id=schedule.id,
        session_id=session.id,
        trigger=trigger,
        status=RunStatus.running,
        started_at=now,
    )
    schedule.last_run_at = now
    db.add(run)
    db.commit()
    db.refresh(run)
    return run


def _execute(db: Session, schedule: HuntSchedule, run: HuntRun, now: datetime) -> None:
    playbook = schedule.playbook
    queries = [
        query
        for query in playbook.queries
        if (query.platform or "").strip().lower() in ELASTIC_PLATFORMS
    ]
    if not queries:
        run.status = RunStatus.completed
        run.finished_at = _utc_now()
        run.message = (
            "No Elasticsearch queries in the playbook; the session was created for "
            "manual execution."
        )
        db.commit()
        return

    try:
        adapter = build_elastic_adapter(settings)
    except ElasticError as exc:
        _fail_run(db, run, str(exc))
        return
    if adapter is None:
        _fail_run(
            db,
            run,
            "Elasticsearch is not configured: set GOLEK_ELASTIC_URL, "
            "GOLEK_ELASTIC_ALLOWED_HOSTS and GOLEK_ELASTIC_API_KEY.",
        )
        return
    config = adapter.config
    if len(queries) > config.max_queries_per_run:
        _fail_run(
            db,
            run,
            f"Playbook has {len(queries)} Elasticsearch queries; the limit is "
            f"{config.max_queries_per_run} per run.",
        )
        return
    # Validate every query before the first request so a bad later query cannot
    # leave a run that already touched the cluster.
    for query in queries:
        text = query.query or ""
        if not text.strip():
            _fail_run(db, run, "An Elasticsearch query in the playbook is empty.")
            return
        if len(text) > config.max_query_chars:
            _fail_run(
                db,
                run,
                f"An Elasticsearch query is longer than {config.max_query_chars} characters.",
            )
            return
        if "\x00" in text:
            _fail_run(db, run, "An Elasticsearch query contains a NUL byte.")
            return

    limit = max(1, min(schedule.max_results, config.max_results))
    candidates: list[tuple[str, ElasticSearchResult, ElasticHit]] = []
    seen: set[str] = set()
    total_hits = 0
    queries_executed = 0
    try:
        for query in queries:
            result = adapter.search(
                query.query,
                index=schedule.index_pattern,
                lookback_hours=schedule.lookback_hours,
                size=limit,
            )
            queries_executed += 1
            total_hits += result.total
            for hit in result.hits:
                if hit.reference in seen:
                    continue
                seen.add(hit.reference)
                candidates.append((query.query, result, hit))
    except ElasticError as exc:
        run.queries_executed = queries_executed
        run.matched_total = total_hits
        _fail_run(db, run, str(exc))
        return

    chosen = candidates[:limit]
    session = db.get(HuntSession, run.session_id) if run.session_id is not None else None
    if session is None:
        run.queries_executed = queries_executed
        run.matched_total = total_hits
        _fail_run(db, run, "The hunt session for this run no longer exists.")
        return

    for query_text, result, hit in chosen:
        item = _evidence_from_hit(
            playbook=playbook,
            query=query_text,
            result=result,
            hit=hit,
            lookback_hours=schedule.lookback_hours,
        )
        db.add(
            EvidenceItem(
                session_id=session.id,
                title=item.title,
                note=item.note,
                artifact_ref=item.artifact_ref,
            )
        )
    session.status = SessionStatus.completed
    run.status = RunStatus.completed
    run.finished_at = _utc_now()
    run.queries_executed = queries_executed
    run.matched_total = total_hits
    run.evidence_created = len(chosen)
    run.message = _run_message(len(queries), total_hits, len(chosen), limit)
    db.commit()


def _execute_run(db: Session, schedule: HuntSchedule, run: HuntRun, now: datetime) -> None:
    try:
        _execute(db, schedule, run, now)
    except Exception:
        run_id = run.id
        logger.exception("Hunt run %s failed unexpectedly", run_id)
        db.rollback()
        fresh = db.get(HuntRun, run_id)
        if fresh is not None:
            try:
                _fail_run(db, fresh, "Run failed unexpectedly; see the API logs for details.")
            except Exception:
                logger.exception("Could not record the failure of hunt run %s", run_id)


def run_schedule(db: Session, schedule_id: int, now: datetime | None = None) -> HuntRun:
    """Run one schedule immediately; the run records success or failure itself."""
    schedule = get_schedule(db, schedule_id)
    moment = _as_utc(now) or _utc_now()
    run = _create_run(db, schedule, RunTrigger.manual, moment)
    _execute_run(db, schedule, run, moment)
    db.refresh(run)
    return run


def tick_schedules(db: Session, now: datetime | None = None) -> HuntTickResult:
    """Run every enabled schedule whose next_run_at is due, up to a bounded batch."""
    moment = _as_utc(now) or _utc_now()
    if not _TICK_LOCK.acquire(blocking=False):
        return HuntTickResult(now=moment, busy=True, ran=0, runs=[])
    try:
        schedules = (
            db.query(HuntSchedule)
            .options(*_schedule_options())
            .filter(HuntSchedule.enabled.is_(True), HuntSchedule.next_run_at.is_not(None))
            .all()
        )
        due = sorted(
            (
                schedule
                for schedule in schedules
                if _as_utc(schedule.next_run_at) is not None
                and _as_utc(schedule.next_run_at) <= moment
            ),
            key=lambda schedule: (_as_utc(schedule.next_run_at), schedule.id),
        )
        runs: list[HuntRun] = []
        for schedule in due[:MAX_DUE_PER_TICK]:
            try:
                # Claim the slot before running so an overlapping tick cannot start it twice.
                schedule.next_run_at = _next_run(schedule.cron, schedule.timezone, moment)
                run = _create_run(db, schedule, RunTrigger.scheduled, moment)
                _execute_run(db, schedule, run, moment)
                db.refresh(run)
                runs.append(run)
            except HTTPException as exc:
                db.rollback()
                logger.warning("Skipping schedule %s: %s", schedule.id, exc.detail)
            except Exception:
                db.rollback()
                logger.exception("Scheduled hunt for schedule %s failed", schedule.id)
        return HuntTickResult(
            now=moment,
            busy=False,
            ran=len(runs),
            runs=[HuntRunRead.model_validate(run) for run in runs],
        )
    finally:
        _TICK_LOCK.release()


def _tick_once() -> int:
    db = SessionLocal()
    try:
        return tick_schedules(db).ran
    finally:
        db.close()


async def scheduler_loop(stop_event: asyncio.Event) -> None:
    """Background worker: tick every GOLEK_SCHEDULER_INTERVAL_SECONDS until stopped."""
    interval = max(5, settings.golek_scheduler_interval_seconds)
    while not stop_event.is_set():
        try:
            ran = await asyncio.to_thread(_tick_once)
            if ran:
                logger.info("Scheduled hunts: %d run(s) started", ran)
        except Exception:
            logger.exception("Scheduled hunt tick failed")
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval)
        except TimeoutError:
            continue
