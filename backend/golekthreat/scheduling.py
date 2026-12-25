"""Scheduled hunts: cron CRUD, run history and the bounded SIEM query runner.

A schedule belongs to a playbook and fires on a five-field cron expression.
Each firing (or a manual "run now") creates a normal hunt session plus a
``hunt_runs`` history row, executes the playbook's Elasticsearch and Splunk
queries through the allowlisted adapters and stores matching documents as
evidence. A run is all-or-nothing for evidence: if any query fails, the run is
marked failed and no evidence is written, so a partial result is never mistaken
for a complete hunt.

The in-process worker is opt-in (``GOLEK_SCHEDULER_ENABLED``); deployments that
prefer an external cron can call ``POST /schedules/tick`` instead. Both paths
claim each due schedule with a conditional ``next_run_at`` update before
executing, so overlapping ticks or several API replicas cannot start the same
slot twice. A database lease makes a concurrent tick report ``busy`` quickly;
the per-schedule claim remains the final guard if a lease expires mid-tick.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import secrets
import socket
import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload

from .config import settings
from .cron import CronError, next_run_at
from .db import SessionLocal
from .elastic import (
    ELASTIC_PLATFORMS,
    ElasticError,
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
    SchedulerLease,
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
from .splunk import SPLUNK_PLATFORMS, SplunkError, build_splunk_adapter

logger = logging.getLogger(__name__)

MAX_DUE_PER_TICK = 20
TICK_LEASE_NAME = "schedules-tick"
MAX_ERROR_CHARS = 2_000
MAX_TITLE_CHARS = 200
MAX_ARTIFACT_REF_CHARS = 500
MAX_QUERY_IN_NOTE_CHARS = 3_000
MAX_SOURCE_IN_NOTE_CHARS = 8_000
TRUNCATION_MARKER = "... [truncated]"

_TICK_LOCK = threading.Lock()
_INSTANCE_ID = f"{socket.gethostname() or 'host'}-{os.getpid()}-{secrets.token_hex(4)}"[:120]


@dataclass(frozen=True)
class _Candidate:
    """A normalized hit from either SIEM adapter, ready to become evidence."""

    platform: str
    query: str
    location: str
    reference: str
    source: dict[str, Any]
    timestamp: Any
    total: int
    took_ms: int | None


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


def _lease_identity(owner: str | None) -> str:
    return _clip(owner or _INSTANCE_ID, 120)


def _lease_expiry(now: datetime, ttl_seconds: int | None) -> datetime:
    ttl = settings.golek_scheduler_lease_seconds if ttl_seconds is None else ttl_seconds
    return now + timedelta(seconds=max(1, ttl))


def acquire_tick_lease(
    db: Session,
    owner: str | None = None,
    *,
    now: datetime | None = None,
    ttl_seconds: int | None = None,
) -> bool:
    """Atomically take the tick lease if it is free or expired.

    An expired row is updated with a conditional UPDATE; when no row exists yet
    the insert relies on the primary key so two replicas cannot both win.
    """
    moment = _as_utc(now) or _utc_now()
    identity = _lease_identity(owner)
    expires = _lease_expiry(moment, ttl_seconds)
    updated = (
        db.query(SchedulerLease)
        .filter(
            SchedulerLease.name == TICK_LEASE_NAME,
            SchedulerLease.expires_at <= moment,
        )
        .update(
            {"owner": identity, "acquired_at": moment, "expires_at": expires},
            synchronize_session=False,
        )
    )
    if updated:
        db.commit()
        return True
    if db.get(SchedulerLease, TICK_LEASE_NAME) is not None:
        db.rollback()
        return False
    db.add(
        SchedulerLease(
            name=TICK_LEASE_NAME,
            owner=identity,
            acquired_at=moment,
            expires_at=expires,
        )
    )
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        return False
    return True


def renew_tick_lease(
    db: Session,
    owner: str | None = None,
    *,
    now: datetime | None = None,
    ttl_seconds: int | None = None,
) -> bool:
    """Extend a lease only while ``owner`` still holds it."""
    moment = _as_utc(now) or _utc_now()
    identity = _lease_identity(owner)
    expires = _lease_expiry(moment, ttl_seconds)
    updated = (
        db.query(SchedulerLease)
        .filter(
            SchedulerLease.name == TICK_LEASE_NAME,
            SchedulerLease.owner == identity,
        )
        .update({"expires_at": expires}, synchronize_session=False)
    )
    db.commit()
    return bool(updated)


def release_tick_lease(db: Session, owner: str | None = None) -> bool:
    """Delete the lease if ``owner`` holds it; a stale lease simply expires."""
    identity = _lease_identity(owner)
    deleted = (
        db.query(SchedulerLease)
        .filter(
            SchedulerLease.name == TICK_LEASE_NAME,
            SchedulerLease.owner == identity,
        )
        .delete(synchronize_session=False)
    )
    db.commit()
    return bool(deleted)


def _claim_schedule(
    db: Session,
    schedule: Any,
    next_run: datetime,
    moment: datetime,
) -> bool:
    """Claim one due schedule with a conditional update on its old ``next_run_at``.

    The UPDATE is left uncommitted so it commits with the session/run rows that
    ``_create_run`` writes. A replica whose in-memory copy is stale matches zero
    rows and skips the schedule.
    """
    old_next = _as_utc(getattr(schedule, "next_run_at", None))
    if old_next is None:
        return False
    claimed = (
        db.query(HuntSchedule)
        .filter(
            HuntSchedule.id == schedule.id,
            HuntSchedule.enabled.is_(True),
            HuntSchedule.next_run_at == old_next,
        )
        .update(
            {HuntSchedule.next_run_at: next_run, HuntSchedule.last_run_at: moment},
            synchronize_session=False,
        )
    )
    if claimed != 1:
        db.rollback()
        return False
    schedule.next_run_at = next_run
    schedule.last_run_at = moment
    return True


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


def _evidence_from_candidate(
    *,
    playbook: Playbook,
    candidate: _Candidate,
    lookback_hours: int,
) -> EvidenceItem:
    source = _clip(
        json.dumps(candidate.source, ensure_ascii=False, indent=2, sort_keys=True, default=str),
        MAX_SOURCE_IN_NOTE_CHARS,
    )
    took = f"{candidate.took_ms}ms" if candidate.took_ms is not None else "unknown"
    note = "\n".join(
        [
            f"{candidate.platform} hunt hit",
            f"playbook: {playbook.title} ({playbook.slug})",
            f"query: {_clip(candidate.query, MAX_QUERY_IN_NOTE_CHARS)}",
            f"document: {candidate.location}",
            f"timestamp: {candidate.timestamp or 'unknown'}",
            f"lookback: {lookback_hours}h | matched total: {candidate.total} | took: {took}",
            "source:",
            source,
        ]
    )
    return EvidenceItem(
        title=_clip(f"{candidate.platform}: {candidate.location}", MAX_TITLE_CHARS),
        note=_clip(note, TEXT),
        artifact_ref=_clip(candidate.reference, MAX_ARTIFACT_REF_CHARS),
    )


def _run_message(
    counts: dict[str, int],
    total_hits: int,
    kept: int,
    limit: int,
    *,
    skipped_note: str = "",
) -> str:
    query_count = sum(counts.values())
    if set(counts) == {"Elasticsearch"}:
        noun = "query" if query_count == 1 else "queries"
        prefix = f"Executed {query_count} Elasticsearch {noun}"
    elif set(counts) == {"Splunk"}:
        noun = "query" if query_count == 1 else "queries"
        prefix = f"Executed {query_count} Splunk {noun}"
    else:
        detail = ", ".join(
            f"{counts[name]} {name}"
            for name in ("Elasticsearch", "Splunk")
            if counts.get(name)
        )
        prefix = f"Executed {query_count} queries ({detail})"
    if total_hits == 0:
        message = f"{prefix}; no matching hits."
    elif kept < total_hits:
        message = f"{prefix}; {total_hits} hits matched, {kept} stored as evidence (limit {limit})."
    else:
        message = f"{prefix}; {total_hits} hits matched and {kept} stored as evidence."
    return f"{message} {skipped_note}".strip() if skipped_note else message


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
    elastic_queries = [
        query
        for query in playbook.queries
        if (query.platform or "").strip().lower() in ELASTIC_PLATFORMS
    ]
    splunk_queries = [
        query
        for query in playbook.queries
        if (query.platform or "").strip().lower() in SPLUNK_PLATFORMS
    ]
    if not elastic_queries and not splunk_queries:
        run.status = RunStatus.completed
        run.finished_at = _utc_now()
        run.message = (
            "No Elasticsearch queries in the playbook; the session was created for "
            "manual execution."
        )
        db.commit()
        return

    schedule_limit = max(1, min(schedule.max_results, 1000))
    elastic_adapter = None
    splunk_adapter = None
    skipped_splunk = 0

    if elastic_queries:
        try:
            elastic_adapter = build_elastic_adapter(settings)
        except ElasticError as exc:
            _fail_run(db, run, str(exc))
            return
        if elastic_adapter is None:
            _fail_run(
                db,
                run,
                "Elasticsearch is not configured: set GOLEK_ELASTIC_URL, "
                "GOLEK_ELASTIC_ALLOWED_HOSTS and GOLEK_ELASTIC_API_KEY.",
            )
            return
        config = elastic_adapter.config
        if len(elastic_queries) > config.max_queries_per_run:
            _fail_run(
                db,
                run,
                f"Playbook has {len(elastic_queries)} Elasticsearch queries; the limit is "
                f"{config.max_queries_per_run} per run.",
            )
            return
        # Validate every query before the first request so a bad later query cannot
        # leave a run that already touched the cluster.
        for query in elastic_queries:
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

    if splunk_queries:
        try:
            splunk_adapter = build_splunk_adapter(settings)
        except SplunkError as exc:
            _fail_run(db, run, str(exc))
            return
        if splunk_adapter is None:
            if not elastic_queries:
                # Keep the pre-adapter behaviour for a Splunk-only playbook on a
                # deployment without Splunk: create the session for manual work.
                run.status = RunStatus.completed
                run.finished_at = _utc_now()
                run.message = (
                    "Splunk is not configured, so its queries were left for manual execution; "
                    "set GOLEK_SPLUNK_URL, GOLEK_SPLUNK_ALLOWED_HOSTS and GOLEK_SPLUNK_TOKEN."
                )
                db.commit()
                return
            # Mixed Elastic + Splunk playbook: keep running the configured adapter and
            # report that the Splunk queries were left for the analyst.
            skipped_splunk = len(splunk_queries)
        else:
            config = splunk_adapter.config
            if len(splunk_queries) > config.max_queries_per_run:
                _fail_run(
                    db,
                    run,
                    f"Playbook has {len(splunk_queries)} Splunk queries; the limit is "
                    f"{config.max_queries_per_run} per run.",
                )
                return
            for query in splunk_queries:
                text = query.query or ""
                if not text.strip():
                    _fail_run(db, run, "A Splunk query in the playbook is empty.")
                    return
                if len(text) > config.max_query_chars:
                    _fail_run(
                        db,
                        run,
                        f"A Splunk query is longer than {config.max_query_chars} characters.",
                    )
                    return
                if "\x00" in text:
                    _fail_run(db, run, "A Splunk query contains a NUL byte.")
                    return
                try:
                    splunk_adapter.validate_query(text)
                except SplunkError as exc:
                    _fail_run(db, run, f"Invalid Splunk query: {exc}")
                    return

    # Execute queries in playbook order while keeping only the configured adapters.
    plan: list[tuple[str, Any, Any]] = []
    for query in playbook.queries:
        platform = (query.platform or "").strip().lower()
        if platform in ELASTIC_PLATFORMS and elastic_adapter is not None:
            plan.append(("Elasticsearch", elastic_adapter, query))
        elif platform in SPLUNK_PLATFORMS and splunk_adapter is not None:
            plan.append(("Splunk", splunk_adapter, query))
    caps = [adapter.config.max_results for _, adapter, _ in plan]
    limit = max(1, min(schedule_limit, min(caps))) if caps else schedule_limit

    candidates: list[_Candidate] = []
    seen: set[str] = set()
    total_hits = 0
    queries_executed = 0
    counts: dict[str, int] = {}
    try:
        for platform, adapter, query in plan:
            size = min(schedule_limit, adapter.config.max_results)
            if platform == "Elasticsearch":
                result = adapter.search(
                    query.query,
                    index=schedule.index_pattern,
                    lookback_hours=schedule.lookback_hours,
                    size=size,
                )
            else:
                result = adapter.search(
                    query.query,
                    lookback_hours=schedule.lookback_hours,
                    size=size,
                )
            queries_executed += 1
            counts[platform] = counts.get(platform, 0) + 1
            total_hits += result.total
            for hit in result.hits:
                if hit.reference in seen:
                    continue
                seen.add(hit.reference)
                candidates.append(
                    _Candidate(
                        platform=platform,
                        query=query.query,
                        location=f"{hit.index}/{hit.id}",
                        reference=hit.reference,
                        source=hit.source,
                        timestamp=hit.timestamp,
                        total=result.total,
                        took_ms=result.took_ms,
                    )
                )
    except (ElasticError, SplunkError) as exc:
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

    for candidate in chosen:
        item = _evidence_from_candidate(
            playbook=playbook,
            candidate=candidate,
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
    skipped_note = ""
    if skipped_splunk:
        noun = "query" if skipped_splunk == 1 else "queries"
        skipped_note = (
            f"Splunk is not configured; {skipped_splunk} Splunk {noun} left for manual execution."
        )
    run.message = _run_message(
        counts,
        total_hits,
        len(chosen),
        limit,
        skipped_note=skipped_note,
    )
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
    """Run every enabled schedule whose next_run_at is due, up to a bounded batch.

    A database lease serialises ticks across API replicas (a concurrent tick gets
    ``busy: true``), and each due slot is claimed with a conditional
    ``next_run_at`` update before it runs. The claim is the final guard if a lease
    expires during a long tick or a replica crashes mid-run.
    """
    moment = _as_utc(now) or _utc_now()
    if not _TICK_LOCK.acquire(blocking=False):
        return HuntTickResult(now=moment, busy=True, ran=0, runs=[])
    owner = _INSTANCE_ID
    lease_acquired = False
    try:
        try:
            lease_acquired = acquire_tick_lease(db, owner)
        except Exception:
            db.rollback()
            raise
        if not lease_acquired:
            return HuntTickResult(now=moment, busy=True, ran=0, runs=[])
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
            schedule_id = schedule.id
            try:
                if not renew_tick_lease(db, owner):
                    logger.warning(
                        "Scheduler lease for %s was taken over; stopping this tick early", owner
                    )
                    break
                next_run = _next_run(schedule.cron, schedule.timezone, moment)
                if not _claim_schedule(db, schedule, next_run, moment):
                    logger.info(
                        "Schedule %s was already claimed by another tick; skipping", schedule_id
                    )
                    continue
                run = _create_run(db, schedule, RunTrigger.scheduled, moment)
                _execute_run(db, schedule, run, moment)
                db.refresh(run)
                runs.append(run)
            except HTTPException as exc:
                db.rollback()
                logger.warning("Skipping schedule %s: %s", schedule_id, exc.detail)
            except Exception:
                db.rollback()
                logger.exception("Scheduled hunt for schedule %s failed", schedule_id)
        return HuntTickResult(
            now=moment,
            busy=False,
            ran=len(runs),
            runs=[HuntRunRead.model_validate(run) for run in runs],
        )
    finally:
        if lease_acquired:
            try:
                release_tick_lease(db, owner)
            except Exception:
                db.rollback()
                logger.exception("Could not release the scheduler tick lease")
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
