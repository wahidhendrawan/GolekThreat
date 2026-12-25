import asyncio
from contextlib import asynccontextmanager
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import inspect, text
from sqlalchemy.orm import Session

from .auth import (
    Principal,
    authenticate,
    bootstrap_admin,
    clear_login_failures,
    create_user,
    current_principal,
    handoff_principal,
    issue_token,
    locked_until,
    record_login_failure,
    require_role,
    revoke_token,
)
from .config import settings
from .db import Base, SessionLocal, engine, get_db
from .elastic import elastic_integration_status
from .handoffs import (
    ThreatDockHandoffEnvelope,
    get_handoff,
    handoff_payload,
    list_handoffs,
    receive_handoff,
)
from .models import Role, User
from .reports import render_html_report
from .scheduling import (
    create_schedule,
    delete_schedule,
    get_run,
    get_schedule,
    list_runs,
    list_schedules,
    run_schedule,
    scheduler_loop,
    tick_schedules,
    update_schedule,
)
from .schemas import (
    CoverageItem,
    ElasticIntegrationRead,
    EvidenceCreate,
    EvidenceRead,
    EvidenceUpdate,
    HuntRunRead,
    HuntScheduleCreate,
    HuntScheduleRead,
    HuntScheduleUpdate,
    HuntSessionCreate,
    HuntSessionRead,
    HuntSessionUpdate,
    HuntTickResult,
    LoginRequest,
    LoginResponse,
    MeRead,
    PlaybookCreate,
    PlaybookImportRequest,
    PlaybookImportResult,
    PlaybookRead,
    PlaybookUpdate,
    SecurityFindingsImportRequest,
    SecurityFindingsImportResult,
    SessionStepRead,
    SessionStepUpdate,
    SplunkIntegrationRead,
    ThreatDockHandoffDetail,
    ThreatDockHandoffRead,
    ThreatDockHandoffResult,
    UserCreate,
    UserRead,
)
from .seed import seed_playbooks
from .services import (
    add_evidence,
    coverage,
    create_playbook,
    delete_evidence,
    delete_playbook,
    delete_session,
    get_playbook,
    get_session,
    import_playbooks,
    import_security_findings,
    list_playbooks,
    list_sessions,
    render_markdown_report,
    start_session,
    update_evidence,
    update_playbook,
    update_session,
    update_session_step,
)
from .splunk import splunk_integration_status
from .yaml_io import YAML_MEDIA_TYPE, export_filename, parse_playbooks_yaml, render_playbooks_yaml


def drop_legacy_columns(bind=engine) -> None:
    """session_steps.playbook_step_id (removed) made every playbook edit fail once a hunt ran."""
    if "playbook_step_id" in {c["name"] for c in inspect(bind).get_columns("session_steps")}:
        with bind.begin() as conn:
            conn.execute(text("ALTER TABLE session_steps DROP COLUMN playbook_step_id"))


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(bind=engine)
    drop_legacy_columns()
    db = SessionLocal()
    try:
        seed_playbooks(db)
        bootstrap_admin(db)
    finally:
        db.close()
    stop_event = asyncio.Event()
    scheduler_task: asyncio.Task[None] | None = None
    if settings.golek_scheduler_enabled:
        scheduler_task = asyncio.create_task(scheduler_loop(stop_event))
    try:
        yield
    finally:
        if scheduler_task is not None:
            stop_event.set()
            try:
                await asyncio.wait_for(scheduler_task, timeout=5)
            except (TimeoutError, asyncio.CancelledError):
                scheduler_task.cancel()


app = FastAPI(
    title="GolekThreat API",
    description="Threat hunting playbook engine API.",
    version="0.1.0",
    lifespan=lifespan,
)
# Every route except /health and /auth/login needs a signed-in user or the shared API token.
# Reading needs the viewer role, hunting the analyst role, playbook deletion and users admin.
router = APIRouter(dependencies=[Depends(require_role(Role.viewer))])
# The ThreatDock receiver authenticates with its own dependency so a dedicated
# handoff token only grants access to the webhook route (see auth.handoff_principal).
handoff_router = APIRouter()
analyst = Depends(require_role(Role.analyst))
admin = Depends(require_role(Role.admin))

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/auth/login", response_model=LoginResponse)
def api_login(payload: LoginRequest, db: Session = Depends(get_db)) -> LoginResponse:
    locked = locked_until(payload.username)
    if locked:
        retry_after = max(1, int((locked - datetime.now(UTC)).total_seconds()))
        raise HTTPException(
            status_code=429,
            detail="Too many failed logins, try again later",
            headers={"Retry-After": str(retry_after)},
        )
    user = authenticate(db, payload.username, payload.password)
    if user is None:
        record_login_failure(payload.username)
        raise HTTPException(status_code=401, detail="Invalid username or password")
    clear_login_failures(payload.username)
    return LoginResponse(token=issue_token(db, user), username=user.username, role=user.role)


@router.post("/auth/logout", status_code=204)
def api_logout(
    principal: Principal = Depends(current_principal), db: Session = Depends(get_db)
) -> Response:
    if principal.token_hash:
        revoke_token(db, principal.token_hash)
    return Response(status_code=204)


@router.get("/auth/me", response_model=MeRead)
def api_me(principal: Principal = Depends(current_principal)) -> MeRead:
    return MeRead(username=principal.username, role=principal.role)


@router.get("/users", response_model=list[UserRead], dependencies=[admin])
def api_list_users(db: Session = Depends(get_db)) -> list:
    return db.query(User).order_by(User.username).all()


@router.post("/users", response_model=UserRead, status_code=201, dependencies=[admin])
def api_create_user(payload: UserCreate, db: Session = Depends(get_db)):
    return create_user(db, payload.username, payload.password, payload.role)


@router.delete("/users/{user_id}", status_code=204, dependencies=[admin])
def api_delete_user(
    user_id: int, principal: Principal = Depends(current_principal), db: Session = Depends(get_db)
) -> Response:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    if user.id == principal.user_id:
        raise HTTPException(status_code=409, detail="Cannot delete your own account")
    db.delete(user)
    db.commit()
    return Response(status_code=204)


@router.get("/playbooks", response_model=list[PlaybookRead])
def api_list_playbooks(db: Session = Depends(get_db)) -> list:
    return list_playbooks(db)


@router.get("/playbooks/export.yaml")
def api_export_playbooks(db: Session = Depends(get_db)) -> Response:
    return Response(
        render_playbooks_yaml(list_playbooks(db)),
        media_type=YAML_MEDIA_TYPE,
        headers={"Content-Disposition": 'attachment; filename="golekthreat-playbooks.yaml"'},
    )


@router.post(
    "/playbooks/import",
    response_model=PlaybookImportResult,
    dependencies=[analyst],
)
def api_import_playbooks(payload: PlaybookImportRequest, db: Session = Depends(get_db)):
    playbooks = parse_playbooks_yaml(payload.yaml)
    return import_playbooks(db, playbooks, on_conflict=payload.on_conflict, dry_run=payload.dry_run)


@router.post("/playbooks", response_model=PlaybookRead, status_code=201, dependencies=[analyst])
def api_create_playbook(payload: PlaybookCreate, db: Session = Depends(get_db)):
    return create_playbook(db, payload)


@router.put("/playbooks/{playbook_id}", response_model=PlaybookRead, dependencies=[analyst])
def api_update_playbook(playbook_id: int, payload: PlaybookUpdate, db: Session = Depends(get_db)):
    return update_playbook(db, playbook_id, payload)


@router.delete("/playbooks/{playbook_id}", status_code=204, dependencies=[admin])
def api_delete_playbook(playbook_id: int, db: Session = Depends(get_db)) -> Response:
    delete_playbook(db, playbook_id)
    return Response(status_code=204)


@router.get("/playbooks/{playbook_id}", response_model=PlaybookRead)
def api_get_playbook(playbook_id: int, db: Session = Depends(get_db)):
    return get_playbook(db, playbook_id)


@router.get("/playbooks/{playbook_id}/export.yaml")
def api_export_playbook(playbook_id: int, db: Session = Depends(get_db)) -> Response:
    playbook = get_playbook(db, playbook_id)
    return Response(
        render_playbooks_yaml([playbook]),
        media_type=YAML_MEDIA_TYPE,
        headers={"Content-Disposition": f'attachment; filename="{export_filename(playbook.slug)}"'},
    )


@router.post("/sessions", response_model=HuntSessionRead, status_code=201, dependencies=[analyst])
def api_start_session(payload: HuntSessionCreate, db: Session = Depends(get_db)):
    return start_session(db, payload)


@router.get("/sessions", response_model=list[HuntSessionRead])
def api_list_sessions(db: Session = Depends(get_db)) -> list:
    return list_sessions(db)


@router.get("/sessions/{session_id}", response_model=HuntSessionRead)
def api_get_session(session_id: int, db: Session = Depends(get_db)):
    return get_session(db, session_id)


@router.patch("/sessions/{session_id}", response_model=HuntSessionRead, dependencies=[analyst])
def api_update_session(session_id: int, payload: HuntSessionUpdate, db: Session = Depends(get_db)):
    return update_session(db, session_id, payload)


@router.delete("/sessions/{session_id}", status_code=204, dependencies=[analyst])
def api_delete_session(session_id: int, db: Session = Depends(get_db)) -> Response:
    delete_session(db, session_id)
    return Response(status_code=204)


@router.patch("/session-steps/{step_id}", response_model=SessionStepRead, dependencies=[analyst])
def api_update_session_step(
    step_id: int, payload: SessionStepUpdate, db: Session = Depends(get_db)
):
    return update_session_step(db, step_id, payload)


@router.post(
    "/sessions/{session_id}/evidence",
    response_model=EvidenceRead,
    status_code=201,
    dependencies=[analyst],
)
def api_add_evidence(session_id: int, payload: EvidenceCreate, db: Session = Depends(get_db)):
    return add_evidence(db, session_id, payload)


@router.patch("/evidence/{evidence_id}", response_model=EvidenceRead, dependencies=[analyst])
def api_update_evidence(evidence_id: int, payload: EvidenceUpdate, db: Session = Depends(get_db)):
    return update_evidence(db, evidence_id, payload)


@router.delete("/evidence/{evidence_id}", status_code=204, dependencies=[analyst])
def api_delete_evidence(evidence_id: int, db: Session = Depends(get_db)) -> Response:
    delete_evidence(db, evidence_id)
    return Response(status_code=204)


@router.post(
    "/sessions/{session_id}/evidence/import",
    response_model=SecurityFindingsImportResult,
    dependencies=[analyst],
)
def api_import_security_findings(
    session_id: int,
    payload: SecurityFindingsImportRequest,
    db: Session = Depends(get_db),
) -> SecurityFindingsImportResult:
    """Import a security-findings v0.1 bundle as evidence on one hunt session."""
    return import_security_findings(db, session_id, payload)


@router.get("/integrations/elasticsearch", response_model=ElasticIntegrationRead)
def api_elasticsearch_status() -> dict:
    """Show the Elasticsearch allowlist and bounds (never the API key)."""
    return elastic_integration_status(settings)


@router.get("/integrations/splunk", response_model=SplunkIntegrationRead)
def api_splunk_status() -> dict:
    """Show the Splunk allowlist and bounds (never the API token)."""
    return splunk_integration_status(settings)


@router.get("/integrations/threatdock/handoffs", response_model=list[ThreatDockHandoffRead])
def api_list_threatdock_handoffs(
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
) -> list:
    """List received ThreatDock cases, newest first (metadata only)."""
    return list_handoffs(db, limit=limit)


@router.get(
    "/integrations/threatdock/handoffs/{case_key}",
    response_model=ThreatDockHandoffDetail,
)
def api_get_threatdock_handoff(case_key: str, db: Session = Depends(get_db)) -> dict:
    """Show one received ThreatDock case, including the stored envelope."""
    handoff = get_handoff(db, case_key)
    return {
        **ThreatDockHandoffRead.model_validate(handoff).model_dump(),
        "payload": handoff_payload(handoff),
    }


@router.get("/schedules", response_model=list[HuntScheduleRead])
def api_list_schedules(db: Session = Depends(get_db)) -> list:
    return list_schedules(db)


@router.post(
    "/schedules",
    response_model=HuntScheduleRead,
    status_code=201,
    dependencies=[analyst],
)
def api_create_schedule(payload: HuntScheduleCreate, db: Session = Depends(get_db)):
    return create_schedule(db, payload)


@router.post("/schedules/tick", response_model=HuntTickResult, dependencies=[analyst])
def api_tick_schedules(db: Session = Depends(get_db)) -> HuntTickResult:
    """Run every due schedule once; call this from an external cron if the worker is off."""
    return tick_schedules(db)


@router.get("/schedules/{schedule_id}", response_model=HuntScheduleRead)
def api_get_schedule(schedule_id: int, db: Session = Depends(get_db)):
    return get_schedule(db, schedule_id)


@router.patch(
    "/schedules/{schedule_id}",
    response_model=HuntScheduleRead,
    dependencies=[analyst],
)
def api_update_schedule(
    schedule_id: int, payload: HuntScheduleUpdate, db: Session = Depends(get_db)
):
    return update_schedule(db, schedule_id, payload)


@router.delete("/schedules/{schedule_id}", status_code=204, dependencies=[analyst])
def api_delete_schedule(schedule_id: int, db: Session = Depends(get_db)) -> Response:
    delete_schedule(db, schedule_id)
    return Response(status_code=204)


@router.post(
    "/schedules/{schedule_id}/run",
    response_model=HuntRunRead,
    status_code=201,
    dependencies=[analyst],
)
def api_run_schedule(schedule_id: int, db: Session = Depends(get_db)) -> HuntRunRead:
    """Run a schedule now; the response records completed or failed plus any error."""
    return run_schedule(db, schedule_id)


@router.get("/schedules/{schedule_id}/runs", response_model=list[HuntRunRead])
def api_list_runs(schedule_id: int, db: Session = Depends(get_db)) -> list:
    return list_runs(db, schedule_id)


@router.get("/runs/{run_id}", response_model=HuntRunRead)
def api_get_run(run_id: int, db: Session = Depends(get_db)) -> HuntRunRead:
    return get_run(db, run_id)


@router.get("/coverage", response_model=list[CoverageItem])
def api_coverage(db: Session = Depends(get_db)) -> list[dict[str, str | int]]:
    return coverage(db)


@router.get("/sessions/{session_id}/report.md")
def api_report(session_id: int, db: Session = Depends(get_db)) -> Response:
    session = get_session(db, session_id)
    return Response(render_markdown_report(session), media_type="text/markdown")


@router.get("/sessions/{session_id}/report.html")
def api_report_html(session_id: int, db: Session = Depends(get_db)) -> Response:
    session = get_session(db, session_id)
    return Response(
        render_html_report(session),
        media_type="text/html",
        headers={
            "Content-Disposition": f'attachment; filename="golekthreat-session-{session.id}.html"'
        },
    )


@handoff_router.post(
    "/integrations/threatdock/handoffs",
    response_model=ThreatDockHandoffResult,
    status_code=201,
)
def api_receive_threatdock_handoff(
    payload: ThreatDockHandoffEnvelope,
    response: Response,
    principal: Principal = Depends(handoff_principal),
    db: Session = Depends(get_db),
) -> ThreatDockHandoffResult:
    """Receive a ``threatdock.case.handoff`` webhook and create/return its case."""
    handoff, duplicate = receive_handoff(db, payload, principal)
    if duplicate:
        response.status_code = 200
    base = ThreatDockHandoffRead.model_validate(handoff)
    return ThreatDockHandoffResult(
        **base.model_dump(),
        status="duplicate" if duplicate else "created",
    )


app.include_router(router)
app.include_router(handoff_router)
