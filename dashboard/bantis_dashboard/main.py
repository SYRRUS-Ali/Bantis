import asyncio
import hmac
import json
import secrets
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import anyio
import httpx
from fastapi import (
    Depends,
    FastAPI,
    HTTPException,
    Query,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import __version__, recorder
from .exercises import RUN_SCHEMA, Runs, Launch
from .findings import Candidate, Edit, Findings, Retest, Review
from .engagements import EngagementStore
from .scope import SCENARIOS, DestinationCheck, EngagementInput, EngagementUpdate, TargetUpdate, validate_destination
from .audit import AuditPage, AuditReader
from .admin import AdminError, AdminStore, AuthLimiter, Credentials, NewAdmin
from .config import Settings
from .copilot import CopilotClient, Question
from .coverage import CoverageClient
from .detection import DetectionClient, Incident, IncidentPage, Severity, UpstreamError
from .live_feed import LiveFeed
from .response import Decision, ResponseController
from .provider_setup import ProviderSave, ProviderSetup, ProviderTest
from .permissions_setup import PermissionsSave, PermissionsSetup
from .secret_store import SecretStore
from .orchestration import Orchestrator, StartServices
from .telegram_setup import TelegramSave, TelegramSetup, TelegramTest
from .walkthrough import aggregate
from .source_code import Stage, exercise_code, stage_code

STATIC = Path(__file__).parent / "static"
COOKIE = "bantis_dashboard_session"


class Login(BaseModel):
    token: str = Field(min_length=1, max_length=512, repr=False)


class Sessions:
    def __init__(self, duration: int):
        self.duration = duration
        self.entries: dict[str, float] = {}

    def valid(self, session_id: str | None) -> bool:
        return self.entries.get(session_id, 0) > time.monotonic()

    def issue(self) -> str:
        now = time.monotonic()
        self.entries = {
            key: expiry for key, expiry in self.entries.items() if expiry > now
        }
        if len(self.entries) >= 128:
            raise HTTPException(429, "Session limit reached; sign out unused sessions")
        session_id = secrets.token_urlsafe(32)
        self.entries[session_id] = now + self.duration
        return session_id


class StatusFeed:
    def __init__(self, detection: DetectionClient, interval: float):
        self.detection = detection
        self.interval = interval
        self.changed = asyncio.Condition()
        self.snapshot = {
            "type": "dashboard.snapshot",
            "sequence": 0,
            "observed_at": None,
            "last_success_at": None,
            "detection_engine": {"status": "connecting", "total_incidents": None},
        }

    async def poll(self):
        now = datetime.now(timezone.utc).isoformat()
        previous = self.snapshot
        try:
            page = await self.detection.incidents({"limit": 1, "offset": 0})
            engine = {"status": "available", "total_incidents": page.total}
            success = now
        except UpstreamError:
            engine = {
                "status": "unavailable",
                "total_incidents": previous["detection_engine"]["total_incidents"],
            }
            success = previous["last_success_at"]
        async with self.changed:
            self.snapshot = {
                "type": "dashboard.snapshot",
                "sequence": previous["sequence"] + 1,
                "observed_at": now,
                "last_success_at": success,
                "detection_engine": engine,
            }
            self.changed.notify_all()

    async def run(self):
        while True:
            await self.poll()
            await asyncio.sleep(self.interval)


def create_app(
    settings: Settings | None = None, *, transport=None, copilot_transport=None,
    provider_transport=None, telegram_transport=None, orchestration_runner=None,
    coverage_transport=None,
) -> FastAPI:
    settings = settings or Settings.from_env()
    sessions = Sessions(settings.session_seconds)
    audit_reader = AuditReader(settings.audit_path)
    controller = ResponseController(settings.response_enabled)
    admin = AdminStore(settings.state_dir) if settings.state_dir else None
    engagement_store = EngagementStore(settings.state_dir) if admin else None
    runs = Runs(settings.state_dir, engagement_store, settings.exercise_stop_dir) if engagement_store and (settings.exercise_enabled or (settings.state_dir / "exercises.sqlite3").exists()) else None
    findings = Findings(engagement_store, runs, settings.findings_enabled) if engagement_store else None
    auth_limiter = AuthLimiter()
    secret_store = SecretStore(settings.state_dir, settings.secrets_key_file) if admin else None
    permissions = PermissionsSetup(secret_store, response_enabled=settings.response_enabled) if admin else None
    provider_setup = ProviderSetup(settings.state_dir, transport=provider_transport, store=secret_store) if admin else None
    telegram_setup = TelegramSetup(settings.state_dir, transport=telegram_transport, store=secret_store) if admin else None
    setup_services = [service for service in (provider_setup, telegram_setup) if service]

    for service in setup_services:
        service.migrate()

    orchestration = Orchestrator(settings, secret_store, permissions, provider_setup, telegram_setup,
                                 runner=orchestration_runner) if admin and settings.orchestration_enabled else None
    copilot_token = orchestration.copilot_token if orchestration else settings.copilot_token

    @asynccontextmanager
    async def lifespan(app):
        async with (
            httpx.AsyncClient(
                base_url=settings.detection_url + "/",
                timeout=3.0,
                follow_redirects=False,
                trust_env=False,
                transport=transport,
            ) as client,
            httpx.AsyncClient(
                base_url=settings.copilot_url + "/",
                headers={"Authorization": f"Bearer {copilot_token}"}
                if copilot_token
                else {},
                follow_redirects=False,
                trust_env=False,
                transport=copilot_transport,
            ) as copilot_client,
            httpx.AsyncClient(
                base_url=(settings.gap_detector_url or "http://127.0.0.1:8300") + "/",
                timeout=3.0,
                follow_redirects=False,
                trust_env=False,
                transport=coverage_transport,
            ) as coverage_client,
        ):
            app.state.coverage = CoverageClient(coverage_client, bool(settings.gap_detector_url))
            app.state.copilot = CopilotClient(
                copilot_client, bool(copilot_token)
            )
            app.state.detection = DetectionClient(client)
            app.state.feed = StatusFeed(app.state.detection, settings.poll_seconds)
            app.state.live_feed = LiveFeed(app.state.detection, settings.poll_seconds)
            tasks = [
                asyncio.create_task(feed.run())
                for feed in (app.state.feed, app.state.live_feed)
            ]
            if setup_services:
                async def expire_setup_tests():
                    while True:
                        await asyncio.sleep(30)
                        for service in setup_services:
                            service.expire()

                tasks.append(asyncio.create_task(expire_setup_tests()))
            if orchestration:
                await orchestration.open()
            try:
                yield
            finally:
                if orchestration:
                    await orchestration.close()
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                sessions.entries.clear()
                for service in setup_services:
                    service.clear()

    app = FastAPI(
        title="Bantis Dashboard",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.sessions = sessions
    app.add_middleware(
        TrustedHostMiddleware, allowed_hosts=[urlsplit(settings.origin).hostname]
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "connect-src 'self'; img-src 'self'; object-src 'none'; "
            "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
        return response

    def same_origin(request: Request):
        origin = request.headers.get("origin")
        if origin is not None and origin != settings.origin:
            raise HTTPException(403, "Cross-origin request rejected")

    def authenticated(request: Request):
        if not sessions.valid(request.cookies.get(COOKIE)):
            raise HTTPException(401, "Sign in to access the dashboard")

    @app.exception_handler(AdminError)
    async def admin_error(request, exc):
        headers = {"Retry-After": "60"} if exc.status == 429 else None
        return JSONResponse(status_code=exc.status, content={"detail": exc.message}, headers=headers)

    @app.exception_handler(UpstreamError)
    async def upstream_error(request, exc):
        return JSONResponse(status_code=exc.status, content={"detail": exc.message})

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, exc):
        # Validation errors must never echo the login token or arbitrary request input.
        message = "Invalid request parameters"
        if request.url.path == "/api/setup/admin":
            message = ("Use a username of 3–64 letters, digits, dots, underscores, or hyphens, "
                       "starting with a letter or digit. Passwords must match, contain 15–128 "
                       "characters, and must not be blank. A bootstrap token is required.")
        elif request.url.path == "/api/setup/telegram/test":
            message = ("Enter a bot token containing a numeric bot ID, a colon, and its secret, "
                       "plus a nonzero numeric chat ID (including its minus sign for groups) "
                       "or a public channel username such as @my_channel.")
        return JSONResponse(status_code=422, content={"detail": message})

    @app.get("/health")
    async def health():
        return {"status": "ok", "service": "dashboard"}

    def issue_session(request: Request, response: Response):
        existing = request.cookies.get(COOKIE)
        session_id = sessions.issue()
        sessions.entries.pop(existing, None)
        if existing:
            for service in setup_services:
                service.forget(existing)
        response.set_cookie(
            COOKIE,
            session_id,
            httponly=True,
            samesite="strict",
            secure=settings.origin.startswith("https://"),
            max_age=settings.session_seconds,
        )
        return {"authenticated": True}

    def exact_origin(request: Request):
        if request.headers.get("origin") != settings.origin:
            raise HTTPException(403, "An exact dashboard Origin is required")

    def require_capability(capability):
        if permissions:
            permissions.require(capability)

    def permissions_configured():
        if permissions is None:
            raise AdminError(503, "Enable administrator setup to configure permissions and encrypted storage")

    def engagements_configured():
        if engagement_store is None:
            raise AdminError(503, "Engagement storage requires a private DASHBOARD_STATE_DIR")

    def engagement_edit():
        engagements_configured()
        if not settings.engagement_edit_enabled:
            raise AdminError(403, "Scope editing is disabled by the host operator")

    def exercise_available():
        if runs is None:
            raise AdminError(403, "Exercise launch is disabled by the host operator")

    def exercise_launch():
        exercise_available()
        if not settings.exercise_enabled:
            raise AdminError(403, "Exercise management is disabled by the host operator")

    @app.get('/api/exercises/capabilities', dependencies=[Depends(authenticated)])
    def exercise_capabilities():
        launch = runs is not None and settings.exercise_enabled
        return {'read': runs is not None, 'launch': launch, 'scenario_ids': ['noop'] if launch else [],
                'recorder': recorder('dashboard'), 'run_schema': RUN_SCHEMA}

    @app.post('/api/engagements/{engagement_id}/runs', status_code=202,
              dependencies=[Depends(authenticated), Depends(exact_origin), Depends(exercise_launch)])
    def launch_exercise(engagement_id: str, body: Launch):
        return runs.public(runs.launch(engagement_id, body))

    @app.get('/api/exercises', dependencies=[Depends(authenticated), Depends(exercise_available)])
    def list_exercises(engagement_id: str = Query(pattern=r"^eng_[0-9a-f]{32}$")):
        return runs.read(engagement_id=engagement_id)

    @app.get('/api/exercises/{run_id}', dependencies=[Depends(authenticated), Depends(exercise_available)])
    def read_exercise(run_id: str):
        return runs.read(run_id)

    @app.get('/api/exercises/{run_id}/steps/{step_id}/code',
             dependencies=[Depends(authenticated), Depends(exercise_available)])
    def exercise_step_code(run_id: str, step_id: str):
        for step in runs.read(run_id)['steps']:
            if step['step_id'] == step_id:
                return exercise_code(step['code'])
        raise AdminError(404, 'Exercise observation not found')

    @app.post('/api/exercises/{run_id}/cancel',
              dependencies=[Depends(authenticated), Depends(exact_origin), Depends(exercise_launch)])
    def cancel_exercise(run_id: str):
        return runs.cancel(run_id)

    def findings_edit():
        if not settings.findings_enabled:
            raise AdminError(403, "Finding changes disabled by the host operator")

    finding_path = "/api/engagements/{engagement_id}/findings"
    read_findings = [Depends(authenticated), Depends(engagements_configured)]
    write_findings = [*read_findings, Depends(exact_origin), Depends(findings_edit)]

    @app.get(finding_path, dependencies=read_findings)
    def list_findings(engagement_id: str):
        return {"edit": settings.findings_enabled, "items": findings.list(engagement_id)}

    @app.post(finding_path, status_code=201, dependencies=write_findings)
    def create_finding(engagement_id: str, body: Candidate):
        return findings.save(engagement_id, body)

    @app.get(finding_path + "/{identity}", dependencies=read_findings)
    def get_finding(engagement_id: str, identity: str):
        return findings.detail(engagement_id, identity)

    @app.put(finding_path + "/{identity}", dependencies=write_findings)
    def edit_finding(engagement_id: str, identity: str, body: Edit):
        return findings.save(engagement_id, body, identity)

    @app.post(finding_path + "/{identity}/review", dependencies=write_findings)
    def review_finding(engagement_id: str, identity: str, body: Review):
        return findings.save(engagement_id, body, identity)

    @app.post(finding_path + "/{identity}/retest", dependencies=write_findings)
    def retest_finding(engagement_id: str, identity: str, body: Retest):
        return findings.save(engagement_id, body, identity)

    @app.get(finding_path + "/{identity}/export", dependencies=read_findings)
    def export_finding(engagement_id: str, identity: str):
        report = findings.detail(engagement_id, identity)
        report["scope"] = "Operator observation only. Event IDs do not prove delivery or verified impact."
        return Response(json.dumps(report, indent=2, sort_keys=True) + "\n", media_type="application/json",
                        headers={"Content-Disposition": 'attachment; filename="finding.json"'})

    @app.get('/api/engagements/capabilities', dependencies=[Depends(authenticated)])
    def engagement_capabilities():
        return {'configured': engagement_store is not None,
                'edit_scope': engagement_store is not None and settings.engagement_edit_enabled,
                'start_exercise': runs is not None and settings.exercise_enabled, 'scenario_ids': SCENARIOS, 'address_policy': 'loopback-only',
                'incident_assignment': 'Existing incidents remain unassigned; no historical records are modified'}

    @app.get('/api/engagements', dependencies=[Depends(authenticated), Depends(engagements_configured)])
    def list_engagements(limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=500)):
        return engagement_store.list(limit, offset)

    @app.post('/api/engagements', status_code=201, dependencies=[Depends(authenticated), Depends(exact_origin), Depends(engagement_edit)])
    def create_engagement(body: EngagementInput):
        return engagement_store.create(body)

    @app.get('/api/engagements/{engagement_id}', dependencies=[Depends(authenticated), Depends(engagements_configured)])
    def get_engagement(engagement_id: str):
        return engagement_store.detail(engagement_id)

    @app.put('/api/engagements/{engagement_id}', dependencies=[Depends(authenticated), Depends(exact_origin), Depends(engagement_edit)])
    def update_engagement(engagement_id: str, body: EngagementUpdate):
        return engagement_store.update(engagement_id, body.revision, body)

    @app.delete('/api/engagements/{engagement_id}', dependencies=[Depends(authenticated), Depends(exact_origin), Depends(engagement_edit)])
    def delete_engagement(engagement_id: str, revision: int = Query(ge=1)):
        return engagement_store.update(engagement_id, revision, delete=True)

    @app.get('/api/engagements/{engagement_id}/export', dependencies=[Depends(authenticated), Depends(engagements_configured)])
    def export_engagement(engagement_id: str):
        return engagement_store.public(engagement_store.detail(engagement_id))

    @app.post('/api/engagements/{engagement_id}/targets', status_code=201, dependencies=[Depends(authenticated), Depends(exact_origin), Depends(engagement_edit)])
    def add_target(engagement_id: str, body: TargetUpdate):
        return engagement_store.target_write(engagement_id, body.revision, body)

    @app.get('/api/engagements/{engagement_id}/targets/{target_id}', dependencies=[Depends(authenticated), Depends(engagements_configured)])
    def get_target(engagement_id: str, target_id: str):
        _, target = engagement_store.reference(engagement_id, target_id)
        return target

    @app.put('/api/engagements/{engagement_id}/targets/{target_id}', dependencies=[Depends(authenticated), Depends(exact_origin), Depends(engagement_edit)])
    def update_target(engagement_id: str, target_id: str, body: TargetUpdate):
        return engagement_store.target_write(engagement_id, body.revision, body, target_id=target_id)

    @app.delete('/api/engagements/{engagement_id}/targets/{target_id}', dependencies=[Depends(authenticated), Depends(exact_origin), Depends(engagement_edit)])
    def delete_target(engagement_id: str, target_id: str, revision: int = Query(ge=1)):
        return engagement_store.target_write(engagement_id, revision, target_id=target_id, delete=True)

    @app.post('/api/engagements/{engagement_id}/scope-check', dependencies=[Depends(authenticated), Depends(exact_origin), Depends(engagements_configured)])
    def scope_check(engagement_id: str, body: DestinationCheck):
        engagement, target = engagement_store.reference(engagement_id, body.target_id)
        try:
            return validate_destination(engagement, target, body)
        except ValueError as exc:
            raise AdminError(422, str(exc)) from exc

    @app.get("/api/setup/permissions", dependencies=[Depends(authenticated), Depends(permissions_configured)])
    def permissions_status():
        return permissions.status()

    @app.post("/api/setup/permissions", dependencies=[Depends(authenticated), Depends(exact_origin), Depends(permissions_configured)])
    def save_permissions(body: PermissionsSave):
        # Keep revocation and receipt consumption ordered within this process.
        with permissions.lock:
            result = permissions.save(body)
            for service in setup_services:
                service.clear()
            return result

    @app.get("/api/setup/services", dependencies=[Depends(authenticated)])
    def service_status():
        if orchestration is None:
            return {"enabled": False, "phase": "unavailable", "error": "Enable administrator mode and DASHBOARD_ORCHESTRATION_ENABLED on the host to manage services", "services": [], "logs": []}
        return orchestration.snapshot()

    @app.post("/api/setup/services/start", status_code=202, dependencies=[Depends(authenticated), Depends(exact_origin)])
    async def start_services(body: StartServices):
        if orchestration is None:
            raise AdminError(503, "Service orchestration is not enabled on this host")
        return await orchestration.start()

    def provider_configured():
        if provider_setup is None:
            raise AdminError(503, "Enable administrator setup to configure an AI provider")

    @app.get("/api/setup/provider", dependencies=[Depends(authenticated), Depends(provider_configured)])
    def provider_status():
        return provider_setup.status()

    @app.post("/api/setup/provider/test", dependencies=[Depends(authenticated), Depends(exact_origin), Depends(provider_configured)])
    def test_provider(request: Request, body: ProviderTest):
        with permissions.lock:
            require_capability("ai_requests")
            generation = permissions.generation
        session_id = request.cookies.get(COOKIE)
        result = provider_setup.test(body, session_id)
        with permissions.lock:
            if generation != permissions.generation:
                provider_setup.forget(session_id)
                raise HTTPException(409, "Permissions changed during testing. Test the connection again")
        if not sessions.valid(session_id):
            provider_setup.forget(session_id)
            raise HTTPException(401, "Session expired. Sign in and test the connection again")
        return result

    @app.post("/api/setup/provider", dependencies=[Depends(authenticated), Depends(exact_origin), Depends(provider_configured)])
    def save_provider(request: Request, body: ProviderSave):
        with permissions.lock:
            if body.provider != "none":
                require_capability("ai_requests")
            return provider_setup.save(body, request.cookies.get(COOKIE))

    def telegram_configured():
        if telegram_setup is None:
            raise AdminError(503, "Enable administrator setup to configure Telegram")

    @app.get("/api/setup/telegram", dependencies=[Depends(authenticated), Depends(telegram_configured)])
    def telegram_status():
        return telegram_setup.status()

    @app.post("/api/setup/telegram/test", dependencies=[Depends(authenticated), Depends(exact_origin), Depends(telegram_configured)])
    def test_telegram(request: Request, body: TelegramTest):
        with permissions.lock:
            require_capability("telegram_messages")
            generation = permissions.generation
        session_id = request.cookies.get(COOKIE)
        result = telegram_setup.test(body, session_id)
        with permissions.lock:
            if generation != permissions.generation:
                telegram_setup.forget(session_id)
                raise HTTPException(409, "Permissions changed during testing. Send a new test message")
        if not sessions.valid(session_id):
            telegram_setup.forget(session_id)
            raise HTTPException(401, "Session expired. Sign in and test Telegram again")
        return result

    @app.post("/api/setup/telegram", dependencies=[Depends(authenticated), Depends(exact_origin), Depends(telegram_configured)])
    def save_telegram(request: Request, body: TelegramSave):
        with permissions.lock:
            if body.enabled:
                require_capability("telegram_messages")
            return telegram_setup.save(body, request.cookies.get(COOKIE))

    @app.get("/api/setup")
    def setup_status():
        return {"enabled": admin is not None, "admin_created": admin.created() if admin else False}

    @app.post("/api/setup/admin", status_code=201, dependencies=[Depends(exact_origin)])
    def create_admin(body: NewAdmin):
        if admin is None:
            raise AdminError(503, "Administrator setup is not configured")
        if admin.created():
            raise AdminError(409, "Administrator already exists. Sign in to continue")
        auth_limiter.check()
        if not hmac.compare_digest(body.bootstrap_token.encode(), settings.token.encode()):
            raise AdminError(403, "Invalid setup bootstrap token")
        admin.create(body.username, body.password)
        # Account creation completes this step, not the remaining wizard steps.
        return {"created": True, "username": body.username}

    @app.post("/api/admin/session", dependencies=[Depends(exact_origin)])
    def admin_login(body: Credentials, request: Request, response: Response):
        if admin is None:
            raise AdminError(503, "Administrator sign-in is not configured")
        auth_limiter.check()
        if not admin.authenticate(body.username, body.password):
            raise AdminError(401, "Invalid administrator username or password")
        return issue_session(request, response)

    @app.post("/api/session", dependencies=[Depends(same_origin)])
    async def login(body: Login, request: Request, response: Response):
        if admin is not None:
            raise HTTPException(401, "Use administrator sign-in for this dashboard")
        if not hmac.compare_digest(body.token.encode(), settings.token.encode()):
            raise HTTPException(401, "Invalid dashboard access token")
        return issue_session(request, response)

    @app.get("/api/session", dependencies=[Depends(authenticated)])
    async def session():
        return {"authenticated": True}

    @app.delete("/api/session", dependencies=[Depends(same_origin)])
    async def logout(request: Request, response: Response):
        for service in setup_services:
            service.forget(request.cookies.get(COOKIE))
        sessions.entries.pop(request.cookies.get(COOKIE), None)
        response.delete_cookie(COOKIE)
        return {"authenticated": False}

    @app.get("/api/status", dependencies=[Depends(authenticated)])
    async def status(request: Request):
        return request.app.state.feed.snapshot

    @app.get("/api/live-feed", dependencies=[Depends(authenticated)])
    async def live_feed(request: Request):
        return request.app.state.live_feed.snapshot

    @app.get(
        "/api/audit-log",
        response_model=AuditPage,
        dependencies=[Depends(authenticated)],
    )
    def audit_log(
        actor: str | None = Query(default=None, max_length=512),
        action_id: str | None = Query(default=None, max_length=512),
        incident_id: str | None = Query(default=None, max_length=512),
        event: str | None = Query(default=None, max_length=200),
        status: str | None = Query(default=None, max_length=200),
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = Query(default=20, ge=1, le=100),
        offset: int = Query(default=0, ge=0, le=100000),
        through_sequence: int | None = Query(default=None, ge=0),
    ):
        if since is not None:
            since = Incident.utc_time(since)
        if until is not None:
            until = Incident.utc_time(until)
        if since and until and since > until:
            raise HTTPException(422, "Start time must be before end time")
        return audit_reader.page(
            limit=limit,
            offset=offset,
            through_sequence=through_sequence,
            since=since,
            until=until,
            actor=actor,
            action_id=action_id,
            incident_id=incident_id,
            event=event,
            status=status,
        )

    @app.get(
        "/api/incidents",
        response_model=IncidentPage,
        dependencies=[Depends(authenticated)],
    )
    async def incidents(
        request: Request,
        severity: Severity | None = None,
        pattern: str | None = Query(default=None, max_length=200),
        since: datetime | None = None,
        limit: int = Query(default=20, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ):
        params = {"limit": limit, "offset": offset}
        if severity is not None:
            params["severity"] = severity
        if pattern is not None:
            params["pattern"] = pattern
        if since is not None:
            params["since"] = since.isoformat()
        return await request.app.state.detection.incidents(params)

    @app.get(
        "/api/incidents/{incident_id}",
        response_model=Incident,
        dependencies=[Depends(authenticated)],
    )
    async def incident(request: Request, incident_id: str):
        return await request.app.state.detection.incident(incident_id)

    @app.get("/api/walkthrough/code/{stage}", dependencies=[Depends(authenticated)])
    def walkthrough_code(stage: Stage):
        return stage_code(stage)

    @app.get("/api/incidents/{incident_id}/walkthrough", dependencies=[Depends(authenticated)])
    async def walkthrough(request: Request, incident_id: str):
        return await aggregate(request.app.state, incident_id, controller, audit_reader)

    @app.get('/api/archive/events', dependencies=[Depends(authenticated)])
    async def archive_page(request: Request, incident_id: str | None = Query(None, max_length=256),
                           cursor: str | None = Query(None, max_length=2048)):
        return await request.app.state.detection.archive_page(incident_id=incident_id, cursor=cursor)

    @app.get(
        "/api/incidents/{incident_id}/events", dependencies=[Depends(authenticated)]
    )
    async def evidence(request: Request, incident_id: str):
        return await request.app.state.detection.evidence(incident_id)

    @app.get(
        "/api/incidents/{incident_id}/analysis", dependencies=[Depends(authenticated)]
    )
    async def analysis(request: Request, incident_id: str):
        await request.app.state.detection.incident(incident_id)
        return await request.app.state.copilot.request(incident_id, "analysis")

    @app.get(
        "/api/incidents/{incident_id}/questions", dependencies=[Depends(authenticated)]
    )
    async def questions(request: Request, incident_id: str):
        await request.app.state.detection.incident(incident_id)
        return await request.app.state.copilot.request(incident_id, "questions")

    @app.post(
        "/api/incidents/{incident_id}/questions",
        status_code=201,
        dependencies=[Depends(authenticated), Depends(same_origin)],
    )
    async def ask(request: Request, incident_id: str, body: Question):
        require_capability("ai_requests")
        await request.app.state.detection.incident(incident_id)
        return await request.app.state.copilot.request(incident_id, "questions", body)

    @app.get("/api/incidents/{incident_id}/proposals", dependencies=[Depends(authenticated)])
    def proposals(incident_id: str):
        return controller.request(incident_id)

    @app.post(
        "/api/incidents/{incident_id}/review",
        dependencies=[Depends(authenticated), Depends(same_origin)],
    )
    def review(incident_id: str, body: Decision):
        require_capability("response_decisions")
        return controller.request(incident_id, body)

    @app.websocket("/ws/setup/services")
    async def service_logs(websocket: WebSocket):
        session_id = websocket.cookies.get(COOKIE)
        if (orchestration is None or websocket.headers.get("origin") != settings.origin
                or not sessions.valid(session_id)):
            await websocket.close(code=1008)
            return
        await websocket.accept()

        async def updates():
            sequence, epoch = 0, None
            while True:
                if not sessions.valid(session_id):
                    await websocket.close(code=1008)
                    return
                snapshot = orchestration.snapshot(after=sequence, epoch=epoch)
                await asyncio.wait_for(websocket.send_json(snapshot), timeout=5)
                sequence, epoch = snapshot["last_sequence"], snapshot["epoch"]
                async with orchestration.changed:
                    with anyio.move_on_after(2):
                        await orchestration.changed.wait()
                await asyncio.sleep(0.2)

        async def disconnected():
            while True:
                if (await websocket.receive())["type"] == "websocket.disconnect":
                    return

        async with anyio.create_task_group() as tasks:
            async def run(operation):
                try:
                    await operation()
                except (WebSocketDisconnect, TimeoutError, RuntimeError):
                    pass
                finally:
                    tasks.cancel_scope.cancel()
            tasks.start_soon(run, updates)
            tasks.start_soon(run, disconnected)

    @app.websocket("/ws")
    @app.websocket("/ws/events")
    async def websocket(websocket: WebSocket):
        session_id = websocket.cookies.get(COOKIE)
        if websocket.headers.get("origin") != settings.origin or not sessions.valid(
            session_id
        ):
            await websocket.close(code=1008)
            return
        await websocket.accept()
        feed = (
            websocket.app.state.live_feed
            if websocket.url.path == "/ws/events"
            else websocket.app.state.feed
        )

        async def send_updates():
            sequence = -1
            while True:
                if not sessions.valid(session_id):
                    await websocket.close(code=1008)
                    return
                async with feed.changed:
                    await feed.changed.wait_for(
                        lambda previous=sequence: feed.snapshot["sequence"] != previous
                    )
                    snapshot = feed.snapshot
                    sequence = snapshot["sequence"]
                if not sessions.valid(session_id):
                    await websocket.close(code=1008)
                    return
                await asyncio.wait_for(websocket.send_json(snapshot), timeout=5)

        async def receive_disconnect():
            while True:
                message = await websocket.receive()
                if message["type"] == "websocket.disconnect":
                    return

        # Keep both stream tasks inside the connection's cancellation scope.
        # Raw asyncio tasks plus an unshielded gather can leak CancelledError
        # when ASGI shutdown races with disconnect cleanup.
        async with anyio.create_task_group() as tasks:

            async def run_stream(operation):
                try:
                    await operation()
                except (WebSocketDisconnect, TimeoutError, RuntimeError):
                    pass
                finally:
                    tasks.cancel_scope.cancel()

            tasks.start_soon(run_stream, send_updates)
            tasks.start_soon(run_stream, receive_disconnect)

    @app.get("/", include_in_schema=False)
    @app.get("/setup", include_in_schema=False)
    @app.get("/live-feed", include_in_schema=False)
    @app.get("/incidents", include_in_schema=False)
    @app.get("/targets", include_in_schema=False)
    @app.get("/exercises", include_in_schema=False)
    @app.get("/findings", include_in_schema=False)
    @app.get("/evidence", include_in_schema=False)
    @app.get("/audit-log", include_in_schema=False)
    @app.get("/engagements", include_in_schema=False)
    @app.get("/engagements/{engagement_id}", include_in_schema=False)
    async def index():
        return FileResponse(STATIC / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app