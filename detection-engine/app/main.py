import logging
import json
from datetime import datetime, timezone
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.db import init_db
from app.approved_rules import load_approved_rules, registry_status
from app.routers import coverage, events, incidents, archive
from app.scheduler import CorrelationScheduler, interval_from_env


def _configure_logging() -> None:
    # uvicorn configures only its own loggers; without this, the scheduler's
    # INFO lines (incidents formed, the interval in use) were dropped.
    logger = logging.getLogger("detection_engine")
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(levelname)s:     %(name)s: %(message)s"))
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)


@asynccontextmanager
async def lifespan(app: FastAPI):
    _configure_logging()
    init_db()
    interval = interval_from_env()
    scheduler = CorrelationScheduler(interval) if interval > 0 else None
    app.state.scheduler = scheduler
    app.state.scheduler_interval = interval
    if scheduler is not None:
        scheduler.start()
    try:
        yield
    finally:
        if scheduler is not None:
            scheduler.stop()


app = FastAPI(title="Bantis Detection Engine", version="0.1.0", lifespan=lifespan)

app.include_router(events.router)
app.include_router(incidents.router)
app.include_router(coverage.router)
app.include_router(archive.router)


@app.get("/health")
def health_check() -> dict:
    load_approved_rules()
    registry = registry_status()
    scheduler = getattr(app.state, "scheduler", None)
    last_success = scheduler.last_success_at if scheduler else None
    freshness = "disabled" if scheduler is None else "unobserved"
    if last_success:
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(last_success)).total_seconds()
        freshness = "fresh" if age <= max(30, app.state.scheduler_interval * 3) else "stale"
    error = getattr(scheduler, 'last_error_code', None)
    if error:
        freshness = 'failed'
    return {"status": "ok", "readiness": "degraded" if registry["status"] == "invalid_or_unreadable" or error or freshness == 'stale' else "ready",
            "registry": registry,
            "scheduler": {"enabled": scheduler is not None,
                          "interval_seconds": getattr(app.state, "scheduler_interval", None),
                          "freshness": freshness,
                          "last_error_code": error,
                          "last_success_at": scheduler.last_success_at if scheduler else None}}

@app.exception_handler(RequestValidationError)
async def invalid_event(request, exc):
    return JSONResponse(status_code=422, content={"detail": "Invalid request fields"})


class IngestionSizeLimit:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http' or scope['method'] != 'POST' or scope['path'] != '/events':
            return await self.app(scope, receive, send)
        body = bytearray()
        while True:
            message = await receive()
            if message['type'] == 'http.disconnect':
                return
            body.extend(message.get('body', b''))
            if len(body) > 65536:
                return await JSONResponse(status_code=413, content={"detail": "Event body exceeds 65536 bytes"})(scope, receive, send)
            if not message.get('more_body'):
                break
        try:
            json.loads(body)
        except (ValueError, RecursionError):
            return await JSONResponse(status_code=400, content={"detail": "Invalid event JSON"})(scope, receive, send)
        buffered_body = [{'type': 'http.request', 'body': bytes(body), 'more_body': False}]
        async def buffered():
            return buffered_body.pop() if buffered_body else await receive()
        await self.app(scope, buffered, send)


app.add_middleware(IngestionSizeLimit)