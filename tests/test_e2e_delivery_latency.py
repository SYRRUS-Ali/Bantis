"""A Range request completes while its delivery transport is stalled."""
import importlib.util
import io
import logging
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_successful_request_does_not_wait_for_failed_delivery(tmp_path, monkeypatch):
    configured = load('range_delivery_logging', 'range/api/app/logging_config.py')
    middleware = load('range_access_middleware', 'range/api/app/middleware.py')
    monkeypatch.setenv('EVENT_OUTBOX_PATH', str(tmp_path / 'events.db'))
    monkeypatch.setenv('BANTIS_ALLOW_UNAUTHENTICATED_EVENTS', 'true')
    entered, release = threading.Event(), threading.Event()
    class Stalled(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass
        def do_POST(self):
            entered.set()
            release.wait(3)
            self.send_response(503)
            self.end_headers()
    with ThreadingHTTPServer(('127.0.0.1',0), Stalled) as remote:
        thread = threading.Thread(target=remote.serve_forever, daemon=True)
        thread.start()
        forwarder = configured.DetectionEngineHandler(f'http://127.0.0.1:{remote.server_port}')
        forwarder.setFormatter(configured.JSONFormatter())
        output = io.StringIO()
        stdout = logging.StreamHandler(output)
        stdout.setFormatter(configured.JSONFormatter())
        logger = logging.getLogger('app.access')
        monkeypatch.setattr(logger, 'handlers', [stdout, forwarder])
        monkeypatch.setattr(logger, 'level', logging.INFO)
        monkeypatch.setattr(logger, 'propagate', False)
        app = FastAPI()
        app.add_middleware(middleware.AccessLogMiddleware)
        @app.get('/fixture')
        def fixture():
            return {'status':'ok'}
        try:
            forwarder.outbox.enqueue({'event_id':'waiting'})
            assert entered.wait(2)
            with TestClient(app) as client:
                started = time.monotonic()
                response = client.get('/fixture')
                elapsed = time.monotonic() - started
            assert response.status_code == 200 and elapsed < 0.5
            assert forwarder.outbox.status()['pending'] == 2
            assert 'http_request' in output.getvalue()
        finally:
            release.set()
            forwarder.close()
            remote.shutdown()
            thread.join()