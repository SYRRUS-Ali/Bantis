import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from event_delivery import Outbox


def test_recovery_restart_and_permanent_failures(tmp_path):
    received = []
    class Handler(BaseHTTPRequestHandler):
        code = 503
        def log_message(self, *_):
            pass
        def do_POST(self):
            received.append((self.headers['Authorization'], self.rfile.read(int(self.headers['Content-Length']))))
            self.send_response(self.code)
            self.end_headers()
    box = Outbox(tmp_path / 'outbox.db', limit=2)
    event = {'event_id':'stable', 'timestamp':'2000-01-01T00:00:00Z'}
    box.enqueue(event)
    with ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f'http://127.0.0.1:{server.server_port}'
        try:
            box.deliver_once(url, 'synthetic-token', now=10)
            assert box.status() == {'pending':1}
            Handler.code = 201
            Outbox(box.path).deliver_once(url, 'synthetic-token', now=12)
            assert box.status() == {}
            assert received[0] == received[1]
            assert json.loads(received[0][1]) == event
            box.enqueue(event)
            Handler.code = 401
            box.deliver_once(url, 'wrong', now=20)
            count = len(received)
            box.deliver_once(url, 'wrong', now=10000)
            assert len(received) == count and box.status() == {'blocked':1}
        finally:
            server.shutdown()
            thread.join()


def test_conflicts_and_capacity(tmp_path):
    box = Outbox(tmp_path / 'outbox.db', limit=1)
    box.enqueue({'event_id':'one'})
    box.enqueue({'event_id':'one'})
    with pytest.raises(ValueError, match='Conflicting'):
        box.enqueue({'event_id':'one','changed':True})
    with pytest.raises(ValueError, match='full'):
        box.enqueue({'event_id':'two'})
    with pytest.raises(ValueError, match='65536'):
        box.enqueue({'event_id':'big','body':'x'*65536})


def test_logging_queues_without_waiting_for_network(tmp_path, monkeypatch):
    import logging
    from event_delivery import DeliveryHandlerMixin
    monkeypatch.setenv('EVENT_OUTBOX_PATH', str(tmp_path / 'events.db'))
    monkeypatch.setenv('BANTIS_ALLOW_UNAUTHENTICATED_EVENTS', 'true')
    entered, release = threading.Event(), threading.Event()
    def stalled(*args, **kwargs):
        entered.set()
        release.wait(3)
    monkeypatch.setattr(Outbox, 'deliver_once', stalled)
    class Handler(DeliveryHandlerMixin, logging.Handler):
        def __init__(self):
            super().__init__()
            self.setup_delivery('http://127.0.0.1:1')
    handler = Handler()
    handler.setFormatter(logging.Formatter('{"event_id":"identity"}', validate=False))
    record = logging.makeLogRecord({'event_id':'identity'})
    try:
        assert entered.wait(2)
        started = time.monotonic()
        handler.emit(record)
        assert time.monotonic() - started < 0.5
        assert handler.outbox.status() == {'pending':1}
    finally:
        release.set()
        handler.close()


@pytest.mark.parametrize('code',[400,403,409,413,422])
def test_permanent_responses_stay_blocked(tmp_path, monkeypatch, code):
    import http.client
    class Connection:
        def __init__(self,*args,**kwargs):
            pass
        def request(self,*args,**kwargs):
            pass
        def getresponse(self):
            return type('Response',(),{'status':code,'read':lambda self,*args:b''})()
        def close(self):
            pass
    monkeypatch.setattr(http.client, 'HTTPConnection', Connection)
    box = Outbox(tmp_path / 'outbox.db')
    box.enqueue({'event_id':'permanent'})
    box.deliver_once('http://127.0.0.1', 'token')
    assert box.status() == {'blocked':1}


def test_token_files_must_be_private(tmp_path):
    from event_delivery import read_token
    path = tmp_path / 'token'
    path.write_text('x'*32)
    path.chmod(0o600)
    assert read_token(path) == 'x'*32
    path.chmod(0o644)
    with pytest.raises(ValueError, match='Private'):
        read_token(path)

@pytest.mark.parametrize("value", ["x" * 31, "x" * 513, "a b" * 15, "é" * 32])
def test_token_reader_rejects_invalid_contents(tmp_path, value):
    from event_delivery import read_token
    path = tmp_path / "producer"
    path.write_text(value)
    path.chmod(0o600)
    with pytest.raises(ValueError, match="ASCII"):
        read_token(path)