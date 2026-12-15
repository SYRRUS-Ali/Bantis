"""Bounded durable event delivery with an explicit background worker."""
import argparse
from contextlib import contextmanager
import http.client
import json
import os
import sqlite3
import stat
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit


def endpoint(base_url):
    parsed = urlsplit(base_url)
    if (parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username
            or parsed.password or parsed.query or parsed.fragment
            or any(ord(char) < 32 or ord(char) == 127 for char in base_url)):
        raise ValueError('Delivery URL must be HTTP(S) without credentials, query or fragment')
    _ = parsed.port
    return parsed


def read_token(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor) as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > 1024:
            raise ValueError('Private producer token file required')
        token = source.read().strip()
    if not 32 <= len(token) <= 512 or not token.isascii() or any(char.isspace() for char in token):
        raise ValueError('Producer token must contain 32–512 ASCII characters without whitespace')
    return token


class Outbox:
    def __init__(self, path, limit=1000):
        self.path, self.limit = Path(path), limit
        if not self.path.is_absolute():
            raise ValueError("Outbox path must be absolute")
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.path.parent.stat().st_uid != os.getuid() or self.path.parent.stat().st_mode & 0o077:
            raise ValueError('Outbox directory must be private and operator-owned')
        fd = os.open(self.path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        info = os.fstat(fd)
        os.close(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("Outbox must be private")
        with self.connect() as db:
            db.execute('CREATE TABLE IF NOT EXISTS delivery (id TEXT PRIMARY KEY, payload TEXT, state TEXT, attempts INTEGER, next_at REAL, status INTEGER)')

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=0.1)
        if db.execute('PRAGMA page_size').fetchone()[0] != 4096 or db.execute('PRAGMA max_page_count=16384').fetchone()[0] > 16384:
            db.close()
            raise ValueError('Outbox storage exceeds the supported 64 MiB page contract')
        try:
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def enqueue(self, payload):
        if not isinstance(payload.get('event_id'), str) or not 1 <= len(payload['event_id']) <= 256:
            raise ValueError('A stable event ID is required')
        body = json.dumps(payload, sort_keys=True, separators=(',', ':'), allow_nan=False)
        if len(body.encode()) > 65536:
            raise ValueError('Event exceeds 65536 bytes')
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            old = db.execute('SELECT payload FROM delivery WHERE id=?', (payload['event_id'],)).fetchone()
            if old:
                if old[0] != body:
                    raise ValueError('Conflicting outbox event ID')
                return
            if db.execute('SELECT count(*) FROM delivery').fetchone()[0] >= self.limit:
                raise ValueError('Outbox is full')
            db.execute('INSERT INTO delivery VALUES (?, ?, ?, 0, 0, NULL)', (payload['event_id'], body, 'pending'))

    def status(self):
        with self.connect() as db:
            return dict(db.execute('SELECT state, count(*) FROM delivery GROUP BY state'))

    def deliver_once(self, base_url, token, now=None):
        now = time.time() if now is None else now
        parsed = endpoint(base_url)
        with self.connect() as db:
            rows = db.execute("SELECT id,payload,attempts FROM delivery WHERE state='pending' AND next_at<=? ORDER BY rowid LIMIT 20", (now,)).fetchall()
        for identity, body, attempts in rows:
            connection = (http.client.HTTPSConnection if parsed.scheme == 'https' else http.client.HTTPConnection)(parsed.hostname, parsed.port, timeout=2)
            code = 0
            try:
                connection.request('POST', parsed.path.rstrip('/') + '/events', body=body.encode(), headers={'Content-Type':'application/json', 'Authorization':'Bearer ' + token})
                response = connection.getresponse()
                code = response.status
            except (OSError, http.client.HTTPException):
                pass
            finally:
                connection.close()
            with self.connect() as db:
                if code in (200, 201):
                    db.execute('DELETE FROM delivery WHERE id=?', (identity,))
                else:
                    temporary = code == 0 or code == 429 or code >= 500
                    db.execute('UPDATE delivery SET state=?, attempts=attempts+1, next_at=?, status=? WHERE id=?',
                               ('pending' if temporary else 'blocked', now + min(60, 2 ** min(attempts, 6)), code, identity))


class DeliveryHandlerMixin:
    def setup_delivery(self, base_url):
        endpoint(base_url)
        self.base_url = base_url
        path = os.environ.get('EVENT_OUTBOX_PATH')
        if not path:
            raise ValueError('EVENT_OUTBOX_PATH is required when event forwarding is enabled')
        self.outbox = Outbox(path)
        token_file = os.environ.get('EVENT_PRODUCER_TOKEN_FILE')
        if token_file:
            token = read_token(token_file)
            if not 32 <= len(token) <= 512 or not token.isascii() or any(char.isspace() for char in token):
                raise ValueError('Producer token must contain at least 32 characters')
        elif os.environ.get('BANTIS_ALLOW_UNAUTHENTICATED_EVENTS') == 'true':
            token = ''
        else:
            raise ValueError('EVENT_PRODUCER_TOKEN_FILE is required for event forwarding')
        self._delivery_stop = threading.Event()
        def run():
            while not self._delivery_stop.wait(0.2):
                try:
                    self.outbox.deliver_once(base_url, token)
                except (OSError, ValueError, sqlite3.Error):
                    print('Delivery worker unavailable; inspect outbox storage', file=sys.stderr)
        self._delivery_thread = threading.Thread(target=run, daemon=True, name='event-delivery')
        self._delivery_thread.start()

    def close(self):
        if hasattr(self, '_delivery_stop'):
            self._delivery_stop.set()
        super().close()

    def emit(self, record):
        if not hasattr(record, 'event_id'):
            return
        try:
            self.outbox.enqueue(json.loads(self.format(record)))
        except (OSError, ValueError, sqlite3.Error):
            print('Event was not queued; inspect producer outbox capacity and permissions', file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--status', action='store_true')
    parser.add_argument('--retry-blocked', action='store_true', help='Explicitly retry blocked records after correcting their cause')
    args = parser.parse_args()
    path = Path(os.environ['EVENT_OUTBOX_PATH'])
    if args.status:
        if not path.exists():
            print(json.dumps({'status': 'unconfigured'}))
            return
        with sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True) as db:
            print(json.dumps({'counts': dict(db.execute('SELECT state,count(*) FROM delivery GROUP BY state')),
                              'http_results': dict(db.execute('SELECT status,count(*) FROM delivery WHERE status IS NOT NULL GROUP BY status'))}))
        return
    outbox = Outbox(path)
    if args.retry_blocked:
        with outbox.connect() as db:
            db.execute("UPDATE delivery SET state='pending',next_at=0 WHERE state='blocked'")
        return
    token = read_token(os.environ['EVENT_PRODUCER_TOKEN_FILE'])
    if not 32 <= len(token) <= 512 or not token.isascii() or any(char.isspace() for char in token):
        raise ValueError('Producer token must contain at least 32 characters')
    while True:
        outbox.deliver_once(os.environ['DETECTION_ENGINE_URL'], token)
        time.sleep(1)