"""Private, revisioned engagement scope records; no exercise execution."""
from __future__ import annotations

import os
import sqlite3
import stat
import uuid
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .admin import AdminError
from .scope import EngagementInput, TargetInput
from .secret_store import private_directory


class EngagementStore:
    def __init__(self, directory: Path):
        self.path = directory / 'engagements.sqlite3'
        try:
            private_directory(directory)
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600)
                created = True
            except FileExistsError:
                fd = os.open(self.path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
                created = False
            os.close(fd)
            with self.connection(initializing=True) as db:
                db.execute('BEGIN IMMEDIATE')
                version = db.execute('PRAGMA user_version').fetchone()[0]
                if created:
                    db.executescript('''
                        BEGIN IMMEDIATE;
                        CREATE TABLE engagements (
                            engagement_id TEXT PRIMARY KEY, revision INTEGER NOT NULL,
                            payload TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                            deleted INTEGER NOT NULL DEFAULT 0
                        );
                        CREATE TABLE targets (
                            target_id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
                            identity TEXT NOT NULL, payload TEXT NOT NULL,
                            deleted INTEGER NOT NULL DEFAULT 0
                        );
                        CREATE UNIQUE INDEX target_identity ON targets(engagement_id, identity) WHERE deleted=0;
                        CREATE TABLE scope_changes (
                            sequence INTEGER PRIMARY KEY, engagement_id TEXT NOT NULL,
                            revision INTEGER NOT NULL, operation TEXT NOT NULL, at TEXT NOT NULL,
                            actor TEXT NOT NULL
                        );
                        PRAGMA user_version=1;
                        COMMIT;
                    ''')
                elif version != 1:
                    raise AdminError(503, 'Unsupported engagement schema; restore a compatible private database')
                else:
                    # Existing state must contain the supported schema, never silently recreate it.
                    db.execute('SELECT engagement_id, revision, payload, deleted FROM engagements LIMIT 0')
                    db.execute('SELECT target_id, engagement_id, identity, payload, deleted FROM targets LIMIT 0')
                    db.execute('SELECT sequence, engagement_id, revision, operation, at, actor FROM scope_changes LIMIT 0')
                    db.commit()
        except (OSError, sqlite3.Error) as exc:
            raise AdminError(503, 'Engagement storage unavailable; check private state and schema') from exc

    @contextmanager
    def connection(self, *, initializing=False):
        try:
            private_directory(self.path.parent)
            info = self.path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o077 or info.st_size > 64 * 1024 * 1024):
                raise AdminError(503, 'Private engagement database exceeds storage or permission limits')
            with closing(sqlite3.connect(self.path.as_uri() + '?mode=rw', uri=True, timeout=2)) as db:
                db.row_factory = sqlite3.Row
                db.execute('PRAGMA foreign_keys=ON')
                if not initializing and db.execute('PRAGMA user_version').fetchone()[0] != 1:
                    raise AdminError(503, 'Unsupported engagement storage version')
                yield db
        except sqlite3.IntegrityError as exc:
            raise AdminError(409, 'A target with this normalized identity already exists') from exc
        except (OSError, sqlite3.Error, ValueError, KeyError, TypeError) as exc:
            raise AdminError(503, 'Engagement storage unavailable or invalid') from exc

    @staticmethod
    def _get(db, identity):
        row = db.execute('SELECT * FROM engagements WHERE engagement_id=? AND deleted=0', (identity,)).fetchone()
        if row is None:
            raise AdminError(404, 'Engagement not found')
        payload = EngagementInput.model_validate_json(row['payload']).model_dump(mode='json')
        return {**payload, 'engagement_id': identity, 'revision': row['revision'],
                'created_at': row['created_at'], 'updated_at': row['updated_at']}

    @staticmethod
    def _target(db, engagement_id, target_id):
        row = db.execute('SELECT * FROM targets WHERE engagement_id=? AND target_id=? AND deleted=0',
                         (engagement_id, target_id)).fetchone()
        if row is None:
            raise AdminError(404, 'Target not found in this engagement')
        return {**TargetInput.model_validate_json(row['payload']).model_dump(),
                'engagement_id': engagement_id, 'target_id': target_id}

    def detail(self, identity):
        with self.connection() as db:
            db.execute('BEGIN')
            item = self._get(db, identity)
            item['targets'] = [self._target(db, identity, row[0]) for row in db.execute(
                'SELECT target_id FROM targets WHERE engagement_id=? AND deleted=0 ORDER BY rowid', (identity,))]
            return item

    def reference(self, engagement_id, target_id):
        """Future records must validate both IDs; never infer ownership from incidents."""
        with self.connection() as db:
            db.execute('BEGIN')
            return self._get(db, engagement_id), self._target(db, engagement_id, target_id)

    def list(self, limit=50, offset=0):
        with self.connection() as db:
            db.execute('BEGIN')
            total = db.execute('SELECT COUNT(*) FROM engagements WHERE deleted=0').fetchone()[0]
            items = []
            for row in db.execute('SELECT engagement_id FROM engagements WHERE deleted=0 ORDER BY created_at DESC, engagement_id LIMIT ? OFFSET ?', (limit, offset)):
                item = self.public(self._get(db, row[0]))
                item['target_count'] = db.execute('SELECT COUNT(*) FROM targets WHERE engagement_id=? AND deleted=0', (row[0],)).fetchone()[0]
                items.append(item)
            return {'items': items, 'total': total, 'limit': limit, 'offset': offset}

    @staticmethod
    def public(item):
        return {k: v for k, v in item.items() if k not in {'owner', 'authorized_by', 'authorization_reference', 'authorization_confirmed'}}

    @staticmethod
    def _change(db, identity, revision, operation):
        now = datetime.now(timezone.utc).isoformat()
        db.execute('UPDATE engagements SET revision=?, updated_at=? WHERE engagement_id=?', (revision, now, identity))
        db.execute('INSERT INTO scope_changes(engagement_id, revision, operation, at, actor) VALUES (?, ?, ?, ?, ?)',
                   (identity, revision, operation, now, 'authenticated-dashboard-operator'))

    def create(self, body: EngagementInput):
        identity = 'eng_' + uuid.uuid4().hex
        now = datetime.now(timezone.utc).isoformat()
        with self.connection() as db, db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT COUNT(*) FROM engagements').fetchone()[0] >= 500:
                raise AdminError(409, 'Engagement retention limit reached; export and review private state')
            db.execute('INSERT INTO engagements VALUES (?, 1, ?, ?, ?, 0)', (identity, body.model_dump_json(), now, now))
            self._change(db, identity, 1, 'created')
        return self.detail(identity)

    def update(self, identity, revision, body=None, *, delete=False):
        with self.connection() as db, db:
            db.execute('BEGIN IMMEDIATE')
            current = self._get(db, identity)
            if current['revision'] != revision:
                raise AdminError(409, 'Scope changed; reload and review the current revision')
            if delete:
                db.execute('UPDATE engagements SET deleted=1 WHERE engagement_id=?', (identity,))
            else:
                db.execute('UPDATE engagements SET payload=? WHERE engagement_id=?', (body.model_dump_json(exclude={'revision'}), identity))
            self._change(db, identity, revision + 1, 'deleted' if delete else 'scope_updated')
        return {'deleted': True, 'revision': revision + 1} if delete else self.detail(identity)

    def target_write(self, identity, revision, body=None, *, target_id=None, delete=False):
        with self.connection() as db, db:
            db.execute('BEGIN IMMEDIATE')
            current = self._get(db, identity)
            if current['revision'] != revision:
                raise AdminError(409, 'Scope changed; reload and review the current revision')
            if current['status'] == 'closed':
                raise AdminError(409, 'Closed engagement scope cannot accept target edits')
            if target_id:
                self._target(db, identity, target_id)
                if delete:
                    db.execute('UPDATE targets SET deleted=1 WHERE engagement_id=? AND target_id=?', (identity, target_id))
                else:
                    db.execute('UPDATE targets SET identity=?, payload=? WHERE engagement_id=? AND target_id=?',
                               (body.url, body.model_dump_json(exclude={'revision'}), identity, target_id))
            else:
                if db.execute('SELECT COUNT(*) FROM targets WHERE engagement_id=?', (identity,)).fetchone()[0] >= 32:
                    raise AdminError(409, 'Target retention limit reached for this engagement')
                target_id = 'tgt_' + uuid.uuid4().hex
                db.execute('INSERT INTO targets VALUES (?, ?, ?, ?, 0)',
                           (target_id, identity, body.url, body.model_dump_json(exclude={'revision'})))
            self._change(db, identity, revision + 1, 'target_deleted' if delete else 'target_saved')
        return self.detail(identity)