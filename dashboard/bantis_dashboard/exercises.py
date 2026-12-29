"""Durable, fail-closed execution of the registered no-op scenario only."""
import hashlib
import json
import os
import sqlite3
import uuid
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, field_validator

from . import recorder
from .admin import AdminError
from .scope import SCENARIOS, DestinationCheck, validate_destination
from .secret_store import private_directory, private_read


RUN_SCHEMA = 1
ACTIVE_STATES = {"queued", "running", "cancellation_requested"}


def now():
    return datetime.now(timezone.utc).isoformat()


class Launch(BaseModel):
    model_config = ConfigDict(extra='forbid')
    target_id: str = Field(pattern=r'^tgt_[0-9a-f]{32}$')
    scenario_id: str = Field(max_length=80)
    revision: int = Field(ge=1, strict=True)
    idempotency_key: str = Field(min_length=16, max_length=100, pattern=r'^[a-zA-Z0-9_-]+$')

    @field_validator('scenario_id')
    @classmethod
    def registered(cls, value):
        if value not in SCENARIOS:
            raise ValueError('Registered catalog scenario required')
        return value


def permitted(stop_dir):
    if os.environ.get('BANTIS_ENV') != 'range-local' or stop_dir is None:
        raise AdminError(409, 'Local range environment and controller stop directory required')
    try:
        if not Path(stop_dir).is_absolute():
            raise ValueError('Absolute stop directory required')
        private_directory(Path(stop_dir))
        for name in ('kill-switch', 'kill-switch.tripped'):
            try:
                data = json.loads(private_read(Path(stop_dir) / name))
            except FileNotFoundError:
                if name == 'kill-switch.tripped':
                    continue
                raise
            if data.get('level') not in ('clear', 'auto-off') or type(data.get('ai_off', False)) is not bool:
                raise ValueError('stopped')
    except (OSError, ValueError, TypeError, AttributeError):
        raise AdminError(409, 'Controller stop state blocks exercise dispatch') from None


class CleanupFailed(Exception):
    """An adapter could not finish its cleanup hook."""


class Runs:
    def __init__(self, directory, engagements, stop_dir):
        self.path = directory / 'exercises.sqlite3'
        self.engagements, self.stop_dir = engagements, stop_dir
        private_directory(directory)
        created = not self.path.exists()
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        os.close(fd)
        with self.connection(check=False) as db:
            if created:
                db.executescript('''BEGIN IMMEDIATE;
                CREATE TABLE runs(id TEXT PRIMARY KEY, key TEXT UNIQUE, fingerprint TEXT, payload TEXT);
                PRAGMA user_version=1; COMMIT;''')
            elif db.execute('PRAGMA user_version').fetchone()[0] != 1:
                raise AdminError(503, 'Unsupported exercise schema')

    @contextmanager
    def connection(self, check=True):
        try:
            private_read(self.path, 16 * 1024 * 1024)
            with closing(sqlite3.connect(self.path.as_uri()+'?mode=rw', uri=True, timeout=2)) as db:
                if check and db.execute('PRAGMA user_version').fetchone()[0] != 1:
                    raise AdminError(503, 'Unsupported exercise schema')
                db.execute('BEGIN IMMEDIATE')
                yield db
                db.commit()
        except (OSError, sqlite3.Error, ValueError) as exc:
            raise AdminError(503, 'Private exercise storage unavailable') from exc

    @staticmethod
    def save(db, item):
        db.execute('UPDATE runs SET payload=? WHERE id=?', (json.dumps(item), item['run_id']))

    @staticmethod
    def public(item):
        return {key: value for key, value in item.items() if key not in ("scope", "target")}

    @staticmethod
    def observation(item, state, code, *, service="dashboard"):
        item['state'] = state
        item['updated_at'] = now()
        item['steps'].append({'step_id': 'step_'+uuid.uuid4().hex, 'at': item['updated_at'],
                              'state': state, 'code': code, 'attempt_id': item['attempt_id'],
                              'recorder': recorder(service)})

    def launch(self, engagement_id, body):
        fingerprint = hashlib.sha256(json.dumps({'engagement_id':engagement_id, **body.model_dump(exclude={'idempotency_key'})}, sort_keys=True).encode()).hexdigest()
        with self.connection() as db:
            row = db.execute('SELECT fingerprint,payload FROM runs WHERE key=?', (body.idempotency_key,)).fetchone()
            if row:
                if row[0] != fingerprint:
                    raise AdminError(409, 'Idempotency key already identifies another request')
                return json.loads(row[1])
            permitted(self.stop_dir)
            engagement, target = self.engagements.reference(engagement_id, body.target_id)
            if engagement['revision'] != body.revision:
                raise AdminError(409, 'Scope revision changed')
            try:
                validate_destination(engagement, target, DestinationCheck(target_id=body.target_id, scenario_id=body.scenario_id,
                    url=target['url'], resolved_addresses=target['addresses']))
            except ValueError:
                raise AdminError(409, 'Engagement scope or window blocks launch') from None
            rows = db.execute('SELECT payload FROM runs').fetchall()
            if len(rows) >= 500:
                raise AdminError(409, 'Exercise retention limit reached')
            if any(json.loads(r[0])['state'] in ACTIVE_STATES for r in rows):
                raise AdminError(409, 'One exercise at a time is permitted')
            identity = 'run_'+uuid.uuid4().hex
            item = {'version':RUN_SCHEMA, 'run_id':identity, 'engagement_id':engagement_id, 'target_id':body.target_id,
                    'scenario_id':body.scenario_id, 'scope':engagement, 'target':target,
                    'attempt_id':'attempt_'+uuid.uuid4().hex, 'created_at':now(), 'steps':[],
                    'outcome':None, 'cleanup':'not_started', 'delivery':'pending', 'event_id':'event_'+uuid.uuid4().hex}
            self.observation(item, 'queued', 'launch_accepted')
            if body.scenario_id != 'noop':
                self.observation(item, 'blocked', 'owned_scenario_adapter_unavailable')
                item['cleanup'] = 'not_required'
            db.execute('INSERT INTO runs VALUES(?,?,?,?)', (identity,body.idempotency_key,fingerprint,json.dumps(item)))
            return item

    def read(self, identity=None, engagement_id=None):
        with self.connection() as db:
            if identity is not None:
                row = db.execute('SELECT payload FROM runs WHERE id=?', (identity,)).fetchone()
                if row is None:
                    raise AdminError(404, 'Exercise not found')
                items = [json.loads(row[0])]
                if engagement_id is not None and items[0]['engagement_id'] != engagement_id:
                    raise AdminError(404, 'Exercise not found')
            else:
                rows = db.execute(
                    "SELECT payload FROM runs WHERE json_extract(payload, '$.engagement_id') = ? "
                    "ORDER BY rowid DESC LIMIT 50",
                    (engagement_id,),
                )
                items = [json.loads(row[0]) for row in rows]
            # Scope authorization material remains private; retain snapshot in storage.
            public = [self.public(item) for item in items]
            outbox = self.path.parent / 'exercise-outbox.sqlite3'
            for record, stored in zip(public, items):
                record['target_name'] = stored['target']['name']
                record['scope_revision'] = stored['scope']['revision']
                record['step_count'] = len(record['steps'])
                for sequence, step in enumerate(record['steps'], 1):
                    step['sequence'] = sequence
                record['transport'] = {'state':'not_observed'}
                if outbox.exists():
                    try:
                        private_read(outbox, 64*1024*1024)
                        with closing(sqlite3.connect(outbox.as_uri()+'?mode=ro',uri=True)) as delivery:
                            row=delivery.execute('SELECT state,attempts,status FROM delivery WHERE id=?',(record['event_id'],)).fetchone()
                            if row:
                                record['transport']={'state':row[0],'attempts':row[1],'http_status':row[2]}
                    except (OSError,ValueError,sqlite3.Error):
                        record['transport']={'state':'unavailable'}
            return public[0] if identity is not None else public

    def same_destination(self, first, second):
        """Compare launch-time pins without exposing private target URLs."""
        with self.connection() as db:
            rows = db.execute("SELECT payload FROM runs WHERE id IN (?, ?)", (first, second))
            targets = [json.loads(row[0])["target"] for row in rows]
        return len(targets) == 2 and targets[0]["url"] == targets[1]["url"] and (
            set(targets[0]["addresses"]) == set(targets[1]["addresses"]))

    def cancel(self, identity):
        with self.connection() as db:
            row = db.execute('SELECT payload FROM runs WHERE id=?', (identity,)).fetchone()
            if row is None:
                raise AdminError(404, 'Exercise not found')
            item = json.loads(row[0])
            if item['state'] == 'queued':
                self.observation(item, 'cancelled', 'cancellation_confirmed_before_dispatch')
                item['cleanup'] = 'not_required'
            elif item['state'] == 'running':
                self.observation(item, 'cancellation_requested', 'awaiting_worker_confirmation')
            self.save(db,item)
        return self.read(identity)

    def work_once(self, adapter):
        # Advisory ownership prevents a second worker from treating live work as crashed.
        import fcntl
        lock_path = self.path.with_suffix('.worker-lock')
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, 'a') as lock:
            import stat
            info = os.fstat(lock.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise AdminError(503, 'Private worker ownership lock required')
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return False
            with self.connection() as db:
                selected = None
                for (payload,) in db.execute('SELECT payload FROM runs ORDER BY rowid'):
                    item = json.loads(payload)
                    if item['state'] in ('running','cancellation_requested'):
                        self.observation(item, 'unknown', 'worker_ownership_lost_no_retry', service='exercise-worker')
                        item['cleanup']='unknown'; self.save(db,item)
                    elif item['state']=='queued' and selected is None:
                        selected=item
                if selected is None:
                    return False
                item=selected
                try:
                    permitted(self.stop_dir)
                    if item['scenario_id'] != 'noop':
                        raise AdminError(409,'Unsupported adapter')
                    current,_=self.engagements.reference(item['engagement_id'],item['target_id'])
                    if current['revision'] != item['scope']['revision']:
                        raise AdminError(409,'changed')
                    validate_destination(current,item['target'],DestinationCheck(target_id=item['target_id'],scenario_id=item['scenario_id'],url=item['target']['url'],resolved_addresses=item['target']['addresses']))
                except (AdminError,ValueError):
                    self.observation(item, 'blocked', 'scope_or_stop_revalidation_failed', service='exercise-worker'); self.save(db,item); return True
                self.observation(item, 'running', 'dispatch_intent_committed', service='exercise-worker'); self.save(db,item)
            cleanup = "not_required"
            # The only production adapter is bounded no-op, with no child process or target effect.
            try:
                permitted(self.stop_dir)
                outcome=adapter()
                if outcome not in ('not_applicable','defended','attack_succeeded'):
                    raise ValueError('invalid outcome')
                state,code='completed','scenario_returned'
            except CleanupFailed:
                state, code = "failed", "adapter_cleanup_failed"
                cleanup, outcome = "failed", "execution_error"
            except Exception:
                outcome='execution_error'; state,code='failed','adapter_error_output_omitted'
            with self.connection() as db:
                latest=json.loads(db.execute('SELECT payload FROM runs WHERE id=?',(item['run_id'],)).fetchone()[0])
                if latest['state']=='cancellation_requested' and state == 'completed':
                    state,code='cancelled','cancellation_confirmed_after_noop_return'
                item=latest; item['outcome']=outcome; item['cleanup']=cleanup
                self.observation(item, state, code, service='exercise-worker'); self.save(db,item)
            return True

    def publish(self, outbox):
        with self.connection() as db:
            for (payload,) in db.execute('SELECT payload FROM runs'):
                item=json.loads(payload)
                if item['state'] in ACTIVE_STATES or item['delivery']=='queued':
                    continue
                event={'event_id':item['event_id'], 'timestamp':item['updated_at'], 'level':'INFO',
                    'logger':'exercise-worker', 'source':'attack-sim', 'event_type':'exercise_observation',
                    'message':'Recorded exercise observation', 'details':{
                        'run_id':item['run_id'], 'step_id':item['steps'][-1]['step_id'],
                        'attempt_id':item['attempt_id'], 'engagement_id':item['engagement_id'],
                        'target_id':item['target_id'], 'scenario':item['scenario_id'],
                        'execution_state':item['state'], 'attacker_outcome':item['outcome']}}
                try:
                    outbox.enqueue(event)
                    item['delivery']='queued'
                except Exception:
                    item['delivery']='enqueue_failed'
                self.save(db,item)