"""Explicit bounded archive maintenance for noncandidate, unreferenced events."""
import argparse
import hashlib
import json
import os
import stat
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy.orm import Session

from app.db import engine, init_db
from app.event_models import EventORM
from app.incident_models import IncidentEventClaimORM
from app.models import EventOut, as_utc
from app.storage_models import ArchivedEventORM, CorrelationCandidateORM, EvidenceHoldORM


def read_archive(entry, directory=None):
    root = Path(directory or os.environ['DETECTION_ARCHIVE_DIR'])
    if not root.is_absolute() or Path(entry.archive_file).name != entry.archive_file or not 0 < entry.length <= 262144 or entry.offset < 0:
        raise ValueError('Invalid archive reference')
    descriptor = os.open(root / entry.archive_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('Private archive file required')
        source.seek(entry.offset)
        body = source.read(entry.length)
    if hashlib.sha256(body).hexdigest() != entry.sha256:
        raise ValueError('Archive integrity could not be confirmed')
    payload = json.loads(body)
    if payload['event_id'] != entry.event_id:
        raise ValueError('Archive event identity mismatch')
    return EventOut.model_validate(payload).model_dump(mode='json')


def protect_review_references(session):
    queue = os.environ.get('DETECTION_RULE_REVIEW_QUEUE')
    if not queue:
        return
    from sqlalchemy.dialects.sqlite import insert
    used, identities = 0, set()
    connection = sqlite3.connect(Path(queue).resolve().as_uri() + '?mode=ro', uri=True)
    try:
        for (payload,) in connection.execute('SELECT draft_json FROM proposals'):
            if not isinstance(payload, str):
                raise ValueError('Review reference data is invalid')
            used += len(payload.encode())
            if used > 8 * 1024 * 1024:
                raise ValueError('Review reference scan exceeds retention budget')
            draft = json.loads(payload)
            if not isinstance(draft, dict) or not isinstance(draft.get('evidence', {}), dict):
                raise ValueError('Review reference data is invalid')
            references = draft.get('evidence', {}).get('event_ids', [])
            if not isinstance(references, list) or not all(isinstance(identity, str) for identity in references):
                raise ValueError('Review reference data is invalid')
            identities.update(references)
            if len(identities) > 10000:
                raise ValueError('Review references exceed retention budget')
    finally:
        connection.close()
    ordered = sorted(identities)
    for offset in range(0,len(ordered),200):
        session.execute(insert(EvidenceHoldORM).values([
            {'event_id':identity, 'reason':'Rule review proposal reference'} for identity in ordered[offset:offset+200]
        ]).on_conflict_do_nothing(index_elements=['event_id']))


def export_batch(session, directory, cutoff, limit=100, execute=False):
    if not 1 <= limit <= 500:
        raise ValueError('Archive batch limit must be between 1 and 500')
    if session.bind.dialect.name != 'sqlite':
        raise ValueError('Archive maintenance currently requires SQLite')
    connection = session.connection()
    if not connection.connection.driver_connection.in_transaction:
        connection.exec_driver_sql('BEGIN IMMEDIATE')
    from app.migrations import upgrade
    upgrade(session)
    protect_review_references(session)
    cutoff = as_utc(cutoff)
    query = session.query(EventORM).filter(EventORM.received_at < cutoff)
    for model in (CorrelationCandidateORM, IncidentEventClaimORM, EvidenceHoldORM):
        query = query.filter(~session.query(model).filter(model.event_id == EventORM.event_id).exists())
    rows = query.order_by(EventORM.received_at, EventORM.event_id).limit(limit).all()
    result = {'selected':len(rows), 'archived':0, 'protected_policy':'all candidates, claims and explicit holds',
              'more_may_remain':len(rows) == limit}
    if not execute or not rows:
        return result
    root = Path(directory)
    if not root.is_absolute():
        raise ValueError('Archive directory must be absolute')
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if root.is_symlink() or root.stat().st_uid != os.getuid() or root.stat().st_mode & 0o077:
        raise ValueError('Private operator-owned archive directory required')
    files = list(root.iterdir())
    if len(files) >= 64 or sum(item.stat().st_size for item in files) + 262144 * len(rows) > 256 * 1024 * 1024:
        raise ValueError('Archive resource budget exceeded; no events were removed')
    filename = str(uuid.uuid4()) + '.jsonl'
    descriptor = os.open(root / filename, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, 'wb') as target:
        for item in rows:
            body = (json.dumps(EventOut.model_validate(item).model_dump(mode='json'), separators=(',', ':'), allow_nan=False) + '\n').encode()
            if len(body) > 262144:
                raise ValueError('Archive record exceeds limit')
            offset = target.tell()
            target.write(body)
            session.add(ArchivedEventORM(event_id=item.event_id, archive_file=filename, offset=offset,
                                        length=len(body), sha256=hashlib.sha256(body).hexdigest()))
            session.delete(item)
        target.flush()
        os.fsync(target.fileno())
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    session.flush()
    result['archived'] = len(rows)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive-dir', type=Path, required=True)
    parser.add_argument('--older-than-days', type=int, default=30)
    parser.add_argument('--limit', type=int, default=100)
    operations = parser.add_mutually_exclusive_group()
    operations.add_argument('--execute', action='store_true', help='Archive and remove selected online rows; default only previews')
    operations.add_argument('--audit', action='store_true', help='Read-only integrity audit of a bounded metadata page')
    parser.add_argument('--after', default='', help='Resume archive integrity audit after this event ID')
    operations.add_argument('--hold', help='Protect an existing event before an external finding/retest references it')
    parser.add_argument('--reason', default='')
    args = parser.parse_args()
    if not args.archive_dir.is_absolute():
        parser.error('Archive directory must be absolute')
    if not 1 <= args.older_than_days <= 36500 or not 1 <= args.limit <= 500:
        parser.error('Retention days or batch limit is outside the supported range')
    selected = engine
    if not args.audit:
        init_db()
    else:
        from sqlalchemy import create_engine
        database = engine.url.database
        if engine.dialect.name != 'sqlite' or not database or database == ':memory:':
            parser.error('Read-only audit requires an existing SQLite file')
        uri = Path(database).resolve().as_uri() + '?mode=ro'
        selected = create_engine('sqlite://', creator=lambda:sqlite3.connect(uri, uri=True))
    with Session(selected) as session:
        if args.hold:
            if session.bind.dialect.name != 'sqlite':
                parser.error('Evidence holds currently require SQLite')
            session.connection().exec_driver_sql('BEGIN IMMEDIATE')
            if not args.reason.strip() or session.get(EventORM, args.hold) is None:
                parser.error('Hold requires a retained event and a nonempty reason')
            if session.get(EvidenceHoldORM, args.hold) is None:
                session.add(EvidenceHoldORM(event_id=args.hold, reason=args.reason))
            session.commit()
            print(json.dumps({'held':True}))
        elif args.audit:
            rows = session.query(ArchivedEventORM).filter(ArchivedEventORM.event_id > args.after).order_by(ArchivedEventORM.event_id).limit(args.limit).all()
            failures = []
            for item in rows:
                try:
                    read_archive(item, args.archive_dir)
                except (OSError, ValueError, KeyError, TypeError, RecursionError):
                    failures.append(item.event_id)
            print(json.dumps({'checked':len(rows), 'retention_gaps':failures, 'next_after':rows[-1].event_id if len(rows) == args.limit else None}))
            if failures:
                raise SystemExit(1)
        else:
            result = export_batch(session, args.archive_dir, datetime.now(timezone.utc) - timedelta(days=args.older_than_days), args.limit, args.execute)
            if args.execute:
                session.commit()
            else:
                session.rollback()
            print(json.dumps(result))


if __name__ == '__main__':
    from sqlalchemy.exc import SQLAlchemyError
    try:
        main()
    except (OSError, ValueError, sqlite3.Error, SQLAlchemyError) as exc:
        print(json.dumps({'status':'failed','error_type':type(exc).__name__}))
        raise SystemExit(1) from None