"""Synthetic, disposable comparison of legacy and bounded candidate reads."""
import argparse
import json
import platform
import statistics
import sys
import tempfile
import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session
from app.db import Base
from app.correlation import correlate, load_candidates
from app.event_models import EventORM
from app.incident_models import IncidentORM, IncidentEventClaimORM
from app.migrations import upgrade
from app.paging import page
from app.retention import export_batch
from unittest.mock import patch
import os
from datetime import timedelta


def legacy(session):
    claimed = set()
    for incident in session.query(IncidentORM).all():
        claimed.update(incident.correlated_event_ids or [])
    claimed.update(identity for (identity,) in session.query(IncidentEventClaimORM.event_id))
    return [item for item in session.query(EventORM).order_by(EventORM.timestamp, EventORM.event_id).all() if item.event_id not in claimed]


def measure(engine, operation):
    times, peaks, statements = [], [], []
    for _ in range(3):
        with Session(engine) as session:
            count = [0]
            def executed(*_):
                count[0] += 1
            event.listen(engine, 'before_cursor_execute', executed)
            tracemalloc.start()
            start = time.perf_counter()
            result = operation(session)
            times.append(time.perf_counter() - start)
            peaks.append(tracemalloc.get_traced_memory()[1])
            tracemalloc.stop()
            event.remove(engine, 'before_cursor_execute', executed)
            statements.append(count[0])
            assert correlate(result) == []
    return {'median_seconds':round(statistics.median(times),6), 'peak_bytes':max(peaks), 'sql_statements':int(statistics.median(statements))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sizes', type=int, nargs='+', default=[1000,20000])
    args = parser.parse_args()
    output = {'python':platform.python_version(), 'platform':platform.platform(), 'pending':128,
              'budget':{'candidate_seconds':0.05,'candidate_peak_bytes':4194304,'page_seconds':0.1,'retention_seconds':0.1}, 'results':[]}
    for size in args.sizes:
        if not 1 <= size <= 100000:
            parser.error('Dataset sizes must be 1..100000')
        with tempfile.TemporaryDirectory(prefix='bantis-storage-benchmark-') as directory:
            engine = create_engine('sqlite:///' + str(Path(directory)/'synthetic.db'))
            Base.metadata.create_all(engine)
            with Session(engine) as session:
                now = datetime.now(timezone.utc)
                for index in range(size + 128):
                    background = index < size
                    session.add(EventORM(event_id=f'event-{index:08}', timestamp=now, received_at=now, level='INFO',
                        logger='synthetic', source=f'synthetic-{index}', event_type='http_request' if background else 'fixture', message='Synthetic benchmark event', details={}))
                session.commit()
                upgrade(session)
                session.commit()
            before, after = measure(engine, legacy), measure(engine, load_candidates)
            with Session(engine) as session:
                started = time.perf_counter()
                first_page = page(session, session.query(EventORM), 'events', 100, None)
                page_seconds = time.perf_counter() - started
                page_bytes = len(json.dumps(first_page).encode())
            with Session(engine) as session, patch.dict(os.environ, {'DETECTION_RULE_REVIEW_QUEUE':''}):
                started = time.perf_counter()
                archived = export_batch(session, Path(directory)/'archive', now+timedelta(days=1), execute=True)
                session.commit()
                archive_seconds = time.perf_counter() - started
            output['results'].append({'historical_events':size, 'legacy':before, 'bounded':after,
                'archive_page_100_seconds':round(page_seconds,6), 'archive_page_bytes':page_bytes,
                'retention_100_seconds':round(archive_seconds,6), 'retention_exported':archived['archived']})
            engine.dispose()
    output['budget_passed'] = all(item['bounded']['median_seconds'] <= 0.05
        and item['bounded']['peak_bytes'] <= 4194304 and item['archive_page_100_seconds'] <= 0.1
        and item['retention_100_seconds'] <= 0.1 for item in output['results'])
    print(json.dumps(output, indent=2))
    if not output['budget_passed']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()