from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session

from app.correlation import CandidateBudgetExceeded, load_candidates, run_correlation
from app.db import Base
from app.event_models import EventORM
from app.incident_models import IncidentEventClaimORM, IncidentORM
from app.migrations import upgrade
from app.storage_models import CorrelationCandidateORM, EventPositionORM, SchemaVersionORM

NOW = datetime(2026,1,1,tzinfo=timezone.utc)


def row(identity, kind='fixture', source='fixture', timestamp=NOW, received=NOW):
    return EventORM(event_id=identity, timestamp=timestamp, received_at=received, level='INFO',
                    logger='fixture', source=source, event_type=kind, message='Synthetic storage fixture', details={})


@pytest.fixture
def storage(tmp_path, monkeypatch):
    monkeypatch.delenv("DETECTION_RULE_REVIEW_QUEUE", raising=False)
    engine = create_engine('sqlite:///' + str(tmp_path/'events.db'), connect_args={'check_same_thread':False})
    Base.metadata.create_all(engine)
    yield engine
    engine.dispose()


def test_candidate_reads_do_not_materialize_irrelevant_history(storage):
    with Session(storage) as session:
        session.add_all([row(f'http-{i}', kind='http_request') for i in range(500)])
        session.add_all([row('a'), row('b')])
        session.commit()
        upgrade(session)
        session.commit()
    loaded = []
    with Session(storage) as session:
        event.listen(session, 'loaded_as_persistent', lambda _, item: loaded.append(item) if isinstance(item, EventORM) else None)
        assert {item.event_id for item in load_candidates(session)} == {'a','b'}
        assert len(loaded) == 2
        assert len(run_correlation(session)) == 1
        assert load_candidates(session) == []


def test_late_event_survives_restart_and_receive_time_settling(storage):
    with Session(storage) as session:
        session.add(row('first', timestamp=NOW-timedelta(days=365)))
        session.commit()
        assert run_correlation(session, now=NOW+timedelta(seconds=61)) == []
    with Session(storage) as session:
        session.add(row('late', timestamp=NOW-timedelta(days=365)+timedelta(seconds=1), received=NOW+timedelta(seconds=120)))
        session.commit()
        assert run_correlation(session, now=NOW+timedelta(seconds=121)) == []
        incident, = run_correlation(session, now=NOW+timedelta(seconds=181))
        assert incident.correlated_event_ids == ['first','late']


def test_over_budget_pass_preserves_every_candidate(storage, monkeypatch):
    monkeypatch.setenv('CORRELATION_CANDIDATE_LIMIT','1')
    with Session(storage) as session:
        session.add_all([row('a'),row('b')])
        session.commit()
        with pytest.raises(CandidateBudgetExceeded):
            run_correlation(session)
        session.rollback()
        assert session.query(CorrelationCandidateORM).count() == 2
        assert session.query(IncidentORM).count() == 0
        assert session.query(IncidentEventClaimORM).count() == 0


def test_concurrent_passes_claim_each_event_once(storage):
    with Session(storage) as session:
        session.add_all([row('a'),row('b')])
        session.commit()
        upgrade(session)
        session.commit()
    def work():
        with Session(storage) as session:
            return len(run_correlation(session))
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(lambda _:work(), range(2))) == [0,1]
    with Session(storage) as session:
        assert session.query(IncidentORM).count() == 1
        assert session.query(IncidentEventClaimORM).count() == 2


def test_upgrade_backfills_unversioned_events_and_json_claims(storage):
    # Raw SQL represents a previous schema writer, before event tracking existed.
    with storage.begin() as connection:
        connection.execute(EventORM.__table__.insert(), [dict(event_id='legacy', timestamp=NOW, received_at=NOW,
            level='INFO', logger='legacy', source='legacy', event_type='fixture', message='Historical fixture', details={})])
        connection.execute(IncidentORM.__table__.insert(), [dict(incident_id='legacy-incident',created_at=NOW,
            pattern='legacy', window_seconds=60, correlated_event_ids=['legacy'], mitre_techniques=[],
            severity='medium',confidence=0.3,summary='Historical fixture')])
    with Session(storage) as session:
        upgrade(session)
        session.commit()
        assert session.get(SchemaVersionORM,'detection').version == 1
        assert session.get(IncidentEventClaimORM,'legacy').incident_id == 'legacy-incident'
        assert session.query(EventPositionORM).count() == 1
        assert load_candidates(session) == []
        upgrade(session)
        session.commit()
        assert session.query(EventPositionORM).count() == 1