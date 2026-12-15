import json
from datetime import timedelta, datetime, timezone

import pytest
from sqlalchemy.orm import Session

from app.event_models import EventORM
from app.incident_models import IncidentORM
from app.retention import export_batch, read_archive
from app.storage_models import ArchivedEventORM, EvidenceHoldORM
from test_storage_work import NOW, row, storage


def test_retention_protects_candidates_incidents_and_explicit_holds(storage, tmp_path):
    archive = tmp_path/'archive'
    with Session(storage) as session:
        session.add_all([row('ordinary',kind='http_request'),row('held',kind='http_request'),
                         row('claimed',kind='http_request'),row('candidate')])
        session.add(EvidenceHoldORM(event_id='held',reason='Synthetic external retest reference'))
        session.add(IncidentORM(incident_id='historical',created_at=NOW,pattern='historical',window_seconds=0,
                               correlated_event_ids=['claimed'],mitre_techniques=[],severity='medium',confidence=0.5,summary='Historical fixture'))
        session.commit()
        assert export_batch(session,archive,NOW+timedelta(days=1))['selected'] == 1
        assert not archive.exists()
        result = export_batch(session,archive,NOW+timedelta(days=1),execute=True)
        session.commit()
        assert result['archived'] == 1
        assert {item.event_id for item in session.query(EventORM)} == {'held','claimed','candidate'}
        entry = session.get(ArchivedEventORM,'ordinary')
        assert read_archive(entry,archive)['event_id'] == 'ordinary'
        (archive/entry.archive_file).unlink()
        with pytest.raises(OSError):
            read_archive(entry,archive)


def test_received_time_prevents_immediate_retention_of_late_events(storage,tmp_path):
    with Session(storage) as session:
        session.add(row('late',kind='http_request',timestamp=NOW-timedelta(days=365),received=NOW))
        session.commit()
        assert export_batch(session,tmp_path/'archive',NOW-timedelta(days=1))['selected'] == 0


def test_archive_budget_failure_keeps_online_evidence(storage,tmp_path):
    root=tmp_path/'archive'
    root.mkdir(mode=0o700)
    for index in range(64):
        (root/str(index)).touch()
    with Session(storage) as session:
        session.add(row('ordinary',kind='http_request'))
        session.commit()
        with pytest.raises(ValueError,match='budget'):
            export_batch(session,root,NOW+timedelta(days=1),execute=True)
        session.rollback()
        assert session.get(EventORM,'ordinary') is not None


def test_review_proposal_references_are_preserved(storage,tmp_path,monkeypatch):
    import sqlite3
    queue=tmp_path/'review.db'
    with sqlite3.connect(queue) as connection:
        connection.execute('CREATE TABLE proposals (draft_json TEXT)')
        connection.execute('INSERT INTO proposals VALUES (?)',(json.dumps({'evidence':{'event_ids':['ordinary']}}),))
    monkeypatch.setenv('DETECTION_RULE_REVIEW_QUEUE',str(queue))
    with Session(storage) as session:
        session.add(row('ordinary',kind='http_request'))
        session.commit()
        assert export_batch(session,tmp_path/'archive',NOW+timedelta(days=1),execute=True)['selected'] == 0
        assert session.get(EventORM,'ordinary') is not None


def test_archived_duplicate_retains_receipt_without_new_emission(tmp_path,monkeypatch):
    from fastapi.testclient import TestClient
    from app.main import app
    from app.db import Base, engine, SessionLocal
    from test_events_endpoint import _VALID_EVENT
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    monkeypatch.setenv('DETECTION_ARCHIVE_DIR',str(tmp_path/'archive'))
    with TestClient(app) as client:
        item={**_VALID_EVENT,'event_id':'archive-retry','event_type':'http_request','details':{}}
        original=client.post('/events',json=item)
        assert original.status_code == 201
        with SessionLocal() as session:
            export_batch(session,tmp_path/'archive',datetime.now(timezone.utc)+timedelta(days=1),execute=True)
            session.commit()
        duplicate=client.post('/events',json=item)
        assert duplicate.status_code == 200
        assert duplicate.json()['received_at'] == original.json()['received_at']
        assert client.get('/events/archive-retry/receipt').json()['archived'] is True
        assert client.get('/events').json()['total'] == 0


def test_retention_cutoff_uses_the_same_instant_across_offsets(storage,tmp_path):
    with Session(storage) as session:
        session.add(row('boundary',kind='http_request'))
        session.commit()
        offset=NOW.astimezone(timezone(timedelta(hours=3)))
        assert export_batch(session,tmp_path/'archive',offset)['selected'] == 0