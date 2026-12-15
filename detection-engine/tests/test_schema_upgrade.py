from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import Session

from app import db
from app.event_models import EventORM
from app.incident_models import IncidentORM
from app.storage_models import CorrelationCandidateORM, EventPositionORM, SchemaVersionORM
from test_storage_work import NOW


def test_previous_schema_upgrades_without_changing_evidence(tmp_path,monkeypatch):
    engine=create_engine('sqlite:///' + str(tmp_path/'previous.db'))
    EventORM.__table__.create(engine)
    IncidentORM.__table__.create(engine)
    for index in EventORM.__table__.indexes:
        if index.name in ('ix_events_time_id','ix_events_received_id'):
            index.drop(engine)
    with engine.begin() as connection:
        connection.execute(EventORM.__table__.insert(),dict(event_id='old',timestamp=NOW,received_at=NOW,
            source='old',event_type='fixture',level='INFO',logger='old',message='Original evidence',details={}))
    assert 'schema_versions' not in inspect(engine).get_table_names()
    monkeypatch.setattr(db,'engine',engine)
    db.init_db()
    with Session(engine) as session:
        assert session.get(SchemaVersionORM,'detection').version == 1
        assert session.get(EventORM,'old').message == 'Original evidence'
        assert session.query(EventPositionORM).count() == 1
        assert session.get(CorrelationCandidateORM,'old') is not None
    db.init_db()
    with Session(engine) as session:
        assert session.query(EventPositionORM).count() == 1
    engine.dispose()


def test_future_schema_version_fails_before_applying_changes(tmp_path,monkeypatch):
    engine=create_engine('sqlite:///' + str(tmp_path/'future.db'))
    SchemaVersionORM.__table__.create(engine)
    with engine.begin() as connection:
        connection.execute(SchemaVersionORM.__table__.insert(),dict(component='detection',version=999))
    monkeypatch.setattr(db,'engine',engine)
    import pytest
    with pytest.raises(ValueError,match='Unsupported'):
        db.init_db()
    assert inspect(engine).get_table_names() == ['schema_versions']
    engine.dispose()


def test_schema_inspection_and_archive_audit_do_not_create_missing_databases(tmp_path):
    import os, subprocess, sys
    from pathlib import Path
    root=Path(__file__).resolve().parents[1]
    path=tmp_path/'missing.db'
    environment={**os.environ,'DATABASE_URL':'sqlite:///' + str(path)}
    for command in (['-m','app.migrations'], ['-m','app.retention','--archive-dir',str(tmp_path/'archive'),'--audit']):
        result=subprocess.run([sys.executable,*command],cwd=root,env=environment,capture_output=True,text=True,timeout=10)
        assert result.returncode != 0
        assert not path.exists() and not (tmp_path/'archive').exists()