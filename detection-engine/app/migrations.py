"""Versioned additive upgrades; callers own the transaction."""

from app.event_models import EventORM
from app.incident_models import IncidentEventClaimORM, IncidentORM
from app.storage_models import CorrelationCandidateORM, EventPositionORM, SchemaVersionORM, eligible

VERSION = 1


def upgrade(session):
    connection = session.connection()
    if connection.dialect.name == 'sqlite' and not connection.connection.driver_connection.in_transaction:
        connection.exec_driver_sql('BEGIN IMMEDIATE')
    saved = session.get(SchemaVersionORM, 'detection')
    if saved:
        if saved.version != VERSION:
            raise ValueError('Unsupported Detection Engine schema version')
        return
    # Older incidents carried their membership only in a JSON array. Normalize
    # it once before any candidate query can treat that evidence as unclaimed.
    for incident in session.query(IncidentORM).yield_per(200):
        for identity in incident.correlated_event_ids or []:
            if session.get(IncidentEventClaimORM, identity) is None:
                session.add(IncidentEventClaimORM(event_id=identity, incident_id=incident.incident_id))
    session.flush()
    for item in session.query(EventORM).order_by(EventORM.received_at, EventORM.event_id).yield_per(200):
        if session.query(EventPositionORM).filter_by(event_id=item.event_id).first() is None:
            session.add(EventPositionORM(event_id=item.event_id))
        if eligible(item) and session.get(IncidentEventClaimORM, item.event_id) is None and session.get(CorrelationCandidateORM, item.event_id) is None:
            session.add(CorrelationCandidateORM(event_id=item.event_id))
    for index in EventORM.__table__.indexes:
        index.create(connection, checkfirst=True)
    session.query(CorrelationCandidateORM).filter(session.query(IncidentEventClaimORM).filter(IncidentEventClaimORM.event_id == CorrelationCandidateORM.event_id).exists()).delete(synchronize_session=False)
    session.add(SchemaVersionORM(component='detection', version=VERSION))
    session.flush()


def main():
    import argparse
    from sqlalchemy import inspect, select
    from app.db import engine, init_db
    parser = argparse.ArgumentParser(description='Inspect or apply the additive Detection Engine schema upgrade')
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    import json
    from pathlib import Path
    from sqlalchemy import create_engine
    import sqlite3
    if args.apply:
        init_db()
        selected = engine
    else:
        database = engine.url.database
        if engine.dialect.name != 'sqlite' or not database or database == ':memory:':
            parser.error('Read-only schema check requires an existing SQLite file')
        uri = Path(database).resolve().as_uri() + '?mode=ro'
        selected = create_engine('sqlite://', creator=lambda:sqlite3.connect(uri, uri=True))
    with selected.connect() as connection:
        version = connection.execute(select(SchemaVersionORM.version).where(SchemaVersionORM.component == 'detection')).scalar() if inspect(connection).has_table('schema_versions') else None
    print(json.dumps({'schema_version':version, 'supported_version':VERSION, 'upgrade_required':version is None, 'compatible':version in (None, VERSION)}))
    if selected is not engine:
        selected.dispose()
    if version not in (None, VERSION):
        raise SystemExit(1)


if __name__ == '__main__':
    main()