import os

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import StaticPool


class Base(DeclarativeBase):
    pass


DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///./detection_engine.db")

_is_sqlite = DATABASE_URL.startswith("sqlite")
_is_memory_sqlite = DATABASE_URL in ("sqlite:///:memory:", "sqlite://")
engine = create_engine(
    DATABASE_URL,
    echo=False,
    connect_args={"check_same_thread": False} if _is_sqlite else {},
    poolclass=StaticPool if _is_memory_sqlite else None,
)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


def get_session() -> Session:
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


def init_db() -> None:
    from app import event_models, incident_models

    assert event_models.EventORM.__tablename__
    assert incident_models.IncidentORM.__tablename__

    from sqlalchemy import inspect, select
    from app.storage_models import SchemaVersionORM
    from app.migrations import VERSION
    with engine.connect() as connection:
        if inspect(connection).has_table('schema_versions'):
            version = connection.execute(select(SchemaVersionORM.version).where(SchemaVersionORM.component == 'detection')).scalar()
            if version is not None and version != VERSION:
                raise ValueError('Unsupported Detection Engine schema version')
    Base.metadata.create_all(bind=engine)
    from app.migrations import upgrade
    with Session(engine) as session:
        upgrade(session)
        session.commit()