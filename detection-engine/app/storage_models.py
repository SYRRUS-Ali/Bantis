"""Persistent work membership and monotonic SQLite archive positions."""
from sqlalchemy import Integer, String, event
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base


class SchemaVersionORM(Base):
    __tablename__ = 'schema_versions'
    component: Mapped[str] = mapped_column(String, primary_key=True)
    version: Mapped[int] = mapped_column(Integer)


class CorrelationCandidateORM(Base):
    __tablename__ = 'correlation_candidates'
    event_id: Mapped[str] = mapped_column(String, primary_key=True)


class EventPositionORM(Base):
    __tablename__ = 'event_positions'
    __table_args__ = {'sqlite_autoincrement': True}
    sequence: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String, unique=True)


def eligible(item):
    details = item.details or {}
    return details.get('status') != 'error' and (
        item.event_type != 'http_request' or details.get('scenario') in ('malicious-dependency', 'leaked-secret'))


def inserted(mapper, connection, item):
    connection.execute(EventPositionORM.__table__.insert().values(event_id=item.event_id))
    if eligible(item):
        connection.execute(CorrelationCandidateORM.__table__.insert().values(event_id=item.event_id))


def register_event_tracking(model):
    if not event.contains(model, 'after_insert', inserted):
        event.listen(model, 'after_insert', inserted)


class EvidenceHoldORM(Base):
    __tablename__ = 'evidence_holds'
    event_id: Mapped[str] = mapped_column(String, primary_key=True)
    reason: Mapped[str] = mapped_column(String)


class ArchivedEventORM(Base):
    __tablename__ = 'archived_events'
    event_id: Mapped[str] = mapped_column(String, primary_key=True)
    archive_file: Mapped[str] = mapped_column(String)
    offset: Mapped[int] = mapped_column(Integer)
    length: Mapped[int] = mapped_column(Integer)
    sha256: Mapped[str] = mapped_column(String)