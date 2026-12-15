from datetime import datetime, timezone

from sqlalchemy import JSON, DateTime, String, Index
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base


class EventORM(Base):

    __tablename__ = "events"

    event_id: Mapped[str] = mapped_column(String, primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    level: Mapped[str] = mapped_column(String)
    logger: Mapped[str] = mapped_column(String)
    source: Mapped[str] = mapped_column(String, index=True)
    event_type: Mapped[str] = mapped_column(String, index=True)
    message: Mapped[str] = mapped_column(String)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )

class EventReceiptORM(Base):
    __tablename__ = "event_receipts"
    event_id: Mapped[str] = mapped_column(String, primary_key=True)
    producer_id: Mapped[str] = mapped_column(String)
    payload_hash: Mapped[str] = mapped_column(String)

from app.storage_models import register_event_tracking

register_event_tracking(EventORM)


Index("ix_events_time_id", EventORM.timestamp, EventORM.event_id)
Index("ix_events_received_id", EventORM.received_at, EventORM.event_id)