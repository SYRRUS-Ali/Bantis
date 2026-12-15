import pytest


@pytest.fixture
def verified_delivery(monkeypatch):
    """CLI unit fixtures explicitly model stored events and a fresh scheduler."""
    from gap_detector.client import IncidentClient
    monkeypatch.setattr(IncidentClient, 'delivery_status',
                        lambda self, ids: {identity:'stored_scheduler_fresh' for identity in ids})