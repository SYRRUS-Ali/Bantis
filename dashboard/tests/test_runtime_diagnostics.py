import json

import httpx
import pytest

from bantis_dashboard.diagnostics import inspect_runtime
from test_orchestration import build
from bantis_dashboard.admin import AdminError


def test_diagnostics_are_read_only_and_omit_private_paths(tmp_path):
    missing = tmp_path / "private-name"
    def serve(request):
        return httpx.Response(503)
    report = inspect_runtime({"PATH": "", "DASHBOARD_STATE_DIR": str(missing)}, httpx.MockTransport(serve))
    assert report["docker"] == "missing"
    assert report["state"] == "missing_or_unreadable"
    assert report["report"]["status"] == "unconfigured"
    assert report["detection"]["status"] == "not_ready"
    assert not missing.exists()
    assert "private-name" not in json.dumps(report)


def test_registry_mapping_preserves_parent_and_container_path(tmp_path, monkeypatch):
    directory = tmp_path / "rules"
    directory.mkdir(mode=0o700)
    queue = directory / "rules.sqlite3"
    queue.touch(mode=0o600)
    monkeypatch.setenv("DETECTION_RULE_REVIEW_QUEUE", str(queue))
    manager = build(tmp_path)
    _, environment = manager._prepare()
    assert environment["BANTIS_RULE_REVIEW_DIRECTORY"] == str(directory)
    assert environment["BANTIS_RULE_REVIEW_QUEUE"] == "/run/bantis-rules/rules.sqlite3"
    monkeypatch.setenv("DETECTION_RULE_REVIEW_QUEUE", str(tmp_path / "missing"))
    with pytest.raises(AdminError, match="Review queue"):
        manager._prepare()


def test_managed_services_reject_colliding_ports(tmp_path):
    from dataclasses import replace
    manager = build(tmp_path)
    manager.settings = replace(manager.settings, copilot_url=manager.settings.detection_url)
    with pytest.raises(AdminError, match="distinct ports"):
        manager._prepare()


def test_diagnostics_handle_invalid_upstreams_and_permissions(tmp_path):
    state = tmp_path / "state"
    state.mkdir(mode=0o755)
    def serve(request):
        return httpx.Response(200, json=["private-response"])
    report = inspect_runtime({"PATH": "", "DASHBOARD_STATE_DIR": str(state),
                              "COPILOT_API_URL": "http://user:private@127.0.0.1"}, httpx.MockTransport(serve))
    assert report["state"] == "invalid_permissions_or_type"
    assert report["detection"]["status"] == "unavailable_or_invalid_url"
    assert report["analysis"]["status"] == "unavailable_or_invalid_url"
    assert "private" not in json.dumps(report)


def test_old_scheduler_observation_is_stale():
    def serve(request):
        return httpx.Response(200, json={"readiness": "ready", "scheduler": {
            "last_success_at": "2000-01-01T00:00:00+00:00"}})
    report = inspect_runtime({"PATH": ""}, httpx.MockTransport(serve))
    assert report["detection"]["scheduler"]["observation"] == "stale"

def test_rule_mount_does_not_expose_the_state_directory(tmp_path, monkeypatch):
    manager = build(tmp_path)
    _, environment = manager._prepare()
    assert environment['BANTIS_RULE_REVIEW_DIRECTORY'] != str(manager.store.directory)
    queue = manager.store.directory / 'rules.sqlite3'
    queue.touch(mode=0o600)
    monkeypatch.setenv('DETECTION_RULE_REVIEW_QUEUE', str(queue))
    with pytest.raises(AdminError, match='dedicated directory'):
        manager._prepare()

def test_managed_candidate_budget_is_explicit_and_validated(tmp_path,monkeypatch):
    manager=build(tmp_path)
    monkeypatch.setenv('CORRELATION_CANDIDATE_LIMIT','2500')
    assert manager._prepare()[1]['CORRELATION_CANDIDATE_LIMIT'] == '2500'
    monkeypatch.setenv('CORRELATION_CANDIDATE_LIMIT','10001')
    with pytest.raises(AdminError,match='candidate limit'):
        manager._prepare()