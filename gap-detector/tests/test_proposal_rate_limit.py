import copy
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest

from gap_detector import cli, review_queue
from gap_detector.review_queue import ReviewQueue
from gap_detector.suggester import _draft, main as suggest_main
from test_suggester import event, report_for


@pytest.fixture
def clock(monkeypatch):
    class Clock:
        moment = datetime(2026, 12, 1, 23, 59, 59, tzinfo=timezone.utc)

        @classmethod
        def now(cls, tz):
            return cls.moment

    monkeypatch.setattr(review_queue, "datetime", Clock)
    return Clock


def suggestions(*names):
    return {"schema_version": 1, "drafts": [_draft(name, []) for name in names]}


def test_cap_deduplication_restart_and_utc_rollover(tmp_path, monkeypatch, clock):
    monkeypatch.setenv("RULE_PROPOSALS_DAILY_LIMIT", "1")
    path = tmp_path / "queue.db"
    batch = suggestions("typosquatting", "compromised-ci-step")
    first = ReviewQueue(path).enqueue(batch)
    assert first["inserted"] == 1
    assert len(first["deferred_proposal_ids"]) == 1
    assert first["resets_at"] == "2026-12-02T00:00:00+00:00"
    again = ReviewQueue(path).enqueue(batch)
    assert again["inserted"] == 0
    assert again["existing"] == 1
    assert again["deferred_proposal_ids"] == first["deferred_proposal_ids"]
    clock.moment += timedelta(seconds=1)
    next_day = ReviewQueue(path).enqueue(batch)
    assert next_day["inserted"] == next_day["existing"] == 1
    assert next_day["deferred_proposal_ids"] == []
    assert len(ReviewQueue(path).list(None)) == 2


def test_reviewed_proposals_still_consume_quota_and_changed_content_counts(tmp_path, monkeypatch, clock):
    monkeypatch.setenv("RULE_PROPOSALS_DAILY_LIMIT", "1")
    queue = ReviewQueue(tmp_path / "queue.db")
    batch = suggestions("typosquatting")
    queue.enqueue(batch)
    proposal, = queue.list()
    queue.decide(proposal["proposal_id"], "rejected", reviewer="operator", reason="Noise review")
    changed = copy.deepcopy(batch)
    changed["drafts"][0]["evidence"]["event_ids"] = ["new-run"]
    assert len(queue.enqueue(changed)["deferred_proposal_ids"]) == 1
    assert queue.enqueue(batch)["existing"] == 1
    assert len(queue.list(None)) == 1


def test_duplicate_batch_entries_use_one_slot(tmp_path, monkeypatch, clock):
    monkeypatch.setenv("RULE_PROPOSALS_DAILY_LIMIT", "2")
    queue = ReviewQueue(tmp_path / "queue.db")
    batch = suggestions("typosquatting", "typosquatting", "compromised-ci-step")
    assert queue.enqueue(batch)["inserted"] == 2
    assert len(queue.list(None)) == 2


def test_concurrent_writers_share_daily_quota(tmp_path, monkeypatch, clock):
    monkeypatch.setenv("RULE_PROPOSALS_DAILY_LIMIT", "1")
    path = tmp_path / "queue.db"
    barrier = threading.Barrier(2)

    def enqueue(name):
        barrier.wait(timeout=5)
        return ReviewQueue(path).enqueue(suggestions(name))

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(enqueue, ["typosquatting", "compromised-ci-step"]))
    assert sum(result["inserted"] for result in results) == 1
    assert sum(len(result["deferred_proposal_ids"]) for result in results) == 1
    assert len(ReviewQueue(path).list(None)) == 1


@pytest.mark.parametrize("value", ["-1", "1.5", "invalid", ""])
def test_invalid_limit_does_not_insert(tmp_path, monkeypatch, value):
    monkeypatch.setenv("RULE_PROPOSALS_DAILY_LIMIT", value)
    queue = ReviewQueue(tmp_path / "queue.db")
    with pytest.raises(ValueError, match="nonnegative integer"):
        queue.enqueue(suggestions("typosquatting"))
    assert queue.list(None) == []


def test_default_limit(tmp_path, monkeypatch):
    monkeypatch.delenv("RULE_PROPOSALS_DAILY_LIMIT", raising=False)
    assert ReviewQueue(tmp_path / "queue.db").enqueue(suggestions())["daily_limit"] == 20


@pytest.mark.usefixtures("verified_delivery")
def test_zero_limit_retains_reports_and_exposes_deferral(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("RULE_PROPOSALS_DAILY_LIMIT", "0")
    report = report_for(tmp_path, event())
    source, output = tmp_path / "gaps.json", tmp_path / "drafts.json"
    source.write_text(json.dumps(report))
    assert suggest_main(["--report", str(source), "--output", str(output)]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["proposal_admission"]["inserted"] == 0
    assert len(status["proposal_admission"]["deferred_proposal_ids"]) == 1
    assert len(json.loads(output.read_text())["drafts"]) == 1
    monkeypatch.setattr(cli.IncidentClient, "incidents", lambda self: [])
    assert cli.main(["--history", str(tmp_path / "history.log"), "--output", str(source)]) == 1
    report = json.loads(source.read_text())
    assert report["counts"]["gap"] == 1
    assert len(report["proposal_admission"]["deferred_proposal_ids"]) == 1
    assert ReviewQueue(review_queue.queue_path(source)).list(None) == []