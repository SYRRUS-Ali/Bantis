import copy
import json
import sqlite3

import pytest

from gap_detector.review_queue import ReviewQueue
from gap_detector.suggester import suggest_rules
from test_suggester import event, report_for


@pytest.mark.parametrize("confidence", [None, True, -0.1, 1.1, float("nan"), float("inf")])
def test_invalid_confidence_rolls_back_approval(tmp_path, confidence):
    queue = ReviewQueue(tmp_path / "queue.db")
    queue.enqueue(suggest_rules(report_for(tmp_path, event())))
    pending, = queue.list()
    with pytest.raises(ValueError, match="confidence"):
        queue.decide(pending["proposal_id"], "approved", reviewer="operator", reason="reviewed",
                     confidence=confidence)
    assert queue.list() == [pending]
    with sqlite3.connect(queue.path) as db:
        assert db.execute("SELECT count(*) FROM active_rules").fetchone()[0] == 0


def test_registration_is_atomic_persistent_and_unique_per_rule(tmp_path):
    queue = ReviewQueue(tmp_path / "queue.db")
    suggestions = suggest_rules(report_for(tmp_path, event()))
    queue.enqueue(suggestions)
    pending, = queue.list()
    queue.decide(pending["proposal_id"], "approved", reviewer="operator", reason="reviewed", confidence=0.7)
    with sqlite3.connect(queue.path) as db:
        rule_id, proposal_id, payload = db.execute("SELECT * FROM active_rules").fetchone()
        assert rule_id == pending["draft_id"]
        assert proposal_id == pending["proposal_id"]
        assert json.loads(payload)["confidence"] == 0.7
    assert ReviewQueue(queue.path).show(pending["proposal_id"])["active_rule"] == json.loads(payload)
    revision = copy.deepcopy(suggestions)
    revision["drafts"][0]["rationale"] += " More evidence reviewed."
    ReviewQueue(queue.path).enqueue(revision)
    changed, = queue.list()
    with pytest.raises(ValueError, match="already active"):
        queue.decide(changed["proposal_id"], "approved", reviewer="operator", reason="reviewed", confidence=0.8)
    assert queue.list() == [changed]


def test_unsupported_definition_cannot_be_approved(tmp_path):
    queue = ReviewQueue(tmp_path / "queue.db")
    suggestions = suggest_rules(report_for(tmp_path, event()))
    suggestions["drafts"][0]["selector"]["source"] = "api"
    queue.enqueue(suggestions)
    pending, = queue.list()
    with pytest.raises(ValueError, match="unsupported rule definition"):
        queue.decide(pending["proposal_id"], "approved", reviewer="operator", reason="reviewed", confidence=0.7)
    assert queue.list() == [pending]
    queue.decide(pending["proposal_id"], "rejected", reviewer="operator", reason="unsupported")
    with sqlite3.connect(queue.path) as db:
        assert db.execute("SELECT count(*) FROM active_rules").fetchone()[0] == 0


def test_registry_write_failure_rolls_back_review(tmp_path):
    queue = ReviewQueue(tmp_path / "queue.db")
    queue.enqueue(suggest_rules(report_for(tmp_path, event())))
    pending, = queue.list()
    with sqlite3.connect(queue.path) as db:
        db.execute("""CREATE TRIGGER refuse_registration BEFORE INSERT ON active_rules
            BEGIN SELECT RAISE(ABORT, 'registration unavailable'); END""")
    with pytest.raises(sqlite3.IntegrityError):
        queue.decide(pending["proposal_id"], "approved", reviewer="operator", reason="reviewed", confidence=0.7)
    assert queue.list() == [pending]
    with sqlite3.connect(queue.path) as db:
        assert db.execute("SELECT count(*) FROM active_rules").fetchone()[0] == 0