"""Operator dispositions over retained exercise observations."""
import json
import re
import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from . import recorder
from .admin import AdminError
from .exercises import now


def redact(value: str) -> str:
    # Drop the whole field so multiline credentials cannot survive a partial match.
    if re.search(r"(?i)\b(?:bearer|basic|authorization|cookie|password|passwd|secret|token|api[ _-]?key)"
                 r"\b|(?:token|password|secret|api_key)\s*[:=]|-----BEGIN|://[^/\s]+@|"
                 r"(?:gh[pousr]_|github_pat_|sk-|AKIA)[\w-]+|[\w+/=-]{32,}|[\x00-\x08\x0b-\x1f]", value):
        return "[redacted]"
    return value


Text = Annotated[str, Field(min_length=1, max_length=1000), AfterValidator(redact)]
RunID = Annotated[str, Field(pattern=r"^run_[0-9a-f]{32}$")]
Revision = Annotated[int, Field(strict=True, ge=1)]


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Description(Input):
    title: Text = Field(max_length=140)
    surface: Text = Field(max_length=200)
    behavior: Text
    severity: Literal["informational", "low", "medium", "high", "critical"]
    justification: Text
    remediation: Text


class Candidate(Description):
    run_id: RunID
    step_id: str = Field(pattern=r"^step_[0-9a-f]{32}$")


class Edit(Description):
    revision: Revision


class Review(Input):
    revision: Revision
    decision: Literal["confirmed", "dismissed", "remediation"]
    reason: Text


class Retest(Input):
    revision: Revision
    run_id: RunID
    reason: Text


def evidence(runs, engagement, identity, step_id=None):
    if runs is None:
        raise AdminError(409, "Exercise evidence unavailable")
    run = runs.read(identity)
    if run["engagement_id"] != engagement:
        raise AdminError(404, "Exercise not found in this engagement")
    if run["state"] not in {"completed", "failed", "blocked", "unknown", "cancelled"}:
        raise AdminError(409, "Choose a terminal exercise")
    if not run["steps"]:
        raise AdminError(409, "Missing terminal observation")
    terminal = run["steps"][-1]
    step = next((s for s in run["steps"] if s["step_id"] == step_id), None) if step_id else terminal
    if not step or step["attempt_id"] != run["attempt_id"] or terminal["state"] != run["state"]:
        raise AdminError(409, "Observation unavailable or inconsistent")
    fields = ("run_id", "target_id", "attempt_id", "scenario_id", "scope_revision",
              "created_at", "state", "outcome", "event_id")
    observation = {key: step[key] for key in ("sequence", "step_id", "attempt_id", "code", "state", "at")}
    if "recorder" in step:
        observation["recorder"] = step["recorder"]
    return {**{key: run[key] for key in fields}, "step": observation,
            "terminal_step_id": terminal["step_id"], "terminal_at": terminal["at"]}


def disposition(original, later):
    if (original["scenario_id"] == "noop" or original["state"] != "completed"
            or original["outcome"] != "attack_succeeded" or later["state"] != "completed"):
        return "inconclusive"
    return {"defended": "defended", "attack_succeeded": "reproduced"}.get(later["outcome"], "inconclusive")


class Findings:
    def __init__(self, store, runs, enabled):
        self.store, self.runs = store, runs
        with store.connection() as db:
            if enabled:
                db.execute("""CREATE TABLE IF NOT EXISTS finding_versions (
                    engagement TEXT NOT NULL REFERENCES engagements(engagement_id),
                    identity TEXT NOT NULL, revision INTEGER NOT NULL, payload TEXT NOT NULL,
                    PRIMARY KEY(engagement, identity, revision))""")
            self.available = bool(db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='finding_versions'").fetchone())

    @staticmethod
    def versions(db, engagement, identity):
        rows = db.execute("SELECT payload FROM finding_versions WHERE engagement=? AND identity=? ORDER BY revision",
                          (engagement, identity))
        history = [json.loads(row[0]) for row in rows]
        if not history:
            raise AdminError(404, "Finding not found in this engagement")
        return history

    def list(self, engagement):
        with self.store.connection() as db:
            self.store._get(db, engagement)
            if not self.available:
                return []
            rows = db.execute("""SELECT payload FROM finding_versions AS f WHERE engagement=?
                AND revision=(SELECT MAX(revision) FROM finding_versions WHERE engagement=f.engagement
                AND identity=f.identity) ORDER BY rowid DESC""", (engagement,))
            keys = ("finding_id", "title", "severity", "state", "revision", "at", "target_id")
            items = (json.loads(row[0]) for row in rows)
            return [{key: item[key] for key in keys} for item in items]

    def detail(self, engagement, identity):
        with self.store.connection() as db:
            self.store._get(db, engagement)
            if not self.available:
                raise AdminError(404, "Finding not found")
            history = self.versions(db, engagement, identity)
        return {**history[-1], "history": history}

    def save(self, engagement, body, identity=None):
        with self.store.connection() as db:
            db.execute("BEGIN IMMEDIATE")
            self.store._get(db, engagement)
            if identity is None:
                source = evidence(self.runs, engagement, body.run_id, body.step_id)
                self.store._target(db, engagement, source["target_id"])
                identity = "finding_" + uuid.uuid4().hex
                item = {**body.model_dump(exclude={"run_id", "step_id"}), "finding_id": identity,
                        "engagement_id": engagement, "target_id": source["target_id"], "evidence": source,
                        "state": "candidate", "revision": 1, "operation": "created"}
            else:
                history = self.versions(db, engagement, identity)
                previous = history[-1]
                if previous["revision"] != body.revision:
                    raise AdminError(409, "Finding changed. Refresh before saving.")
                item = {**previous, "revision": body.revision + 1}
                item.pop("reason", None)
                item.pop("retest", None)
                source = item["evidence"]
                if isinstance(body, Edit):
                    item.update(body.model_dump(exclude={"revision"}), state="candidate", operation="edited")
                elif isinstance(body, Review):
                    allowed = {"candidate": {"confirmed", "dismissed"}, "confirmed": {"remediation"},
                               "reproduced": {"remediation"}}
                    if body.decision not in allowed.get(item["state"], set()):
                        raise AdminError(409, "Review transition unavailable")
                    if body.decision != "dismissed" and evidence(
                            self.runs, engagement, source["run_id"], source["step"]["step_id"]) != source:
                        raise AdminError(409, "Original evidence changed")
                    item.update(state=body.decision, operation="reviewed", reason=body.reason)
                else:
                    if item["state"] not in {"remediation", "inconclusive"}:
                        raise AdminError(409, "Record remediation before a retest")
                    self.store._target(db, engagement, source["target_id"])
                    later = evidence(self.runs, engagement, body.run_id)
                    if (later["target_id"] != source["target_id"] or later["scenario_id"] != source["scenario_id"]
                            or not self.runs.same_destination(source["run_id"], later["run_id"])
                            or later["attempt_id"] == source["attempt_id"]
                            or datetime.fromisoformat(later["created_at"]) <= datetime.fromisoformat(previous["at"])
                            or any(v.get("retest", {}).get("run_id") == body.run_id for v in history)):
                        raise AdminError(409, "Choose a new matching run started after the last decision")
                    if evidence(self.runs, engagement, source["run_id"], source["step"]["step_id"]) != source:
                        raise AdminError(409, "Original evidence changed")
                    item.update(state=disposition(source, later), operation="retested", reason=body.reason, retest=later)
            item.update(at=now(), actor="administrator", schema_version=1, recorder=recorder("dashboard"))
            if item["revision"] > 100 or db.execute("SELECT COUNT(*) FROM finding_versions").fetchone()[0] >= 2000:
                raise AdminError(409, "Finding history limit reached")
            db.execute("INSERT INTO finding_versions VALUES (?,?,?,?)",
                       (engagement, identity, item["revision"], json.dumps(item, ensure_ascii=False)))
            db.commit()
            return item