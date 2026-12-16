# detection-engine

M3's Detection Engine — ingests structured events from `range/` and
`attack-sim/` (the shared envelope in
[`docs/event-schema.md`](../docs/event-schema.md)) and correlates them
into incidents, per the rules designed in
[`docs/correlation-design.md`](../docs/correlation-design.md).

This is a separate, independently-deployable component, same
relationship to `range/` and `attack-sim/` that those two already have
to each other.

## Detection coverage API

`GET /coverage` reports configured standalone detection coverage across the
four M2 scenarios. `coverage_percentage` is `covered_scenarios / total_scenarios
* 100`, from 0 to 100. A scenario counts once when the configured review
registry supplies an approved active single-event rule for both successful
and defended outcomes. Pending/rejected proposals and historical incidents
do not count. The registry is read afresh on every request, using the same
validation and failure behavior as correlation. Responses use `Cache-Control:
no-store`.

With no approved rules configured, the response contains:

```json
{
  "basis": "active-standalone-rules",
  "total_scenarios": 4,
  "covered_scenarios": 0,
  "coverage_percentage": 0.0,
  "scenarios": [
    {
      "scenario": "compromised-ci-step",
      "covered": false,
      "active_rule_ids": [],
      "conditional_patterns": ["same-source-burst"]
    }
  ]
}
```

The example abbreviates `scenarios`; the API always returns all four, sorted
by name. Composite dependency/secret and generic burst detection are listed
under `conditional_patterns` rather than counted as standalone coverage:
they need additional events. Approved dependency/secret fallbacks still wait
for the normal 300-second partner hold. Other scheduled fallbacks wait for
the source cluster's 60-second quiet period, preserving burst priority.
This percentage describes enabled
rule configuration, not measured detection rate, scheduler health, telemetry
delivery, or effectiveness against activity outside the lab. An unavailable
or invalid registry contributes no standalone coverage and logs the existing
registry warning.

Run and inspect locally from the repository root:

```bash
python3 -m venv range/.venv
range/.venv/bin/python -m pip install -r detection-engine/requirements.txt pytest httpx
cd detection-engine
export DATABASE_URL=sqlite:///./detection.db
# Optional: point at the queue containing manually approved active rules.
# export DETECTION_RULE_REVIEW_QUEUE=/absolute/path/to/gaps.json.review.sqlite3
../range/.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/coverage` or the interactive API documentation at
`http://127.0.0.1:8000/docs`. Approving rules through the existing review queue
updates the percentage without restarting M3. From `detection-engine/`, verify
with `../range/.venv/bin/python -m pytest tests/test_coverage_endpoint.py -q`.

## Structure

```
detection-engine/
├── app/
│   ├── main.py             # FastAPI app: /health, includes routers/
│   ├── db.py                # SQLAlchemy engine/session, Base, init_db()
│   ├── event_models.py       # EventORM table definition
│   ├── incident_models.py    # IncidentORM table definition
│   ├── correlation.py         # correlate() + run_correlation() — docs/correlation-design.md's three patterns
│   ├── scheduler.py            # CorrelationScheduler — runs correlation every CORRELATION_INTERVAL_SECONDS
│   ├── critical_alerts.py      # encrypted Telegram config reader + durable critical-alert outbox
│   ├── telegram_notifier.py    # Telegram Bot API sender, adapted from monitor-alert-tool
│   ├── scorecard.py            # generate_scorecard() — detection rate, false positives, MTTD
│   ├── models.py               # Pydantic schemas for the API (EventIn/EventOut, IncidentOut/IncidentListOut)
│   └── routers/
│       ├── events.py            # POST /events — the ingestion endpoint
│       └── incidents.py          # GET /incidents, /incidents/{id}, /incidents/{id}/events — query API
├── tests/
│   ├── test_events_endpoint.py
│   ├── test_incidents_endpoint.py
│   ├── test_correlation.py
│   ├── test_scheduler.py
│   ├── test_scorecard.py
│   ├── test_events_concurrency.py
│   ├── test_init_db.py
│   ├── evaluate_correlation_rules.py  # standalone script, not pytest — see docs/detection-rate-baseline.md
│   └── requirements.txt
└── requirements.txt
```

## Status

Ingestion, plus correlation as a callable function. `app/correlation.py`
implements all three patterns from
[`docs/correlation-design.md`](../docs/correlation-design.md) —
`correlate(events)` is the pure grouping logic (fed a list of `EventORM`,
returns `IncidentORM` instances, no database involved); `run_correlation(session)`
wires it to real stored data: loads every event not already claimed by a
past incident, correlates them, and persists any new incidents.

Pattern 3 (untrusted registry pull) is single-event, not a time-windowed
grouping like the other two: a `container_image_pull` event is flagged
immediately if its `registry` isn't in the `TRUSTED_REGISTRIES`
whitelist (currently `docker.io` and `ghcr.io`). It runs before Pattern 1
in `correlate()` so its event is claimed and never also swept into a
generic same-source burst. No producer emits `container_image_pull` yet
— the rule is defined and tested ahead of that, same staged approach the
rest of M3 has followed throughout.

**Confidence scoring goes through one shared formula.** `_confidence()`
computes every pattern's `confidence` as `base + per_success_bonus ×
min(successes, max_counted_successes)`, with per-pattern constants
instead of three separate hand-rolled calculations — see
[`docs/correlation-design.md`](../docs/correlation-design.md#confidence-score-formula-v1)
for the constants table and the reasoning behind each one, including why
Pattern 1's success bonus is capped at 1 event even though its burst can
contain more than that.

**`app/scorecard.py` turns a run's events and incidents into the three
numbers `docs/threat-model.md` names as what "success" looks like:**
detection rate, false positives, and MTTD (mean time to detect).
`generate_scorecard(events, incidents, expected_patterns)` needs a known
set of expected incident patterns to score detection rate and false
positives against — those two numbers aren't well-defined without first
knowing what should have happened, the same ground truth
`tests/evaluate_correlation_rules.py` and `tests/run_m2_baseline.py`
already rely on. MTTD needs no such ground truth: it's the gap between
each incident's earliest correlated event and the moment
`run_correlation()` actually formed it, averaged across the run.
`tests/run_m2_baseline.py` prints a scorecard after every real run — see
[`docs/m2-detection-baseline.md`](../docs/m2-detection-baseline.md) for
recorded numbers.

**Correlation runs on its own.** `app/scheduler.py` runs a correlation
pass every `CORRELATION_INTERVAL_SECONDS` (default 10; `0` turns it off)
in a background thread of the API process, so incidents form without
anyone calling `run_correlation()`. A failed pass is logged and the next
one runs anyway. Several processes can run passes at once: the
`incident_event_claims` key (below) keeps that safe.

**Critical incidents can send real Telegram alerts.** A `critical` incident
creates a `critical_alerts` outbox row in the same database transaction as the
incident. The scheduler sends a plain-text message through
`app/telegram_notifier.py` (adapted from `monitor-alert-tool/src/telegram_notifier.py`)
and marks the row delivered only after Telegram returns `ok: true`. A failed
or uncertain send stays queued and is retried on the next correlation pass.
Only critical incidents are sent; current high-severity patterns remain in the
incident API and dashboard without Telegram alerts.

In the managed Compose stack, the Detection Engine reads the existing encrypted
`telegram.json` and `permissions.json` plus their private Fernet key from
read-only mounts. The `telegram_messages` permission must be enabled and a
Telegram bot/chat must have been tested and saved in Setup. Turning off the
permission stops sends immediately while keeping queued alerts for a later
re-enable. Credentials are decrypted in memory and are not passed in the
container environment or written into logs. Standalone deployments without
these Bantis state/key mounts leave alerts queued and continue correlation.

A scheduled pass runs while events are still arriving, so it can't treat
what it sees as complete the way a one-off batch run can. Run naively, it
lost composites (a pass between `malicious-dependency` and
`leaked-secret` let the burst rule take the first half) and split bursts
in two — both reproduced in tests first. So a scheduled pass
(`run_correlation(session, now=...)`):

- reports composites and untrusted-registry pulls as soon as it sees them;
- keeps a `malicious-dependency` or `leaked-secret` event out of bursts
  for the 300s its partner could still arrive in;
- reports a burst once no event has joined it for 60s, or after 10
  minutes (`MAX_HOLD_SECONDS`) even if it's still growing, so a source
  can't keep its own burst out of the incident list.

The waiting is measured on `received_at`, which this server sets, never
on `timestamp`, which the sender claims. Without `now` (tests, the M2
baseline) a pass is a complete batch, exactly as before.

To run a pass by hand:

```python
from app.db import SessionLocal
from app.correlation import run_correlation

with SessionLocal() as session:
    new_incidents = run_correlation(session)
```

**Both real producers are wired up.** `range/api` and `attack-sim` each
carry a `DetectionEngineHandler` logging handler (in their own
`logging_config.py` — duplicated, not shared, same reasoning as
attack-sim's existing standalone copy of the JSON formatter) that
forwards every event to `POST /events` here. It's opt-in per producer:
set `DETECTION_ENGINE_URL` and it activates; leave it unset and nothing
changes. See [`range/.env.example`](../range/.env.example) and
[`attack-sim/README.md`](../attack-sim/README.md#detection-engine-forwarding).

Only **envelope-shaped** log records are forwarded — anything without an
`event_id` (uvicorn's own startup lines, a scenario's
`logger.warning()` on a cleanup failure) is silently skipped, never
POSTed, matching `docs/event-schema.md`'s own distinction between a
security-relevant event and "a routine operational log line."

Forwarding is **synchronous and best-effort**: each `emit()` call blocks
on the HTTP POST (short timeout, 2s) and swallows any failure, writing it
to stderr instead of raising — logging must never crash or block the app
it's instrumenting. Known limitation, not an oversight: a slow or
unreachable detection-engine adds up to that 2s to every event-emitting
call in the producer (a scenario's `run()`, an API request) rather than
being decoupled via a background queue. Acceptable for v1 given
forwarding is opt-in and detection-engine is expected to be running
locally alongside its producers; revisit if this ever needs to tolerate
a genuinely unreliable or remote detection-engine.

**Ingestion validates the envelope, not just its shape.** `EventIn`
(`app/models.py`) rejects an empty `level`/`logger`/`source`/`event_type`/
`event_id` and an unrecognized `level` with a 422, rather than storing
malformed data that would only surface later as a confusing, silent
problem — e.g. every empty-`source` event quietly forming its own
same-source-burst incident. `level` accepts any of Python's actual
logging levels (`DEBUG`/`INFO`/`WARNING`/`ERROR`/`CRITICAL`), not just
the `INFO`/`WARNING`/`ERROR` examples in `docs/event-schema.md`.

**A read-only incidents API exists, as the foundation for the planned
dashboard.** `GET /incidents` lists incidents newest-first with optional
exact-match filters (`severity`, `pattern`), a `since` cutoff (ISO 8601;
only incidents created at or after it), and pagination (`limit`,
default 50, max 200; `offset`), returning `{total, limit, offset,
items}` so a UI can build page controls without a second request.
`GET /incidents/{incident_id}` returns one incident's full record, or
404. `severity` is validated against the closed four-value enum from
`docs/correlation-design.md` (422 on anything else); `pattern` is
deliberately **not** validated against today's three values — the design
doc already treats extending that enum as how a v2 rule gets added, so
hard-validating it here would mean every new correlation rule also needs
an API change just to be filterable. No write endpoints: incidents are
only ever created by `run_correlation()`, never directly by a client.

`GET /incidents/{incident_id}/events` returns the incident's correlated
events in the order `correlate()` saw them (`timestamp`, then
`event_id`). This is what ai-copilot's worker reads to analyze new
incidents automatically. It returns `details` **unfiltered**, including
`tool_output_tail`, because an operator triaging an incident needs the
real tool output. The AI provider's allowlist is applied in ai-copilot's
converter, not here. This does make the "no authentication" limitation
below more serious: anyone who can reach this port can now read stored
gitleaks output, which can contain a matched secret.

`GET /incidents` breaks `created_at` ties by `incident_id`. Without
that, incidents sharing a timestamp have no defined order across
`limit`/`offset` pages, so a client paging through could see one twice
and miss another.

**The Live feed query reads events before correlation.** `GET /events` returns
`{total, limit, items}`, newest receipt first, with event ID as the deterministic
tiebreak. `limit` defaults to 500 and accepts 1–500. Occurrence time does not
control arrival order, so late telemetry remains visible. Each item includes
event ID, UTC occurrence and receipt times, normalized log level, logger, source,
type, and selected scalar details (`scenario`, `status`, `mitre_technique`,
`artifact`, `tool_returncode`, `registry`, `image`). Raw messages and tool output
are omitted. This selection does not promise secret-free field contents.
The route shares the existing localhost-only trust assumption and has no
authentication. Browser access uses the dashboard's session boundary through
the [Live feed](../dashboard/README.md#live-feed). This is a bounded recent
window, not a replay endpoint; `POST /events` remains idempotent and unchanged.

## Database

No `docker-compose`/`.env` setup exists for this service yet (unlike
`range/`), so `DATABASE_URL` defaults to a local SQLite file
(`detection_engine.db`, gitignored) rather than failing loudly the way
`range/api` does — this keeps the service runnable today without
inventing that infrastructure just to start it. Set `DATABASE_URL`
explicitly to point at a real Postgres instance instead:

```bash
export DATABASE_URL=postgresql://user:pass@host:5432/dbname
```

## Running it

```bash
cd detection-engine
pip install -r requirements.txt
uvicorn app.main:app --reload                          # correlates every 10s
CORRELATION_INTERVAL_SECONDS=0 uvicorn app.main:app    # ingestion and queries only
curl http://localhost:8000/health
```

For the compose range to forward to it, it has to be reachable from a
container: bind it to the Docker bridge address rather than `0.0.0.0` —
there's no authentication yet — and set `DETECTION_ENGINE_URL` in
`range/.env` (see `range/.env.example`):

```bash
uvicorn app.main:app --host 172.17.0.1 --port 8000     # address from `ip -4 addr show docker0`
```

All times are UTC: timestamps sent with an offset are converted on the
way in, `since` is compared as the instant it names, and every time in a
response carries `Z`.

## Known issues

**A real app startup never created the `incidents` table.** Found while
wiring up `app/correlation.py` on 2026-09-25 — `run_correlation()`
immediately hit `sqlite3.OperationalError: no such table: incidents`
against a freshly-started real app. Root cause: SQLAlchemy only registers
a table with `Base.metadata` once its ORM model's module is actually
imported, and nothing in the app's real startup path (`main.py` →
`routers/events.py`) ever imported `incident_models` — only
`event_models`, via the events router. `init_db()`'s
`Base.metadata.create_all()` genuinely only ever knew about one table.
**Fix:** `init_db()` now imports every model module itself before calling
`create_all()`, so the metadata is guaranteed complete regardless of
which routers happen to be wired up. Verified with a regression test
that runs in a real subprocess (`tests/test_init_db.py`) — an in-process
test would have silently passed either way, since every other test file
in this suite eventually imports `incident_models` too and registers it
for the rest of that pytest process.

**An `ERROR`-status scenario run was being correlated as if it were a
real attack outcome.** Found on 2026-09-26 while actually running the
real `malicious-dependency` and `leaked-secret` scenarios end-to-end
against a live detection-engine (`../tests/test_e2e_composite_incident.py`)
instead of only synthetic events — nothing constructs a synthetic
`"error"` event by habit, so a unit test alone never surfaced this. A
`leaked-secret` run that failed to even initialize its scratch git repo
(`status: "error"`, per `docs/scenarios.md`'s distinction between "the
scenario itself couldn't run" and a real success/failure verdict) was
still getting composited with a real `malicious-dependency` failure,
reporting a "high severity" incident that was only half real. **Fix:**
`correlate()` now filters out every `status: "error"` event before
either pattern in `docs/correlation-design.md` ever sees it. Verified
with both synthetic regression tests (`tests/test_correlation.py`) and
the real end-to-end scenario run.

**Adding Pattern 3 conflicted with the documented `correlated_event_ids`
invariant.** Found on 2026-09-27 while writing the untrusted-registry-pull
rule: `docs/correlation-design.md` documented `correlated_event_ids` as
"always ≥ 2" for every incident, which is only true for Patterns 1 and 2
— Pattern 3 is single-event by design, since one pull from outside the
whitelist is already the complete signal, not partial evidence awaiting
a second event. **Fix:** the doc's field table now calls out Pattern 3 as
the one exception, and `correlate()` runs Pattern 3 before Pattern 1 so
an untrusted pull's event is claimed and never *also* reported as a
vague same-source burst — verified by deliberately reordering them and
confirming `tests/test_correlation.py`'s ordering test fails, then
restoring the correct order.

**The persistence test only ever compared an object to itself.** Found
on 2026-09-28 while confirming every incident field is genuinely stored:
`test_run_correlation_persists_new_incidents` queried
`IncidentORM` on the *same* session `run_correlation()` had just used —
SQLAlchemy's identity map returns the same Python object for a given
primary key within one session, so the assertion was comparing an
object to itself, not to a row actually read back from the database.
Proven by deliberately removing `session.commit()` from
`run_correlation()`: the old test still passed (a query on the same
session sees its own uncommitted pending writes), while nothing had
actually reached SQLite. **Fix:** added
`test_run_correlation_stores_every_incident_field_completely`, which
opens a *separate* `Session` on the same engine and compares every
column against the incident `correlate()` built — this one genuinely
fails without the commit.

**The confidence formula was three independent, hand-rolled
calculations that happened to look similar.** Unified into one
`_confidence()` function (`base + per_success_bonus × min(successes,
max_counted_successes)`) shared by all three patterns — see
[`docs/correlation-design.md`](../docs/correlation-design.md#confidence-score-formula-v1).
Calibration check while unifying: a naive generalization of Pattern 2's
"bonus per successful event" to Pattern 1 (whose burst can have more
than 2 events) would silently let confidence exceed the documented
`0.5` cap for that pattern once more than one event in a larger burst
succeeded. `max_counted_successes` exists specifically to prevent that;
`test_same_source_confidence_stays_capped_with_more_than_one_success_in_a_larger_burst`
proves it holds, and fails without the cap.

**Ordinary API/nginx traffic was a 25% false-positive rate.** Found on
2026-09-30 by a labeled true-positive/true-negative evaluation
(`tests/evaluate_correlation_rules.py`) built specifically to put a
number on detection rate and false positives, rather than trusting that
the existing hand-picked unit tests were representative. Three plain,
successful `/health` requests to `api`, seconds apart, formed a
`"medium"` severity `same-source-burst` incident — Pattern 1 is
type-agnostic by design, but nothing had ever scoped which event types
it should even consider, so ordinary per-request telemetry got treated
like a discrete attacker action. **Fix:** `_SAME_SOURCE_EXCLUDED_EVENT_TYPES
= {"http_request"}` excludes it from Pattern 1 entirely — see
[`docs/detection-rate-baseline.md`](../docs/detection-rate-baseline.md)
for the full before/after numbers (25.0% → 0.0% false positive rate,
100.0% detection rate unchanged).

**Two race conditions in event handling, found on 2026-10-03 by firing
genuinely concurrent requests at a live server** (`tests/test_events_concurrency.py`,
`tests/test_correlation.py`'s "Event ordering" section) rather than
reasoning about concurrency in the abstract:

1. **`POST /events` could 500 on a duplicate `event_id` under real
   concurrency.** `ingest_event()` checks whether an event already
   exists, then inserts if not — classic TOCTOU: two concurrent requests
   for the same `event_id` (a producer retrying a POST after a timeout,
   per `DetectionEngineHandler`'s best-effort, 2s-timeout forwarding)
   could both pass the check before either commits, and the second
   commit then hit `UNIQUE constraint failed` as an unhandled 500
   instead of the intended idempotent 200. Reproduced with 20 genuinely
   concurrent requests against a live server: 5/20 got a 500. **Fix:**
   catch the `IntegrityError` on commit, roll back, and return the
   now-committed row from the request that won the race — the same
   outcome the existence check above would have given it.
2. **`StaticPool` was forcing every sqlite connection — file-based or
   not — onto one shared raw connection, process-wide.** `StaticPool` is
   only actually *needed* for `sqlite:///:memory:` (a new connection to
   `:memory:` is a separate, empty database, so every session has to
   share one). Applying it to file-based sqlite too meant concurrent
   requests shared one raw connection across threads regardless, which
   can corrupt that connection's cursor state outright rather than
   raising a clean, catchable error — confirmed by the fact that fix #1
   alone still left the reproduction flaky (~40% failure rate) until
   this was scoped to `:memory:` specifically. Production (Postgres) was
   never affected — this only ever applied to the sqlite fallback.
3. **Correlation's event ordering wasn't deterministic under timestamp
   ties.** `correlate()` and `run_correlation()` sorted strictly by
   `timestamp`; two events sharing an identical one (coarse producer
   clocks, or two events racing into the table per #1 above) had their
   relative order left to whatever a database's `ORDER BY` happens to do
   with ties — unspecified by SQL, not guaranteed to match across
   backends. Which specific event a pairing or burst claimed was
   effectively a coin flip. **Fix:** `event_id` as a secondary sort key
   everywhere events are ordered for correlation, making the outcome a
   reproducible rule instead.

**Concurrent correlation passes created duplicate incidents.** Found on
2026-10-13 while hunting duplicate AI calls; the Sprint 3 closure had
left this open as "not proven safe" after an inconclusive test. With a
real file database, 4 concurrent `run_correlation()` passes over the same
2 events created **2–4 copies of one incident**, each with its own
`incident_id`. That's worse than an ordinary duplicate: nothing
downstream that dedupes by incident ID — the AI Copilot included — could
tell the copies were one incident, so each got its own paid analysis.
**Fix:** a new `incident_event_claims` table, primary key `event_id`, is
written in the same transaction as each incident. The database now
enforces the invariant `correlate()` already assumed: an event belongs to
at most one incident. The losing pass's commit fails on that key, and
`run_correlation()` rolls back and re-correlates whatever is still
unclaimed, which is usually nothing. This holds on SQLite and Postgres
alike, with no application-level lock to get wrong. After the fix, the
same reproduction gives exactly one incident, run after run
(`tests/test_correlation_concurrency.py`, 6 passes × 5 rounds); removing
the claim rows makes it fail. Databases created before this have no claim
rows for existing incidents, so their events are still excluded through
the incidents' own `correlated_event_ids`.

**Nothing correlated in a live deployment.** Found on 2026-10-17 by
running the whole chain as separate processes — attack-sim, a live
detection-engine, the AI Copilot worker — instead of tests that call
`run_correlation()` themselves: all four scenario events arrived and
**zero incidents** formed, so the Copilot never had anything to analyze.
Every test had passed, because every test triggered correlation by hand.
**Fix:** the scheduler above, plus an end-to-end test in which nothing
calls correlation (`tests/test_e2e_copilot_auto_analysis.py`).

**Timestamps with an offset were stored hours off.** SQLite keeps no
offset, so `2026-10-17T09:00:30+03:00` was stored as `09:00:30` instead of
`06:00:30` UTC. Two events 30s apart from producers in different
timezones looked 3 hours apart and never correlated (reproduced).
The same applied to `GET /incidents?since=`: the same instant written as
`+03:00` returned 0 incidents instead of 2, and a `-05:00` time *after*
both incidents returned both. Both bundled producers send UTC, so this
hit only other senders and API clients. **Fix:** every time is converted
to UTC at the API boundary (`app/models.py`) and served with `Z`.

## Running the tests

```bash
cd detection-engine
pip install -r requirements.txt -r tests/requirements.txt
python -m pytest tests -v
```

Tests never touch the default SQLite file or a real database — each
test gets an isolated `sqlite:///:memory:` database via `DATABASE_URL`
overridden per test, with all tables dropped and recreated before every
test to guarantee isolation even though the underlying engine object is
cached and shared across the whole test run (a Python module-import
quirk, not a design choice — see the comment at the top of
`tests/test_events_endpoint.py`).

`tests/evaluate_correlation_rules.py` is not a pytest file (no `test_`
prefix, so `pytest tests -v` above skips it) — a standalone script that
runs a labeled true-positive/true-negative case battery and prints the
detection-rate and false-positive numbers directly, without needing a
database or live server. See
[`docs/detection-rate-baseline.md`](../docs/detection-rate-baseline.md)
for the recorded baseline and how to reproduce it.

## Manually approved scenario rules

Set `DETECTION_RULE_REVIEW_QUEUE` to the absolute SQLite queue path used by the
Gap Detector review CLI. Each correlation pass reads the approved active registry
without restarting the engine. Draft generation and rejection cannot activate
rules. Approval requires an evaluated confidence score and atomically registers
the fixed scenario rule; the original draft remains an audit snapshot. See the
[approval and activation commands](../gap-detector/README.md#activate-approved-rules-in-m3).

These rules run after built-in grouped rules, respect the scheduled composite
partner hold, and persist incidents through the existing event claims. Leaving
the variable unset preserves built-in detection. Registry read or validation
failures log a warning and use built-in rules only for that pass.
## Bounded storage work

Correlation now uses persistent candidate membership and versioned additive
schema upgrades. Online archive/evidence endpoints page beyond the live window;
retention is explicit and protects pending candidates, claims and holds. See
[Storage lifecycle](../docs/storage-lifecycle.md) and the
[measured performance report](../docs/storage-performance.md) for upgrade,
maintenance, overload and verification commands.