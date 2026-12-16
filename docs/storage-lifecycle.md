# Detection storage lifecycle

Correlation uses persistent work membership rather than loading every historical
event and incident on each pass. SQLite is the supported implementation for
stable archive snapshots and retention maintenance. Other SQL backends retain
the existing read interfaces; the new snapshot/maintenance interfaces explicitly
report unsupported operation. They have not been validated against PostgreSQL.

## Candidate work and timing

Every normal ORM/API event insert atomically creates a monotonic ingestion
position and, when eligible for a current rule, a correlation candidate. Ordinary
HTTP requests and error outcomes do not enter that work set, except HTTP records
that already qualify as composite candidates. Existing event-ID claims remain
the concurrency authority. Claims and candidate removal commit with incidents;
a competing pass retries after a claim conflict. SQLite passes take a bounded
write transaction, preventing concurrent passes from committing duplicate claims.

The pure correlation rules retain event-time sorting, deterministic equal-time
ID ordering, composite priority, 300-second partner holds, 60-second quiet periods
and the 600-second maximum burst hold. Receive time controls settling; producer
time controls event relationships. A late event with an old timestamp still
enters the candidate set. There is no timestamp watermark that expires or skips
unmatched candidates. Process restarts preserve the queue and claims.

A pass accepts at most `CORRELATION_CANDIDATE_LIMIT` candidates (default 2,000,
range 1–10,000) and eight MiB of candidate text/JSON payload. Reads use at most
50 event IDs per query. Exceeding either budget makes the pass fail without
partial claims. `/health` reports `candidate_budget_exceeded` and failed scheduler
freshness; gap triage cannot interpret this as a selector failure. The queue is
retained for operator investigation. Increasing the row budget does not remove
the payload budget. Candidate overload can delay all new correlation until the
work set is brought within budget; the service does not silently discard it.

Do not insert/update evidence through raw SQL during operation. Normal API/ORM
inserts maintain the new state atomically. Administrative changes that bypass
those writers can invalidate candidate membership or archive positions.

## Versioned upgrade

The previous supported schema is the unversioned Detection Engine schema with
events, incidents, claims and producer receipts. Storage schema version 1 adds
candidate membership, ingestion positions, evidence holds and archive references.
Initialization creates additive tables/indexes and transactionally backfills
legacy incident JSON membership into claims, positions and pending candidates.
It does not rewrite original event/incident payloads or timestamps. Large legacy
backfills take work proportional to retained history once, before scheduling.
Unsupported future versions are rejected before creating new tables.

Run these commands from the repository root with the Detection Engine environment
prepared. Stop the engine before applying an upgrade; use your actual database
path only when ready to upgrade it. Tests and benchmarks use disposable databases.

```bash
export DATABASE_URL=sqlite:////absolute/private/events.db
PYTHONPATH=detection-engine range/.venv/bin/python -m app.migrations
PYTHONPATH=detection-engine range/.venv/bin/python -m app.migrations --apply
```

Without `--apply`, inspection opens an existing SQLite file read-only. Normal
application startup also applies the supported upgrade. An interrupted data
backfill rolls back and can be retried; new empty additive tables may remain.
No downgrade or live backup/restore procedure is introduced here.

## Retained archive and incident evidence

`GET /archive/events?limit=100` reads retained online history beyond the live
500-arrival window. `GET /incidents/<id>/evidence?limit=100` pages one incident's
persisted evidence. Limits are 1–200, with an additional approximately one-MB
serialized-event budget. A response can contain fewer than the requested count.
Use `next_cursor` exactly as returned, until it becomes null.

Each snapshot fences ingestion positions and orders results by UTC event time
and event ID. Cursors preserve microseconds and incident scope. New arrivals,
including backdated/equal-time events, appear only in a refreshed snapshot.
Retention changing an open snapshot produces 409 and requires refresh rather
than silently skipping rows. Exported rows are counted separately in retention
metadata. The online archive endpoint does not read external JSONL exports.

The legacy incident `/events` list remains compatible for small incidents, with
a default 200-event ceiling (maximum 500). Larger evidence returns 413 directing
the caller to paging. It never silently truncates a successful response. An
unavailable large timeline offers a link to the paged evidence browser.

In the dashboard, open **Live feed → Retained event archive**, optionally enter
an incident ID, and select **Open snapshot**. Previous/Next replace one page at
a time; only the current page is rendered. Source failures retain visibly stale
rows. The authenticated proxy omits raw messages and unselected private details.
Archive browsing sends no events and executes no exercises.

## Explicit retention and evidence protection

Retention is operator-run, never an automatic startup deletion. It selects only
old rows that have no candidate, claim or evidence hold. Thus all pending rule
candidates and incident evidence remain online. Configured rule-review proposal
references become holds too; unreadable/invalid review state aborts maintenance.
The scan is capped at eight MiB and 10,000 unique references per invocation.
External findings/retests must register an evidence hold before publishing their
reference; the engine cannot discover references in arbitrary external files.
Holds have no automatic expiry or release operation.

Register a hold before an external reference is created:

```bash
PYTHONPATH=detection-engine range/.venv/bin/python -m app.retention --archive-dir /absolute/private/archive --hold EVENT_ID --reason "Finding or retest evidence reference"
```

The operation validates that the event still exists while holding the SQLite
write lock. Previously exported evidence is retained in its archive; inspect
its integrity before creating an external reference.

Maintenance preview and hold commands initialize the supported additive schema.
Use read-only schema inspection first if an upgrade has not been reviewed. A
preview writes no archive payload and removes no event rows.

Preview a batch using receive time, then explicitly archive it:

```bash
export DETECTION_ARCHIVE_DIR=/absolute/private/archive
PYTHONPATH=detection-engine range/.venv/bin/python -m app.retention --archive-dir "$DETECTION_ARCHIVE_DIR" --older-than-days 30 --limit 100
PYTHONPATH=detection-engine range/.venv/bin/python -m app.retention --archive-dir "$DETECTION_ARCHIVE_DIR" --older-than-days 30 --limit 100 --execute
```

The maximum batch is 500. Private JSONL exports are flushed and synced before
SQLite commits payload removal and hash/offset references. Original timestamps
and receipts survive. Identical authenticated retries read the archived payload
and acknowledge it without emitting a new event. Missing/corrupt archive evidence
returns unavailable, not a new stored event. Set `DETECTION_ARCHIVE_DIR` in the
engine process to the same mounted directory used for exports.

The archive directory budget is 64 entries and 256 MiB, checked conservatively
before writing. A failed/over-budget export removes no committed online evidence.
Crash remnants may leave unreferenced files; preserve and inspect them. No archive
purge is automatic. Keep referenced exports with the database. Thin identity,
position and receipt metadata remain so old IDs cannot be replayed as new events.
SQLite may reuse freed pages without shrinking the physical database file.

Audit exported evidence read-only in bounded pages:

```bash
PYTHONPATH=detection-engine range/.venv/bin/python -m app.retention --archive-dir "$DETECTION_ARCHIVE_DIR" --audit --limit 100
```

Resume with `--after` using the returned `next_after`. Missing or modified payloads
appear as `retention_gaps` and fail the command. An audit is not a restore or
proof of unrelated external backup coverage.

For managed containers, run migration/maintenance inside the Detection Engine
container with its `/data/events.db` and an archive directory under `/data`, or
stop the stack and use those same host files with correct ownership. Do not
point host maintenance at a second empty database. Follow the existing runtime
guide to rebuild/recreate the selected managed project after reviewing changes.

## Verification

```bash
(cd detection-engine && ../range/.venv/bin/python -m pytest tests -q)
range/.venv/bin/python -m pytest dashboard/tests -q
range/.venv/bin/python -m pytest tests -q
range/.venv/bin/python detection-engine/scripts/benchmark_storage.py
```

The root fixtures mock Git operations. Browser verification retains the existing
historical timeline checks and adds a 601-event paged fixture. See the dashboard
guide for browser dependency installation and commands. Performance methodology
and measured budgets are in [Storage performance](storage-performance.md).