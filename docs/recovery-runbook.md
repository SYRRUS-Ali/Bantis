# Private state recovery and audit checkpoints

Recovery exports are offline, bounded snapshots of explicitly inventoried local
files. A successful export or restore does not authorize execution or establish
whole-lab availability. Use `python -m recovery.drill` for a disposable exercise
that never contacts a provider, target service or repository.

## Assets and ownership

Inventory these assets before stopping writers. An omitted file is not backed up.

| Asset | Kind in export plan | Recovery check |
|---|---|---|
| Detection `events.db` | `sqlite` | SQLite quick check, tables, schema/component versions; original IDs and times retained |
| Controller `reviews.sqlite3` | `controller-db` | Proposals, approvals, attempts, rollback snapshots and hash-chain events copied together |
| Copilot decision database, rule review database, dashboard `engagements.sqlite3` (including findings), `exercises.sqlite3`, `exercise-outbox.sqlite3` and other durable producer outboxes | `sqlite` | Database consistency; component readers must also verify their own chains/contracts |
| Reviewed rule registry | `file` | Exact bytes and SHA-256; review queue and registry must come from the same stopped boundary |
| Retention JSONL files and evidence manifests | `file` | SHA-256; every `archived_events` reference must resolve to an inventoried filename, offset, record hash and event ID |
| Dashboard encrypted configuration documents | `encrypted-config` | Version 2 envelope; original separately escrowed Fernet key and matching purpose |
| Administrator identity/configuration, original stop files and necessary non-key configuration | `file` | Explicit private inventory; no automatic directory traversal |
| Dashboard encryption key, approver secrets, producer credentials, deployment secrets | **Separate escrow** | Original private keys/credentials must be available; never include these in the evidence bundle |
| Build identifier, pinned requirements and schema descriptions | Manifest/build checkout | Record the exact build used; the tool does not fetch source or install a build |
| External audit checkpoint and manifest digest | **Independent custody** | Trusted sequence/hash and trusted manifest SHA-256 retained outside runtime write access |
| Range PostgreSQL, Redis, Docker images and deployment credentials | **Deployment-specific procedure** | Outside this SQLite export; PostgreSQL needs its own tested database backup/restore procedure |

The `file` kind copies explicitly selected bytes; it cannot recognize a renamed
secret. Review the inventory. Known key/token basenames are refused, but that is
not a general secret scanner. Bundles contain sensitive incident and operator
data and are not encrypted as a whole. Use encrypted storage and private transfer
under the deployment's access policy. No export should be committed.

Keys are never generated, replaced or copied by recovery commands. Encrypted
configuration can be checked without a key for transport integrity, but restore
requires a successful decryption check. Supply the original key through
`--key-file`; one key serves the selected dashboard configuration documents.
Do not include the key in the export plan. Missing, wrong, public or symlinked
keys fail. Runtime projections should be regenerated through the existing
configuration setup after the original key and documents are installed.

## Install and prepare a stopped snapshot

Run from the repository root with an existing Python 3.11+ environment, or create
an isolated tool environment:

```bash
cd /home/ali/ROOT/01_Projects/DevSecOps/Bantis
python3 -m venv /tmp/bantis-recovery-venv
/tmp/bantis-recovery-venv/bin/python -m pip install -r recovery/requirements.txt -r response-controller/requirements.txt
```

Before a deployment snapshot, engage `emergency-stop`, stop controller/sync
processes, all producers, the exercise and delivery workers, the Copilot worker, dashboard configuration writers,
Detection Engine and retention/review jobs. Use the deployment's actual service
manager. In managed dashboard mode use **Services → Stop** before closing the
dashboard. Check that no process still writes any inventoried file. `--quiesced`
is an explicit operator assertion; it is not process discovery or a cross-service
transaction. Do not use `docker compose down -v`.

Create private directories outside the checkout. Example paths below are
placeholders for operator-provisioned directories. Export and restore directories
must not already exist; their parent must be operator-owned mode 0700.

```bash
umask 077
mkdir -p /absolute/private/recovery /absolute/private/anchors
export BANTIS_STATE_DIR=/absolute/private/controller
export RESPONSE_DRY_RUN=true
/tmp/bantis-recovery-venv/bin/python response-controller/cli.py emergency-stop --reason "Stopped recovery snapshot"
/tmp/bantis-recovery-venv/bin/python response-controller/cli.py status
/tmp/bantis-recovery-venv/bin/python response-controller/cli.py audit-checkpoint --output /absolute/private/anchors/controller-boundary.json
```

Checkpoints are create-only JSON `{ "count": N, "head": "sha256..." }` records.
The command refuses locations inside controller state. This location check does
**not** create OS separation: a controller process running as the same OS account
can still write operator-owned files. Provision a separate runtime account with
no write or directory-replacement access to the custody location, or transfer
checkpoints to an independently controlled read-only store before trusting them.
Transfer the staged checkpoint to separate custody, then obtain a private copy
owned by the recovery operator for comparison with disposable restored state.
The normal runtime must not be able to replace the trusted copy. The tool does not
perform that transfer or configure accounts. Keep checkpoint files private.
A checkpoint at count zero anchors no historical event. Always use the latest
independently retained checkpoint when assessing a restore, not a new checkpoint
computed from the restored copy.

Create a mode 0600 plan outside the checkout. This minimal example must be
extended to cover the actual inventory above:

```json
{
  "build": "REVIEWED_BUILD_IDENTIFIER",
  "assets": [
    {"name": "events.db", "kind": "sqlite", "source": "/absolute/private/detection-data/events.db"},
    {"name": "reviews.db", "kind": "controller-db", "source": "/absolute/private/controller/reviews.sqlite3"},
    {"name": "permissions.json", "kind": "encrypted-config", "purpose": "permissions", "source": "/absolute/private/dashboard/permissions.json"},
    {"name": "approved-rules.json", "kind": "file", "source": "/absolute/private/rules/approved-rules.json"}
  ]
}
```

For retained JSONL files, use each original basename as `name`; metadata points
to that exact filename. Include administrator state and configuration needed to
retain the existing login. Never bootstrap a replacement administrator merely to
hide missing recovery state. No file sources are discovered automatically.

```bash
/tmp/bantis-recovery-venv/bin/python -m recovery export --plan /absolute/private/recovery/plan.json --destination /absolute/private/recovery/snapshot-01 --quiesced
sha256sum /absolute/private/recovery/snapshot-01/manifest.json
```

Retain the printed manifest digest through independent custody alongside the
checkpoint. The digest stored next to a writable bundle provides no independent
integrity guarantee. The manifest lists byte counts, checksums, schema/build
identifiers, per-asset capture times and elapsed export time; it omits source
paths and key bytes. SQLite's backup API includes committed WAL data, but all
writers must remain stopped to make the collection mutually consistent.
An interrupted export has no complete valid manifest; use a new destination.

Budgets: 1–64 assets, 64 MiB per file/database, 256 MiB total, 15 seconds per
SQLite backup/quick check, 10,000 archived record references. These conservative
limits are explicit failure conditions, not automatic pruning. Splitting a
collection does not establish a consistent multi-bundle snapshot. Larger state
requires a separately reviewed recovery procedure.

## Verify and restore into a new private directory

```bash
export TRUSTED_MANIFEST_SHA256=REPLACE_WITH_INDEPENDENTLY_RETAINED_SHA256
/tmp/bantis-recovery-venv/bin/python -m recovery verify --bundle /absolute/private/recovery/snapshot-01 --manifest-sha256 "$TRUSTED_MANIFEST_SHA256" --key-file /absolute/private/key-escrow/dashboard.key
/tmp/bantis-recovery-venv/bin/python -m recovery restore --bundle /absolute/private/recovery/snapshot-01 --manifest-sha256 "$TRUSTED_MANIFEST_SHA256" --key-file /absolute/private/key-escrow/dashboard.key --destination /absolute/private/recovery/drill-01
```

Restore verifies all selected assets before creating its destination. Controller
state goes into `drill-01/controller/reviews.sqlite3`; other files retain their
manifest names directly below `drill-01/`. All output directories/files use
0700/0600. Keys remain in escrow. The new controller stop is always
`execution-off` with model calls off, regardless of the original switch state.
`recovery-incomplete` blocks controller inspection/resume after an interrupted
copy. A completed `restore-report.json` lists checks and timing, with
`deployment_ready: false`. Existing destinations are never overwritten or merged.
Partial destinations must be inspected and discarded manually; retry into a new
name. The recovery tools never restore into a running service or start one.

Arrange copied files into the disposable deployment's expected private layout.
Put JSONL files under its configured `DETECTION_ARCHIVE_DIR`, preserving names.
For managed Compose use a new state directory and a separate Compose project;
never mount the operator deployment's data. Validate the original key against
all restored encrypted documents, schema compatibility and component-specific
journals. For Detection Engine, run its read-only schema check and page through
its retention audit against the restored files, as described in
[Storage lifecycle](storage-lifecycle.md). Reapply no migrations to the source.
Restore the original administrator identity/key before starting the dashboard.
Do not start producers, automatic response, model workers or external adapters
until evidence/configuration checks and explicit scope review are complete.

## Inspect and authenticate dry-run resumption

Point the controller CLI at the disposable restored directory. It requires an
existing private database; missing state cannot become a successful empty review.

```bash
export BANTIS_STATE_DIR=/absolute/private/recovery/drill-01/controller
export RESPONSE_DRY_RUN=true
/tmp/bantis-recovery-venv/bin/python response-controller/cli.py audit-verify --checkpoint /absolute/private/anchors/controller-boundary.json
/tmp/bantis-recovery-venv/bin/python response-controller/cli.py recovery-inspect --checkpoint /absolute/private/anchors/controller-boundary.json
```

Boundary verification checks the full chain and the saved hash **at its saved
sequence**. Legitimate later appends pass; missing history, sequence gaps and
changed boundary hashes fail. `--expected-head` remains an exact final-head check
for existing callers. A newer checkpoint than the snapshot will fail: reconcile
the missing interval and target effects; never replace the trusted checkpoint
with a weaker one to bypass that failure. Unanchored effects after the last
checkpoint can be missing from an old snapshot; the tool cannot discover them.

Inspection reports the stop, pending proposals, expiration flags, surviving
approval counts and uncertain execution-attempt sequences. Attempts without a
successful final outcome require manual target-state investigation, including
failures or interrupted verification. A successful recorded outcome is not a
fresh verification of the remote target. Attempt markers and rollback snapshots
remain immutable recovery evidence. Inspection is capped at 1,000 proposals and
10,000 audit rows; larger state fails closed for this resumption path.

Create a private review file after reading the inspection and checking targets:

```json
{
  "review_token": "COPY_FROM_CURRENT_INSPECTION",
  "reason": "Describe the actual checks completed",
  "invalidate_pending_approvals": true,
  "uncertain_attempts": {
    "42": "Record the observed target state and reconciliation evidence for attempt sequence 42"
  }
}
```

Use an empty object for `uncertain_attempts` only when inspection reports none.
Supply every reported sequence exactly once. This is an authenticated operator
attestation, not automatic proof of a remote effect. The token binds the reviewed
journal head, checkpoint, pending state and stop files; any relevant change
requires a new inspection and review. Approval expiration crossing the review
window can also require a refreshed inspection.

```bash
chmod 600 /absolute/private/recovery/review.json
export RESPONSE_APPROVER_SECRET_FILE=/absolute/private/key-escrow/approver-secret
/tmp/bantis-recovery-venv/bin/python response-controller/cli.py resume --checkpoint /absolute/private/anchors/controller-boundary.json --review /absolute/private/recovery/review.json
/tmp/bantis-recovery-venv/bin/python response-controller/cli.py status
/tmp/bantis-recovery-venv/bin/python response-controller/cli.py pending
```

The password prompt uses the existing separate operator secret and OS identity.
Resume locks review and stop writers, verifies the review again, deletes pending
approval rows and durably records the review **before** lowering the stop to
`auto-off`. Original approval events remain in the chain. Expired proposals stay
expired; attempted actions remain non-replayable. Model calls remain off. Live
configuration is refused; `RESPONSE_DRY_RUN=true` is required. Repeated/stale
resume requests fail. A crash before switch publication leaves execution off;
inspect and review again. No recovery command performs a target mutation.

The returned dry-run value describes the CLI configuration; it is not an OS
barrier against another process started with different environment variables.
Stop other controller processes before recovery. Future live operation remains
a separate deployment decision with fresh approvals and the existing gates.
There is no command here to restore automatic execution or restart model calls.
Do not manually delete stop files as a shortcut.

## Dashboard observation

Recovery commands remain host-local; there is no browser execution/resume button.
For an existing dashboard, configure `DASHBOARD_AUDIT_PATH` to the intended
controller `reviews.sqlite3` before starting it, then sign in using the existing
administrator account (or the token shown by token-only startup). Open **Audit
log** and inspect `recovery_reviewed`: its reason, revoked approval count and
reviewed attempt count are visible. Detailed target reconciliation and review
tokens stay in the private journal and are omitted from the browser projection.
This event proves the review transaction completed; use CLI `status` to confirm
the effective stop afterward. A failed switch write must not appear as an
unconditional successful recovery indicator. Do not point a normal deployment
at disposable drill state or run the dashboard while taking its state snapshot.

## Observed disposable drill and verification

Run:

```bash
/tmp/bantis-recovery-venv/bin/python -m recovery.drill
range/.venv/bin/python -m pytest tests/test_recovery_bundle.py -q
(cd response-controller && ..//tmp/bantis-recovery-venv/bin/python -m pytest tests/test_recovery.py -q)
```

A local run on Python 3.14.4 used a tiny synthetic controller database and one
in-memory stand-in effect. Observed backup: **0.015823 s**; file restore:
**0.000210 s**; restore plus review/replay check: **0.003117 s**; snapshot data age
at verification: **0.016322 s**. One effect existed before restore and still one
after a live replay attempt was refused. These are measured fixture timings,
not RTO/RPO promises for a real deployment. Reported snapshot age is elapsed time
since each asset's capture began, not an estimate of missing upstream events.

Regression fixtures cover corrupt/missing assets, changed trusted manifest,
wrong/missing/public keys, partial export/restore, missing archive references,
checkpoint mismatch/tail deletion, valid appends, expired proposals, surviving
approvals, crash markers, interrupted/repeated/stale resume, authentication and
missing databases. The current Detection Engine schema round trip also preserves
receipts, claims, candidate/position rows and evidence holds. Services and external actions are not exercised by this drill.

Whole-lab restoration, PostgreSQL, separately provisioned OS accounts, latest
checkpoint custody, administrator sign-in after installation, service restart
and real recovery objectives still require an operator drill. A controller
rollback is a fresh approved compensation for one effect, not a restore of the
lab or a reset of its execution history.