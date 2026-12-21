# Engagements and local target scope

The Engagements workspace records ownership, authorization, a UTC window, catalog
scenarios and target identities before an authorized local lab exercise. Saving
scope does not start an exercise, scan a host, resolve DNS or contact a target.
Scope registration does not launch work. A separate opt-in
[no-op exercise dispatcher](exercises.md) supplies explicit run controls.

## Enable and sign in

From the repository root:

```bash
cd /home/ali/ROOT/01_Projects/DevSecOps/Bantis
python3 -m venv dashboard/.venv
dashboard/.venv/bin/python -m pip install -r dashboard/requirements.txt
export DASHBOARD_STATE_DIR="${DASHBOARD_STATE_DIR:-$HOME/.local/state/bantis-dashboard}"
export DASHBOARD_ORIGIN=http://127.0.0.1:8200
export DASHBOARD_ENGAGEMENT_EDIT_ENABLED=true
export DASHBOARD_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
printf 'Bootstrap token: %s\n' "$DASHBOARD_TOKEN"
dashboard/.venv/bin/python -m uvicorn bantis_dashboard.main:create_app --factory --app-dir dashboard --host 127.0.0.1 --port 8200 --workers 1
```

Keep the original `DASHBOARD_STATE_DIR` and encryption key for an existing
installation. Sign in with its existing administrator account. For a new private
state directory, use the printed bootstrap token to create the administrator,
then sign in with that account. The bootstrap token cannot sign in after
administrator mode is enabled. A token-only dashboard without a state directory
can inspect the capability response but has no engagement persistence.

Scope editing is disabled by default. `DASHBOARD_ENGAGEMENT_EDIT_ENABLED=true`
is a narrow host-controlled permission to create/edit/delete scope records for
the existing authenticated trusted operator. It does not grant response approval,
service execution, automatic execution or exercise launch. Restart with the flag
unset or `false` for view-only access. View-only users retain authenticated
access to the list, detail, targets and safe export. This is the existing
single-operator model, not a new multi-user role system.

These commands start the dashboard, not its backends. Engagement scope works
without Detection Engine. To browse incidents, separately start the existing
managed backend through Setup → Services with the normal orchestration
configuration described in the [dashboard guide](../dashboard/README.md).
Starting services does not run a scenario.

## Inspect a concrete local example

1. Open `/engagements` or select **Engagements** in the sidebar.
2. Choose **New engagement**. Use a descriptive lab name, owner, authorizer,
   private authorization reference, UTC start/end window and cleanup requirements.
   Do not enter credentials or paste signed authorization documents.
3. For a disposable example, select only `noop`, a short window covering the
   present time, 300 seconds, 100 requests, concurrency 1, memory 128 MiB and
   evidence retention 90 days. Confirm authorization only for a lab you control.
4. Save as Draft while preparing scope. To record an active approved window,
   select Active and explicitly confirm authorization. An active label alone
   does not make an expired/future window valid or start a process.
5. Register **Local Range**, URL `http://127.0.0.1:8080/`, pin `127.0.0.1`.
   Registration succeeds without a server on that port. A future exercise would
   require an explicitly authorized isolated Range there.
6. Inspect the stable `eng_...` and `tgt_...` IDs and increasing scope revision.
   Edit a target, refresh, and load **Safe scope export**. Owner, authorizer,
   confirmation and authorization reference fields are omitted from that export.

Targets are managed within `/engagements/{engagement_id}`. There is no separate
scan or execution action. The editor retains a rejected form after a conflict;
choose **Refresh scope** and review the latest state before retrying. Refresh
replaces unsaved edits. Failed reads explicitly warn that displayed data may be
stale. Logout clears authorization fields and scope content from the page.

## Record and storage contracts

Private state lives in `$DASHBOARD_STATE_DIR/engagements.sqlite3`, mode 0600 under
the existing private directory. SQLite schema version 1 uses a separate database;
existing administrator, incident and controller databases are not migrated.
Unknown versions, missing runtime files, malformed state and unsafe permissions
fail rather than silently creating empty records. Include this database in the
private [recovery inventory](recovery-runbook.md); do not publish it.

An engagement has stable identity, created/updated UTC timestamps and revision,
name, Draft/Active/Closed status, owner and authorization metadata, approved UTC
window, allowed catalog IDs, execution/resource limits, cleanup requirements and
evidence-retention days. Windows must be positive and no longer than 31 days.
Maximum accepted limits are 900 seconds, 500 requests, concurrency 4, 512 MiB
memory and 3650 retention days. These are recorded constraints; no runner enforces
resource use and no retention job deletes engagement evidence yet.

All scope/target writes run in a SQLite write transaction. Updates and deletes
must supply the last observed **engagement revision**, including target edits.
Any change increments that revision. Competing requests using one revision
cannot both overwrite scope. Duplicate normalized target identities within one
engagement return 409. Identity reuse in a different engagement is allowed, but
its target IDs remain distinct and cannot be substituted across engagements.
Closed engagements reject target edits; changing status requires an explicit
revisioned engagement update.

Deletion is a tombstone: records and IDs remain in private storage, disappear
from normal reads and cannot be reused. It is not evidence deletion or secure
erasure. The private `scope_changes` table records revision, operation, time and
authenticated dashboard operator origin; it is not a signed authorization log or
an independent record of the operator's civil identity. Authorization confirmation
is the trusted operator's attestation, not automatic verification of a document.
The database retains at most 500 engagements and 32 targets per engagement,
including tombstones, with a 64 MiB storage check. Lists return at most 100 rows
per page (50 by default). Export and review private state before those limits;
the application does not purge it automatically.

## Target normalization and central scope checks

Targets have an exact HTTP(S) scheme, normalized hostname or IP, explicit port,
path prefix and explicit address pins. Default ports become 80/443; hostnames
are lowercased, trailing host dots removed, loopback IPv6 normalized, and trailing
path slashes normalized. `/lab` allows `/lab/step`, not `/laboratory`. Hostname,
address, port and path constraints remain distinct.

The current policy supports only loopback destination pins (`127.0.0.0/8`, `::1`,
including normalized IPv4-mapped loopback). DNS hostnames may be recorded, but a
future adapter must resolve and connect only to the approved pins. Private LAN,
Docker bridge, wildcard/CIDR, unspecified, link-local and public destination IPs
are unsupported. URLs reject credentials, query strings, fragments, whitespace,
backslashes, percent-encoded paths, ambiguous numeric hosts and dot segments.
Use an exact plain ASCII lab identity; this is not a general URL proxy.

`scope.validate_destination` is a pure shared validator. It checks matching
engagement/target ownership, active confirmed time window, allowed scenario,
observed addresses against pins, exact origin and each redirect path. Redirects
cannot switch host, port or scheme or leave the approved prefix. The preview
accepts caller-supplied observations and returns `execution_authorized: false`;
it is not an authenticated DNS attestation or a connection guard.

Any future execution adapter must resolve immediately before use, reject mixed
or changed destinations, pin the actual connected peer (including every redirect),
check time/resource limits and stop state between steps, and require separate
run permission, `BANTIS_ENV=range-local` and existing scenario safety checks. Never
assume a preview makes a later unconstrained HTTP request safe. Existing attack-sim
CLI behavior is unchanged and does not consume this workspace's scope records.

## Authenticated API

Every route below requires an existing dashboard session. All POST/PUT/DELETE
requests also require the exact dashboard `Origin`. Scope mutations additionally
require the host edit permission. Validation errors return 422 without echoing
private input; stale revisions and duplicate identities return 409; foreign,
deleted or missing IDs return 404. Missing storage returns 503. Separate no-op run routes require their own host capability; see
[controlled exercises](exercises.md).

| Method | Route | Contract |
|---|---|---|
| GET | `/api/engagements/capabilities` | Configured/edit flags, catalog IDs, loopback policy, launch=false |
| GET | `/api/engagements?limit=50&offset=0` | Bounded list without private authorization metadata |
| POST | `/api/engagements` | Full engagement fields; generates stable ID and revision 1 |
| GET | `/api/engagements/{id}` | Private authenticated scope detail and target records |
| PUT | `/api/engagements/{id}` | Full fields plus current `revision` |
| DELETE | `/api/engagements/{id}?revision=N` | Revisioned tombstone |
| GET | `/api/engagements/{id}/export` | Scope projection without owner/authorization metadata |
| POST | `/api/engagements/{id}/targets` | Target fields plus current engagement `revision` |
| GET | `/api/engagements/{id}/targets/{target_id}` | Target with explicit owning engagement ID |
| PUT | `/api/engagements/{id}/targets/{target_id}` | Target fields plus current engagement `revision` |
| DELETE | `/api/engagements/{id}/targets/{target_id}?revision=N` | Target tombstone and incremented engagement revision |
| POST | `/api/engagements/{id}/scope-check` | Pure observation preview; cannot authorize execution |

Target request example, using the current engagement revision:

```json
{"revision": 1, "name": "Local Range", "url": "http://127.0.0.1:8080/", "addresses": ["127.0.0.1"]}
```

Preview example, replacing the target ID with one returned by registration:

```json
{
  "target_id": "tgt_REPLACE_WITH_RETURNED_ID",
  "scenario_id": "noop",
  "url": "http://127.0.0.1:8080/health",
  "resolved_addresses": ["127.0.0.1"],
  "redirects": []
}
```

The retained IDs form the ownership boundary for future run, evidence, finding
and retest records. `EngagementStore.reference` validates both IDs in one read
snapshot; future writers must store both explicitly and bind their accepted
scope revision. Existing incidents are left unchanged and accessible through
**Incidents** as unassigned evidence. No historical record is silently assigned
to a newly created engagement; there is no automatic matching by hostname.

Safe exports still contain operator-entered names, target URLs and cleanup text.
Review those fields before sharing and never place secrets in them. Private
state and authorization material must remain outside source control.

## Verification

```bash
(cd dashboard && ../range/.venv/bin/python -m pytest tests/test_engagements.py -q)
(cd dashboard && ../range/.venv/bin/python -m pytest tests -q)
python3 dashboard/scripts/browser_smoke.py --python "$PWD/range/.venv/bin/python" --admin-setup
python3 dashboard/scripts/browser_smoke.py --python "$PWD/range/.venv/bin/python"
node --check dashboard/bantis_dashboard/static/engagements.js
node --check dashboard/bantis_dashboard/static/app.js
```

The browser runner needs its existing Playwright/Chromium environment. It uses
private disposable state and fixture transports, never real provider requests
or target scans. Coverage includes create/detail/edit, normalized target records,
concurrent scope conflict, safe export, stale reads, keyboard editing, logout
cleanup, desktop/tablet/mobile and reduced motion. Backend fixtures cover
session/origin/edit authorization, scope expiry, redirect and address escape,
cross-engagement IDs, persistence, unknown/missing storage and unchanged old
incident access. Scenario catalog IDs are checked against the registered source.
Full deployment recovery and any future exercise execution require separate
operator verification.