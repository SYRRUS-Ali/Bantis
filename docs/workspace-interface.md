# Red Team workspace

The dashboard retains its existing incident, audit, setup and timeline routes.
The workspace adds `/targets`, `/exercises`, `/findings` and `/evidence`.
Navigation is read-only and never launches an exercise or sends a target request.

## Engagement context

Sign in, open an engagement and review its scope. The context bar shows its name,
status, revision, registered target count and observation time, together with the
local-lab environment and scope-review mode. Refresh context to obtain current
values. Selection stores only the engagement ID in session storage so navigation
can preserve it. Logout clears selection and rendered context; authorization
material is never stored in browser storage. Scope updates are observed on an
explicit context refresh, rather than silently claiming the old display is fresh.

Targets displays the selected engagement's actual target identities and address
pins. Its cards show recorded target count, scope revision and whether the current
time lies within the approved window. Being within a window is not an execution
grant: status, authorization and other execution guards still apply.

Exercises / Attack Path supports an explicitly enabled no-op dispatcher; see
[controlled exercises](exercises.md). Live observation and archive replay use retained run steps. Other scenario adapters remain unavailable.
[Findings and retests](findings.md) attach operator decisions to the selected exercise evidence. No fabricated run counter or simulated terminal output is displayed; no-op
Start controls appear only with the explicit host capability. Evidence links
to environment-wide incidents and retained events, explicitly unassigned to an
engagement. Controller audit remains reachable from the selected context.

## Visual and accessibility contracts

Neutral surfaces, a graphite navigation shell and restrained crimson accents
provide a common visual language. Existing severity, error and verification text
remains visible; status is not conveyed by color alone. Cards and panels share
spacing, borders and typography. A short panel entrance transition affects only
presentation, never execution state. Reduced-motion preferences disable motion.

The workspace uses the existing HTML/CSS/JavaScript stack without dependencies.
The context module has request-generation guards: obsolete responses and responses
after logout cannot restore private content. Failed reads label context unavailable
or stale and expose a working Refresh context action. Existing timeline timestamp,
source Code/M8 and dialog behavior remains in its existing modules.

## Running and inspecting

Use the [engagement startup and sign-in instructions](engagements.md#enable-and-sign-in).
Keep the existing private state directory and key. No backend is required to read
recorded scope; incident and archive views require their normal backend services.
Starting the dashboard alone does not start those backends.

Open an authorized local engagement, then navigate to Targets and the other new
views. Check context refresh, target pins, observation timestamps, unsupported
states, keyboard focus, narrow layouts and logout. Empty installations show no
selected scope instead of injecting example records. Token-only installations
without private engagement storage report that configuration requirement.

```bash
node --check dashboard/bantis_dashboard/static/workbench.js
python3 dashboard/scripts/browser_smoke.py --python "$PWD/range/.venv/bin/python" --admin-setup --screenshots /tmp/bantis-workspace-screenshots
(cd dashboard && ../range/.venv/bin/python -m pytest tests -q)
```

Browser checks use disposable fixture services; they do not execute a new attack.
The runner covers existing evidence and timeline flows as well as workspace views
at 1440, 768, 390 and 320 pixels. Screenshots belong outside source control.