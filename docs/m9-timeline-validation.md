# Incident Timeline Validation

## Scope and provenance

The available archive was tested without regenerating incidents, rewriting their
timestamps or replaying events into the live Detection Engine.
Naive stored timestamps follow the existing M3 SQLite convention of UTC;
their source strings are left unchanged.

| Source | Provenance | Records checked |
| --- | --- | --- |
| `ai-copilot/eval/sprint3_incidents.json` | Retained M3 lab export. Its generator, `tests/export_sprint3_incidents.py`, mocks external tools and explicitly posts a synthetic registry event. These are historical correlation records, not an operational attack archive. | 3 incidents, 5 evidence events; composite dependency/secret, same-source burst and untrusted registry patterns. |
| `detection-engine/detection.db` | Existing local database, opened through SQLite `mode=ro` and a read transaction. Its event source/logger identify dashboard smoke-test data. A projected temporary JSON snapshot was used for browser replay. | 1 incident, 1 evidence event. |
| `detection-engine/detection_engine.db` | Existing local database inspected read-only. | Empty; no timeline validation claim. |

The retained JSON export's SHA-256 before and after validation was:

```text
b958482fc8a33f2c00577b1ef2d7dc55b109d9153745fe71d1c56a01462d1d99
```

No separate operational incident archive was found in the inspected project
artifacts. Its filesystem path or local API/export is still needed to extend
this result to operational incidents. The lab and smoke-test records must not
be described as that operational validation.

## Reproduced fix

The incident timeline used a general display formatter that removed fractional
seconds. In the retained composite incident, distinct source times
`2026-10-15T13:42:54.749373` and `2026-10-15T13:42:54.804628` both appeared as
`2026-10-15 13:42:54 UTC`. Event ordering was correct, but the displayed times
hid their separation.

The browser regression failed before the fix, expecting
`2026-10-15 13:42:54.749373 UTC` and observing the second-only value instead.
Both the detailed evidence timeline and walkthrough Events → Evidence now use
a shared formatter that retains the API timestamp's fractional precision while
normalizing the displayed clock to UTC. It preserves microseconds instead of
limiting the display to JavaScript Date's millisecond precision. Timestamps
without a fraction retain their existing display.

Timeline entries now have an explicitly labelled container and event-ID
attributes so checks can verify identity and order without counting unrelated
CSF mapping cards.

Archive replay also reproduced a close/reopen race. A queued Close event could
invalidate the next incident's request, leaving its timeline at "Loading
incident and evidence…". A deterministic close-and-immediate-reopen check failed
before the fix. The Close handler now ignores an older event when the dialog is
already open again, while a real close still cancels requests and clears state.

The new delayed-response test harness also needed correction: awaiting its
deliberately deferred request stalled the check, and a string-evaluation wait
was blocked by CSP. The final case starts that request without awaiting it and
waits for an observable test marker. The application's CSP was not relaxed.

## Checks

- All three retained records passed the dashboard detail/evidence and aggregation
  APIs. Expected correlated IDs were complete and unique; returned event IDs,
  order and timestamp instants matched the retained source.
- The browser replayed all three incidents and five events through a disposable
  upstream HTTP service and the real dashboard. Both timeline views retained
  source precision; layouts were checked at 1440, 390 and 320 pixels.
- A separate browser run passed with the projected snapshot of the existing
  local smoke-test database: one incident and one event. It did not write to the
  original database or contact production services.
- Raw messages/tool output were excluded from projected evidence. Historic
  evidence remained available even when its IDs were outside the bounded live
  feed window.
- The fifteen archive API cases comprise three unchanged-record replays and
  twelve explicitly modified cases: reversed transport ordering, equivalent
  timezone offsets/equal-time ID tie breaks, missing/empty evidence and malformed
  timestamps. The modified cases are synthetic regressions, not additional
  historical observations.
- The targeted API run completed with **94 passing tests**, including existing
  dashboard and aggregation regressions. Browser checks also cover UTC offset
  formatting, missing/invalid timestamp fallback and late evidence arriving
  after selection of a different archived incident.

The browser fixture intentionally disables Copilot during archive replay rather
than fabricating historical analysis for these IDs. No claim is made about
historical response execution, audit outcomes or AI analysis from this archive.

## Reproduce

Run from the repository root with the existing test/browser dependencies:

```bash
range/.venv/bin/python -m pytest dashboard/tests/test_archived_timelines.py dashboard/tests/test_walkthrough.py dashboard/tests/test_dashboard.py -q
python3 dashboard/scripts/browser_smoke.py --python "$PWD/range/.venv/bin/python" --incident-archive "$PWD/ai-copilot/eval/sprint3_incidents.json" --screenshots /tmp/bantis-archive-timeline
python3 dashboard/scripts/browser_smoke.py --python "$PWD/range/.venv/bin/python" --admin-setup --incident-archive "$PWD/ai-copilot/eval/sprint3_incidents.json"
node --check dashboard/bantis_dashboard/static/app.js
node --check dashboard/bantis_dashboard/static/walkthrough.js
```

The browser command defaults to the retained Sprint 3 export. To validate
another archive, pass `--incident-archive /absolute/path/archive.json` in the
same incident/evidence format:

```json
{"incidents": [{"incident": {}, "events": []}]}
```

The empty objects above illustrate the envelope only; each incident and event
must contain its normal API fields. Supply stored records, not reconstructed
summaries. The command reads the export and serves it only inside its disposable
test environment. Do not rerun the archive generator to replace historical data.