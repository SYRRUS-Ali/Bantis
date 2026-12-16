# Storage query measurements

The benchmark uses synthetic disposable SQLite databases, Python 3.14.4 on
Linux x86_64 (glibc 2.43), and three fresh ORM sessions per measurement. Each
case contains the stated historical HTTP event count plus 128 unmatched,
independent candidates. Both strategies run on the same seeded database and
host. The legacy strategy loads all incident/claim history and every event;
the bounded strategy reads persistent candidate IDs and up to 50 event payloads
per query. Pure correlation is checked to produce no incidents in both cases.

Candidate timings cover selection/materialization, excluding one-time migration
and pure rule execution. Heap figures are Python `tracemalloc` peaks, not total
process RSS, SQLite cache memory or filesystem cache. These numbers are workload
measurements, not a universal latency guarantee.

| Historical HTTP events | Legacy median | Candidate median | Legacy heap peak | Candidate heap peak |
| --- | --- | --- | --- | --- |
| 1,000 | 26.098 ms | 7.508 ms | 2,178,005 bytes | 290,349 bytes |
| 20,000 | 481.474 ms | 7.426 ms | 41,783,577 bytes | 285,076 bytes |

The legacy reader issued three broad SQL statements; the bounded reader issued
four narrow statements for 128 candidates. Statement count increases slightly
while historical event materialization disappears. The candidate reader returns
128 ORM events in either case; it does not load historical incidents or HTTP
payloads on a steady-state pass. A separate regression asserts this boundary.

| Historical events | First archive page (100 events) | Serialized page | Export/commit 100 ordinary events |
| --- | --- | --- | --- |
| 1,000 | 6.799 ms | 27,597 bytes | 12.616 ms |
| 20,000 | 18.527 ms | 27,603 bytes | 10.203 ms |

Archive page timings include the snapshot count and JSON model construction.
Export timings include private file writing, filesystem sync and SQLite commit.
They use a synthetic clock advanced by one day for eligibility; no operator
records are read, archived or migrated. Files are removed with each temporary
database after the measurement.

Acceptance budgets chosen from these baseline cases are 50 ms median candidate
selection and four MiB traced candidate heap, plus 100 ms for the 100-event page
and 100-event export. The script reports `budget_passed` and exits unsuccessfully
when those workload budgets are exceeded. CI does not impose wall-clock timing
assertions on shared hosted runners.

```bash
range/.venv/bin/python detection-engine/scripts/benchmark_storage.py
range/.venv/bin/python detection-engine/scripts/benchmark_storage.py --sizes 1000 20000
```

The runtime independently enforces row and payload budgets. A dense unresolved
candidate set can still require expensive pure composite matching, and exceeding
the runtime budgets reports degraded scheduling without partial claims. Migration
cost is proportional to previous history once. Archive counts and legacy offset
incident listing still perform database counting; they are not claimed to be
constant-time operations. Review representative payload sizes and storage hardware
before raising operational limits.