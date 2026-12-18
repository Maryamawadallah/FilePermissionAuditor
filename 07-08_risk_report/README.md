# Persons 7–8 — Risk Assessment & Report

## Person 7 — Risk scoring

- `src/risk.c` / `src/risk.h` — score 0–100, levels (`NONE` / `LOW` / `MEDIUM` /
  `HIGH`), dangerous-file counting, explanation factors and scan summaries.
- `src/ancestor_exposure.c` — `add_ancestor_exposure()`: walks each item's
  parent directories inside the scan root and emits `A010` for an exposed
  world-writable parent without the sticky bit.
- `src/audit.c` / `src/audit.h` — the integrated scan: walk a folder, read
  metadata and permissions, run detection, call ancestor directory exposure
  analysis, then score every entry.
- `src/audit_cli.c` — command-line front end for the integrated scan.
- `tests/test_risk.c` — scenarios, every permission mode, every rule mix and
  the summary totals.
- `tests/test_audit.sh` — end-to-end test of the audit CLI.
- `RISK_ASSESSMENT.md` — every scoring decision, weight and context adjustment.

## Person 8 — Report writer

- `src/report.c` / `src/report.h` — CSV and text report generation:
  - CSV: one row per stored entry, every field quoted, a formula-injection
    guard for names starting with `=`, `+`, `-` or `@`, and control characters
    written as `\xNN`.
  - Text: Scan Summary, findings by rule, then one section per file with its
    permissions, findings, fixes and score breakdown.
- `tests/test_report.c` — real scan → CSV + text read back; hostile file names;
  NULL / bad-path errors.

## Build and test

From the repository root:

```sh
make test-risk      # risk + report + end-to-end audit CLI
make test-report    # report writer only
make test-audit     # end-to-end audit CLI only
make audit          # build/audit
```

The CLI is `build/audit`:

```sh
./build/audit /some/folder --explain
./build/audit /some/folder --csv report.csv --report report.txt
```
