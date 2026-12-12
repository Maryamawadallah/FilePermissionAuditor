# Persons 7–8 — Risk Assessment & Report

## Person 7 — Risk scoring

- `src/risk.c` / `src/risk.h` — score 0–100, levels (`NONE` / `LOW` / `MEDIUM` /
  `HIGH`), dangerous-file counting, explanation factors and scan summaries.
- `src/audit.c` / `src/audit.h` — the integrated scan: walk a folder, read
  metadata and permissions, run detection, then score every entry.
- `src/audit_cli.c` — command-line front end for the integrated scan.
- `tests/test_risk.c` — scenarios, every permission mode, every rule mix and
  the summary totals.
- `tests/test_audit.sh` — end-to-end test of the audit CLI.
- `RISK_ASSESSMENT.md` — every scoring decision, weight and context adjustment.

## Person 8 — Report writer

The CSV and text report generator (`src/report.c`, `src/report.h`,
`tests/test_report.c`) is not part of this repository snapshot. The audit CLI
already calls `report_write_csv()` and `report_write_text()`, so the root
`Makefile` starts building the `audit` binary automatically once those files
are added.

## Build and test

From the repository root:

```sh
make test-risk
# once src/report.c exists:
make audit && sh 07-08_risk_report/tests/test_audit.sh ./build/audit
```
