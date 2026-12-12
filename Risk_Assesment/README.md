# Persons 7-8 — Risk Assessment & Report

- **Person 7:** `src/risk.c/.h` — risk scoring 0-100, levels, dangerous
  counting; `src/audit.c/.h` + `src/audit_cli.c` — integrated scan CLI.
  Tests: `tests/test_risk.c` (111), `tests/test_audit.sh` (58).
- **Person 8:** `src/report.c/.h` — CSV + text report generator.
  Test: `tests/test_report.c` (44).

Scoring rules: `RISK_ASSESSMENT.md`. Run from repo root: `make test-risk`
