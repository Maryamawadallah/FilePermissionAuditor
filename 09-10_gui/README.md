# Persons 9–10 — GUI (Task 5)

- **Person 9 (Main GUI):** `app.py` — dashboard design, directory picker,
  Start Scan, progress indicator, scan status. Started by `../run.sh`.
- **Person 10 (Results GUI):** `backend.py` — runs the compiled C program
  (`../build/audit`) and turns its CSV/report into the results data: permissions,
  security findings, risk levels, export report, file details.
  Test: `test_backend.py` (13 tests).

## Run and test

From the repo root:

```sh
make test-gui      # 13 backend tests, no window opened
./run.sh           # build if needed, then open the dashboard
```
