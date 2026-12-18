# Tests — what each one checks

Run everything with one command from the repo root:

```sh
make test-all
```

It must end with `ALL PROJECT TESTS PASSED (Persons 1-10)`.
Each part can also be run on its own, so every person can test (and explain)
their own part:

| Command | Who | What it checks |
|---|---|---|
| `make test` | P1–P8 | The four C unit tests, detection tests, report test + scanner integration (below) |
| `make test-detection` | P5–P6 | `05-06_detection/tests/test_detection.c`: each rule fires on the right mode/path and clean files fire nothing |
| `make test-risk` | P7–P8 | 119 risk-scoring checks + 44 report checks + 67 end-to-end CLI checks |
| `make test-gui` | P9–P10 | `09-10_gui/test_backend.py`: 13 tests — the backend runs the real `build/audit` on a temp tree and checks counts, levels, details, CSV export, hostile file names and error cases |

## Persons 1–4 (`make test`)

- `01-02_scanner/tests/test_file_system.c` — traversal finds files/dirs/symlinks, types are
  classified right, and unreadable dirs are reported (22 checks as a normal user; as root
  20 run and the unreadable-directory checks are skipped because root can read everything).
- `03-04_metadata_permissions/tests/test_metadata.c` — metadata (uid, gid, size, mode, type) matches `stat`.
- `03-04_metadata_permissions/tests/test_permission_analyzer.c` — owner/group/others split and symbolic
  string for a normal mode (0755 → `rwxr-xr-x`).
- `03-04_metadata_permissions/tests/test_special_permissions.c` — SUID/SGID/sticky rendering, including
  capital S/T when the execute bit is off (4644 → `rwSr--r--`).
- `01-02_scanner/tests/run_scanner_test.sh` — integration: builds a small tree, runs
  `build/scanner` + `build/classify_paths`, checks every entry and the type summary.

## Persons 5–6 (`make test-detection` and `make test-basic`)

- `05-06_detection/tests/test_basic.c` — the B rules on their own.
- `05-06_detection/tests/test_detection.c` — the whole engine: each rule on the right
  mode/path (0666 → B001, 4755 in `/usr/bin` → B003, 4755 in `/tmp` → B003+A002,
  0644 `~/.ssh/id_rsa` → A005, writable system files → A007, hidden SUID → A008, …)
  and clean files (0644, 0600 key, symlink) fire nothing.

## Persons 7–8 (`make test-risk`)

- `07-08_risk_report/tests/test_risk.c` — 119 checks: 117 of the scoring algorithm
  alone (every rule weight including `A010`, context adjustments (root-owned, in `/tmp`,
  sensitive name), the writable-SUID floor of 85, the 100 cap, level boundaries and
  dangerous counting), all permission modes and every mix of the 14 rules.
- `07-08_risk_report/tests/test_report.c` — 44 checks: real scan → CSV + text report read
  back (header, rows, scores, summary numbers); hostile file names (leading `=`, quote,
  newline, escape) stay one safe CSV row; NULL/bad-path errors.
- `07-08_risk_report/tests/test_audit.sh` — 67 end-to-end checks of `build/audit` on a real
  tree: listing order, `--min`/`--top`/`--all`/`--explain`, ancestor directory exposure
  (`A010`) for an open parent, ignored for sticky/safe parents and outside the scan root,
  `--csv`/`--report` files, hostile names on screen, clean folder, `/proc` + `/sys`
  skipping and errors.

## Persons 9–10 (`make test-gui`)

- `09-10_gui/test_backend.py` — 13 tests: the backend runs the real `build/audit` on a
  temporary tree and checks counts, levels, details, CSV export, hostile names, cancel
  and error cases. No window is opened, so it works over SSH.

## Verified results (2026-12-18)

- P1–P4: all passed (22 file-system checks + analyzer + special-permissions + metadata + scanner integration)
- P5–P6: all detection cases passed, 0 failed
- P7–P8: 119 + 44 + 67 passed, 0 failed
- P9–P10: 13 GUI backend tests OK
- End-to-end demo: `run.sh` 0777 → 70 HIGH (B001+A004), `.ssh/id_rsa` 0644 →
  70 HIGH (A005), clean file not listed; CSV + text report written correctly.
