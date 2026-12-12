# Architecture

The project is a one-way pipeline. Each stage is a small, independently tested
module, and the next stage only sees the previous stage's data structures.

```
┌──────────────────┐   paths    ┌──────────────────┐   FileMetadata   ┌────────────────────┐
│ 01-02 scanner    │ ─────────► │ 03-04 metadata   │ ───────────────► │ 05-06 detection    │
│ traversal + type │            │ + permissions    │                  │ B rules + A rules  │
└──────────────────┘            └──────────────────┘                  └────────────────────┘
                                                                              │ Finding[]
                                                                              ▼
                                                                    ┌────────────────────┐
                                                                    │ 07-08 risk scoring │
                                                                    │ score 0-100        │
                                                                    └────────────────────┘
                                                                              │ AuditResult
                                                                              ▼
                                                          ┌──────────────────────────────┐
                                                          │ 07-08 report (CSV + text)    │
                                                          └──────────────────────────────┘
                                                                              │ files
                                                                              ▼
                                                          ┌──────────────────────────────┐
                                                          │ 09-10 GUI (Tkinter)          │
                                                          │ runs build/audit, reads CSV  │
                                                          └──────────────────────────────┘
```

## Module contracts

### `01-02_scanner`

- `get_file_type(path, &err)` — `FileType` for one path; never follows symlinks.
- `get_file_type_stat(path, &st, &err)` — the same, and returns the `lstat` data.
- `file_type_name(type)` — printable name.
- `scanner.c` — recursive traversal CLI.
- `classify_paths.c` — reads scanner output and prints a type summary.

### `03-04_metadata_permissions`

- `read_file_metadata(path, &metadata, &err)` — `uid`, `gid`, `size`, `mode`, `type`.
- `analyze_permissions(mode, &info)` — symbolic permissions plus SUID/SGID/sticky.

### `05-06_detection`

- `run_detection(&record)` — fills `record.findings[]` from `record.path`,
  `record.type` and `record.mode`.
- `detect_basic()` — B001–B005.
- `detect_advanced()` — A001–A008.
- Every `Finding` carries a rule id, title, reason and recommendation.

### `07-08_risk_report`

- `risk_evaluate()` / `risk_assess()` — score 0–100, level, and explanation.
- `audit_scan()` — walks a directory and runs metadata → permissions → detection
  → risk for every entry.
- `audit_sort_by_risk()` / `audit_entry_explain()` — ordering and the score breakdown.
- `report_write_csv()` / `report_write_text()` — one row per stored entry and a
  human-readable report with “why / how to fix” and the score reasons.
- `audit_cli.c` — the command-line front end (`build/audit`).

### `09-10_gui`

- `app.py` — the window: header, directory picker, Start Scan / Cancel, KPI cards,
  charts, sortable/filterable results table and the per-file details panel.
- `backend.py` — runs `build/audit <folder> --all --csv X --report Y` as a
  separate process and reads the two files. It never scans anything itself.
- `test_backend.py` — tests the backend layer without opening a window.

## Why this design

- The C code is not rewritten for the GUI: the dashboard starts the same
  `build/audit` binary you would run in a terminal.
- The GUI and the scanner can be tested separately; the scan runs in a worker
  thread, so the window never freezes, and the worker talks to the window only
  through a queue (Tkinter is not thread-safe).
- Tkinter ships with Python, works offline, and matplotlib draws the charts in
  the same window.
- File names with control characters are escaped by the C program; the CSV
  neutralises spreadsheet formulas (`=`, `+`, `-`, `@`); the GUI runs
  `build/audit` with an argument list (no shell).

## Conventions

- Sources in `<module>/src`, tests in `<module>/tests`.
- Public headers include what they use; build include paths are set once in the
  root `Makefile`.
- Tests are standalone binaries that return non-zero on failure.
- `build/` is ignored by Git and is created by `make`.
