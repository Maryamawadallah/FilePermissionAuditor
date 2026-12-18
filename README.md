# File Permission Auditor

A Linux security tool that scans a directory tree, inspects file permissions, and
rates every file and directory by risk (0–100). The core is written in C; a
Tkinter dashboard runs the compiled backend and shows the results.

```
directory walk → metadata → permissions → detection → risk score → CSV / text report → GUI
   P1 / P2         P3          P4          P5 / P6      P7            P8                P9 / P10
   └──────────────────────── C backend: build/audit ───────────────────────────┘   └ Python ┘
```

## Features

- Recursive directory traversal that never follows symbolic links.
- File-type classification: regular file, directory, symlink, broken symlink, FIFO, socket, block/char device.
- Metadata reader (`uid`, `gid`, `size`, `mode`) and symbolic permission parser (`rwsr-xr-x`, SUID, SGID, sticky).
- Detection rules:
  - **B001–B005** — world-writable files and directories, sticky-bit directories, SUID, SGID.
  - **A001–A008** — writable privileged files, SUID/SGID in unsafe locations, world-writable directories without the sticky bit, world-writable executables, exposed sensitive files, inverted permissions, writable account files, hidden SUID/SGID files.
  - **A010** — world-writable parent directory without the sticky bit, reported by Ancestor Directory Exposure Analysis.
- Risk engine: a score from 0 to 100, a level (`NONE` / `LOW` / `MEDIUM` / `HIGH`), and a full explanation of every score.
- Ancestor Directory Exposure Analysis (Version 7): checks each scanned item's parent directories up to the scan root and flags exposed ancestors as `A010`.
- CSV and text report generator that neutralises spreadsheet formulas and escapes control characters in file names.
- Integrated audit CLI (`07-08_risk_report/src/audit_cli.c`).
- Desktop dashboard (`09-10_gui/`) with KPI cards, charts, a sortable/filterable results table, per-file details and report export.

## Repository layout

| Folder | Contents | Owner |
|---|---|---|
| `01-02_scanner/` | directory traversal and file-system classification | Person 1 (Fatma Emad), Person 2 (Mariam Khaled) |
| `03-04_metadata_permissions/` | metadata reader and permission parser | Person 3 (Malak Mowafi), Person 4 (Somaia Essam) |
| `05-06_detection/` | basic and advanced detection rules | Person 5, Person 6 |
| `07-08_risk_report/` | risk scoring, integrated audit CLI, and CSV/text report | Person 7 (Maryam Awadallah), Person 8 |
| `09-10_gui/` | Tkinter + matplotlib dashboard and its backend | Persons 9–10 |
| `docs/` | architecture notes, test evidence and GUI screenshots | team |

Every module keeps its own `src/`, `tests/`, and `README.md`, so each person's work
is easy to find and review.

## Requirements

Linux / Kali / WSL2 (not native Windows — SUID bits and uid/gid do not exist there).
On WSL keep the project in the Linux filesystem (`~/FilePermissionAuditor`), not
`/mnt/c` (files there all look like `0777`, so everything would score HIGH).

```sh
sudo apt update && sudo apt install -y build-essential python3 python3-tk python3-matplotlib
```

Anaconda users (prompt starts with `(base)`): the apt packages are invisible to
Anaconda's `python3`, so install into Anaconda instead with `pip install matplotlib`.
See [`README_RUN.md`](README_RUN.md).

## Build and test

```sh
make            # build every module binary, the audit CLI and every test
make test-all   # run the full project test suite (Persons 1–10)
make clean
```

Useful individual targets:

| Target | What it checks |
|---|---|
| `make test` | P1–P8 unit tests, report test and scanner integration |
| `make test-scanner` | traversal + classifier integration (`01-02_scanner`) |
| `make test-file-system` | file types, symlinks, access errors |
| `make test-metadata` | metadata reader |
| `make test-permissions` | permission parsing, SUID/SGID/sticky |
| `make test-basic` | basic detection rules |
| `make test-detection` | all detection rules |
| `make test-risk` | scoring, explanation, report and end-to-end CLI |
| `make test-report` | CSV / text report writer |
| `make test-audit` | end-to-end audit CLI |
| `make test-gui` | GUI backend (runs the real `build/audit`) |

## Run it

```sh
make test-all      # must end with ALL PROJECT TESTS PASSED (Persons 1-10)
./run.sh           # build if needed, then open the GUI
```

Command line, without the GUI:

```sh
./build/audit /some/folder --explain
./build/audit /some/folder --csv report.csv --report report.txt
./build/scanner /some/folder
```

## Risk levels

`NONE` = 0 · `LOW` = 1–39 · `MEDIUM` = 40–69 · `HIGH` = 70–100.
“Dangerous” means MEDIUM + HIGH. A writable SUID/SGID file scores at least 85.

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — design and module contracts.
- [`07-08_risk_report/RISK_ASSESSMENT.md`](07-08_risk_report/RISK_ASSESSMENT.md) — every scoring decision and weight.
- [`TESTS.md`](TESTS.md) — what each test checks.
- [`README_RUN.md`](README_RUN.md) — step-by-step run guide.
- [`TEAM_COMMITS.md`](TEAM_COMMITS.md) — the commit plan for the team.
- `docs/screenshots/` — GUI screenshots; `docs/TEST_EVIDENCE.txt` — full test output.

## Known limitations

Heuristic scoring from mode bits and names; no ACLs or
capabilities; Linux/WSL2 only; the GUI needs `python3-tk` and `matplotlib`; the
progress bar is animated because the C scanner reports no percentage.

## License

MIT — see [LICENSE](LICENSE).
