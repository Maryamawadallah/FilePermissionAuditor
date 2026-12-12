# File Permission Auditor — Run Guide

## Folder layout

```
FilePermissionAuditor/
├── 01-02_scanner/                 Person 1-2   directory traversal + scanner CLI   (C)
├── 03-04_metadata_permissions/    Person 3-4   metadata (stat) + permissions       (C)
├── 05-06_detection/               Person 5-6   security detection rules            (C)
├── 07-08_risk_report/             Person 7-8   risk score, CSV + text report       (C)
├── 09-10_gui/                     Person 9-10  dashboard GUI                       (Python)
│   ├── app.py                     the window (Tkinter + matplotlib)
│   ├── backend.py                 runs build/audit and reads its CSV/report
│   └── test_backend.py            tests for backend.py
├── run.sh                         builds if needed, then opens the GUI
└── docs/ARCHITECTURE.md           short explanation of the design
```

## 1. Requirements (Kali / Ubuntu / WSL2 — not native Windows)

```sh
sudo apt update && sudo apt install -y build-essential python3 python3-tk python3-matplotlib
```

**Anaconda users** (prompt starts with `(base)`): the apt packages above are
invisible to Anaconda's `python3`, so `./run.sh` fails with
`ModuleNotFoundError: No module named 'matplotlib'`. Install into Anaconda instead:

```sh
pip install matplotlib
./run.sh
```

(tkinter ships with Anaconda; if you instead get `No module named '_tkinter'`,
run `conda install tk`.)

On WSL keep the project in the Linux filesystem (`~/FilePermissionAuditor`), not
`/mnt/c` (files there all look like `0777`, so everything would be HIGH).

## 2. Build and test the C backend

```sh
cd FilePermissionAuditor
make test-all          # must end with "ALL PROJECT TESTS PASSED (Persons 1-10)"
```

## 3. Run the GUI

```sh
cd FilePermissionAuditor
./run.sh                   # or: python3 09-10_gui/app.py
```

1. Press **Browse…** (or type a folder) and press **Start Scan**.
2. **Dashboard** tab: KPI cards + 3 charts. **Results** tab: table, filter, search;
   click a row for its details. Click a column heading to sort.
3. **Export Report (CSV)** saves the full CSV; **Text report** saves the detailed report.

## 4. Test the GUI backend layer

```sh
cd FilePermissionAuditor
make test-gui          # or: python3 09-10_gui/test_backend.py
```

## Notes

- The scan progress bar is animated (not a percentage): the C scanner prints
  nothing until it finishes.
- The Results table shows at most 5,000 rows; the exported CSV always has all of them.
- "Total scanned" counts every entry (files, folders, symlinks) the scanner saw.
- `/proc` and `/sys` are skipped unless you tick "include /proc, /sys".
