# File Permission Auditor

A Linux security tool that scans a directory tree, inspects file permissions, and rates every file and directory by risk (0–100). The core is written in C and focuses on the permission problems that matter most: world-writable files, SUID/SGID binaries, exposed secrets, unsafe locations, and more.

```
directory walk  →  metadata  →  permissions  →  detection  →  risk score
    P1 / P2          P3            P4            P5 / P6        P7
```

## Features

- Recursive directory traversal that never follows symbolic links.
- File-type classification: regular file, directory, symlink, broken symlink, FIFO, socket, block/char device.
- Metadata reader (`uid`, `gid`, `size`, `mode`) and symbolic permission parser (`rwsr-xr-x`, SUID, SGID, sticky).
- Detection rules:
  - **B001–B005** — world-writable files and directories, sticky-bit directories, SUID, SGID.
  - **A001–A008** — writable privileged files, SUID/SGID in unsafe locations, world-writable directories without the sticky bit, world-writable executables, exposed sensitive files, inverted permissions, writable account files, hidden SUID/SGID files.
- Risk engine: a score from 0 to 100, a level (`NONE` / `LOW` / `MEDIUM` / `HIGH`), and a full explanation of every score.
- Integrated audit CLI (`07-08_risk_report/src/audit_cli.c`) built on top of all the modules.

## Repository layout

| Folder | Contents | Owner |
|---|---|---|
| `01-02_scanner/` | directory traversal and file-system classification | Person 1 (Fatma Emad), Person 2 (Mariam Khaled) |
| `03-04_metadata_permissions/` | metadata reader and permission parser | Person 3 (Malak Mowafi), Person 4 (Somaia Essam) |
| `05-06_detection/` | basic and advanced detection rules | Person 5, Person 6 |
| `07-08_risk_report/` | risk scoring, integrated audit CLI, and the scoring documentation | Person 7 (Maryam Awadallah) |

Every module keeps its own `src/`, `tests/`, and `README.md`, so each person's work is easy to find and review.

## Build and test

Requires `gcc` and `make` on Linux/WSL. The project uses POSIX `stat`, `uid`/`gid`, and the SUID/SGID bits, which do not exist on native Windows.

```sh
make          # build every module binary and test
make test     # run every module test
make clean
```

Useful individual targets:

| Target | What it checks |
|---|---|
| `make test-scanner` | traversal + classifier integration (`01-02_scanner`) |
| `make test-file-system` | file types, symlinks, access errors |
| `make test-metadata` | metadata reader |
| `make test-permissions` | permission parsing, SUID/SGID/sticky |
| `make test-detection` | all detection rules |
| `make test-risk` | scoring, explanation, and summaries |

## Scope

This repository contains the C core (Persons 1–7). The CSV/text report writer (Person 8) and the Python Tkinter dashboard (Persons 9–10) are separate layers and are not part of this snapshot. `audit_cli.c` is kept as the integration entry point those layers build on; the root `Makefile` builds it automatically once `07-08_risk_report/src/report.c` is added.

## License

MIT — see [LICENSE](LICENSE).
