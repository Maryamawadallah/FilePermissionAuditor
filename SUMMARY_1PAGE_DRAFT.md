# File Permission Auditor — One-Page Summary (DRAFT)

<!-- DRAFT only: the instructor will say exactly what goes in the summary.
     Fill in names/IDs, then adjust the sections to his instructions.
     Keep it to one printed page. -->

**Course:** __________  **Team:** __________  **GitHub:** __________

| Person | Name | ID | Part |
|---|---|---|---|
| 1-2 | | | Directory scanner |
| 3-4 | | | Metadata + permission analysis |
| 5-6 | | | Detection rules |
| 7-8 | | | Risk assessment + report |
| 9-10 | | | GUI dashboard |

**Objective.** Scan a directory tree on Linux and find insecure file
permissions — world-writable files, SUID/SGID bits, exposed sensitive files
(keys, `.env`, shadow) — then score, classify, and report them.

**How it works.** A C backend does all the work: it walks the tree (P1-2),
reads metadata with `stat` (P3), analyzes permission bits including
SUID/SGID/sticky (P4), applies 13 detection rules B001-B005/A001-A008 (P5-6),
scores each file 0-100 with context adjustments — root-owned, in /tmp,
sensitive name, writable-SUID floor 85 (P7) — adds Ancestor Directory Exposure
Analysis (world-writable parent without the sticky bit → A010), and writes a
CSV + text report with findings and fixes (P8). The Python GUI (Tkinter + matplotlib, P9-10)
runs the C program and shows a dashboard, a sortable/filterable results
table, per-file details, and report export.

**Risk levels.** NONE 0 · LOW 1-39 · MEDIUM 40-69 · HIGH 70-100.
Dangerous = MEDIUM + HIGH.

**Tests.** Every part has tests, all run with `make test-all`:
scanner/metadata/permissions unit + integration tests (P1-4); all detection
rule cases (P5-6); 119 scoring + 44 report + 67 end-to-end CLI checks (P7-8);
13 GUI backend tests (P9-10). All pass; the C tests also pass under
AddressSanitizer. Example: a 0777 script scores 70 HIGH (B001+A004), a
world-readable `.ssh/id_rsa` scores 70 HIGH (A005), clean files are not listed.

**Run it.** `make test-all` then `./run.sh` (Linux/Kali/WSL2).

**Limits.** Heuristic scoring from mode bits and names, not file contents;
no ACLs/capabilities; Linux only.
