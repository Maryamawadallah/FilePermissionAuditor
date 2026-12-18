# Risk Assessment — Task 4, Persons 7 and 8

One reference for every decision in this module. Code: `src/risk.c` (the
scoring, Person 7), `src/audit.c` (the scan that connects Persons 1–7),
`src/audit_cli.c` (a command-line front end), `src/report.c` (the report
generator, Person 8 — see section 9).

## 1. Where it fits

```
folders ─► metadata ─► permissions ─► detection ─► RISK ─► report ─► GUI
 P1/P2       P3           P4           P5/P6       P7       P8      P9/P10
```

Person 7 takes the **findings** of Persons 5/6 and the owner (uid/gid) from
Person 3, and returns for each file: a **score 0–100**, a **level**, and the
**list of reasons** behind the score. It also adds up the totals of a scan.
Nothing in the existing folders was changed: `src/` and `05-06_detection/`
are only read.

## 2. Decisions at a glance

| Question | Decision |
|---|---|
| Score range | 0 – 100 |
| Levels | **NONE** 0 (no findings) · **LOW** 1–39 · **MEDIUM** 40–69 · **HIGH** 70–100 |
| What is a "dangerous file"? | **MEDIUM or HIGH.** One function, `risk_is_dangerous()`; change it there. |
| How are findings combined? | Added up. The A rules are *add-ons* to a B rule, so nothing is counted twice. |
| Same rule twice for one file | Counted once |
| Rule id the table does not know | Counted as **15** points (never silently ignored) |
| Symlinks, sockets, devices | Counted in the totals, never scored (their permissions mean nothing) |
| Can a file with a finding be NONE? | No: the score is at least 1 while a finding exists |
| Is the score explained? | Yes. The reasons of a file always add up exactly to its score |
| `/proc` and `/sys` | Skipped in a scan, unless the scan starts inside them or `--include-pseudo` is used |

## 3. How the score is built

### 3.1 Points per rule (`risk_rules[]` in `risk.c`)

| Rule | Finding | Points | Why |
|---|---|---:|---|
| B001 | World-writable | 40 | Anyone can change it: MEDIUM on its own |
| B002 | World-writable directory with sticky bit | 10 | A shared folder like `/tmp` is normal |
| B003 | SUID bit set | 35 | Runs with the owner's rights: needs a review |
| B004 | SGID bit on a file | 25 | Weaker than SUID (group rights only) |
| B005 | SGID bit on a directory | 10 | Group inheritance is normal for shared folders |
| A001 | Writable SUID/SGID file | 40 | Anyone can replace a privileged program (also has a floor, 3.3) |
| A002 | SUID/SGID in an unsafe location (`/tmp`, `/var/tmp`, `/dev/shm`, `/home`) | 35 | Typical place for a backdoor; with B003 it reaches HIGH |
| A003 | World-writable directory without sticky bit | 25 | Add-on to B001: anyone can delete or replace other users' files |
| A004 | World-writable executable | 30 | Add-on to B001: anyone can inject code (B001 + A004 = HIGH) |
| A005 | Exposed sensitive file (keys, `.env`, shadow…) | 45 | Credentials can leak |
| A006 | Group/others have more access than the owner | 10 | Unusual, usually a mistake |
| A007 | Writable system account file (`/etc/passwd`, `/etc/group`, `/etc/sudoers`, `/etc/sudoers.d/*`) | 50 | Anyone who can write it can add users or root rights |
| A008 | Hidden SUID/SGID file (name starts with a dot) | 25 | A common way to hide a backdoor |
| A010 | World-writable parent directory without the sticky bit | 20 | A parent directory others can change exposes the item inside (Version 7 ancestor analysis) |

### 3.2 Context adjustments (they only apply when a finding exists)

| Code | Points | When |
|---|---:|---|
| C01 | **+10** | SUID program owned by root, or SGID program whose group is root |
| C02 | **+10** | B001, A003 or A004 inside a system folder: `/etc /boot /root /bin /sbin /lib /lib64 /usr/bin /usr/sbin /usr/lib /usr/libexec /usr/local/bin /usr/local/sbin` |
| C03 | **+25** | A005 and the file is readable by *others*, or writable by group/others (group-read alone does not count) |
| C04 | **−20** | The usual SUID/SGID program of the system: regular file, owned by root, no group/others write, in `/bin /sbin /lib /usr/bin /usr/sbin /usr/lib /usr/libexec`, and with a standard name (`passwd`, `sudo`, `su`, `mount`, `crontab`, `ssh-agent`… the list is `EXPECTED_PRIVILEGED` in `risk.c`) |

`pkexec` is deliberately **not** in the list of expected names: it has been
attacked often, so it should stay visible.

### 3.3 Floor, cap, minimum

* **F01 floor:** if A001 is present the score is at least **85**.
* **CAP:** the score never goes above **100**.
* **MIN:** while a finding exists the score is at least **1**.

### 3.4 Worked examples (all checked by `tests/test_risk.c`)

| File | Reasons | Score |
|---|---|---|
| `/usr/bin/passwd` `4755` root | B003 +35, C01 +10, C04 −20 | **25 LOW** |
| `/usr/bin/tool` `4755` root (not a known name) | B003 +35, C01 +10 | **45 MEDIUM** |
| `/tmp/passwd` `4755` root (right name, wrong folder) | B003 +35, A002 +35, C01 +10 | **80 HIGH** |
| `/etc/cron.d` `0777` directory | B001 +40, A003 +25, C02 +10 | **75 HIGH** |
| `/opt/tool` `4775`, owner not root | B003 +35, A001 +40, F01 +10 | **85 HIGH** |
| `/home/u/.ssh/id_rsa` `0644` | A005 +45, C03 +25 | **70 HIGH** |
| `/home/u/.ssh/id_rsa` `0640` | A005 +45 | **45 MEDIUM** |
| `/tmp` `1777` | B002 +10 | **10 LOW** |

To change a weight, edit one number in `risk_rules[]` (or the `C0x` / `F01`
constants) and run `make test`. The tests print every score, so a change is
visible immediately.

## 4. Using it (Persons 8, 9, 10)

```c
#define _XOPEN_SOURCE 700            /* before any #include, like detection.h asks */
#include "audit.h"

AuditResult result;
AuditOptions options = {0};          /* zero = defaults */

if (audit_scan("/some/folder", &options, &result) == 0) {
    audit_sort_by_risk(&result);                     /* highest score first */

    for (size_t i = 0; i < result.count; i++) {
        const AuditEntry *e = &result.entries[i];
        /* e->path                       absolute path
           e->perm.symbolic              "rwsr-xr-x"   (Person 4)
           e->mode & 07777               octal
           e->uid / e->gid / e->size
           e->risk.score                 0..100
           risk_level_name(e->risk.level) "HIGH" ...
           e->findings[k]->rule_id / title / reason / recommendation  (k < e->finding_count)
           audit_entry_explain(e, ...)   the score breakdown, for a details panel */
    }

    /* Dashboard / "Scan Summary":
       result.summary.total, .level_count[RISK_HIGH], .dangerous, .with_findings,
       .overall, .max_score, .rule_hits[i] (i matches risk_rules[i]),
       result.files, .directories, .symlinks, .errors */
    audit_free(&result);
}
```

* **Only entries with findings are stored** (the summary still counts every
  file). Set `options.store_clean = 1` to keep clean files too; this uses more
  memory on big folders.
* **GUI:** `audit_scan()` blocks. Run it in a worker thread. The optional
  `options.progress(path, scanned, user)` callback is called about every 200
  entries and once at the end; **return non-zero to cancel**. The scoring
  functions are pure, so they are thread-safe.
* **Check the result:** `result.cancelled` and `result.out_of_memory` mean the
  data is partial. `result.errors` counts paths that could not be read.
* **CSV (Person 8):** file names are chosen by whoever created the file. Quote
  every field, double the quotes inside, and put a `'` before any cell that
  starts with `=`, `+`, `-` or `@`, so a spreadsheet never runs it as a formula.
  The command-line tool never prints raw control characters (an escape code in
  a name could rewrite the terminal): they appear as `\xNN`.

## 5. Build and test

From the `07-08_risk_report/` folder (next to `src/` and `05-06_detection/`):

```
make                 # build/audit.exe
make test            # unit tests + end-to-end test
make test-full       # same, and also scans / once (slower)
make asan            # everything again with AddressSanitizer + UBSan
./build/audit.exe /path/to/folder --explain
./build/audit.exe --help
```

| Test | What it proves |
|---|---|
| `tests/test_risk.c` | 119 scoring checks (every rule weight including A010, context adjustments, all 4096 permission modes × 2 types × 5 paths × 2 owners through the **real** detection engine, all 16384 mixes of the 14 rules × 5 contexts, edge cases and totals) |
| `tests/test_audit.sh` | A tree with known permissions gives the exact counts, scores and order · `--min`, `--top`, `--all`, `--explain` · ancestor exposure (A010) for an open parent, ignored for sticky/safe parents and outside the scan root · hostile file names stay harmless · error messages and exit codes · unreadable folders · `/proc` handling |

Needs a POSIX system (Linux, Kali, WSL). `audit.c` stops the build with a clear
message on native Windows, because the SUID/SGID bits and uid/gid do not exist there.

## 6. Contract with Persons 5 and 6

The **rule ids** (`B001` … `A008`) are the contract. If a rule is added or
renamed in `05-06_detection/`, add it to `risk_rules[]` too. `make test`
fails if the engine produces an id the table does not know, or if a rule in the
table never fires, so the two cannot drift apart unnoticed.
(Until it is added, a new rule still counts: 15 points.)
`A010` is emitted by the Version 7 audit scan, not by `run_detection()`, so it
has its own end-to-end test in `tests/test_audit.sh`.

## 7. Notes for the team

* `scanner.c` keeps its traversal in a `static` function that prints directly,
  so it cannot be called from the integration. `audit.c` has its own small
  copy of the same idea (`opendir`/`readdir`, `lstat`, never follow symlinks).
  Better long term: move the traversal into a function that calls a callback
  per path, and use it from both.
* `FileRecord` (detection) holds a 4096-byte path. It is fine for one file at a
  time; to keep many results, use `AuditEntry` (path stored as a string).
* Both `A005` findings (normal and `/etc/shadow`) share the id `A005`: the
  scoring treats them as one rule.

## 8. Limits (say them in the presentation)

* The score is a **heuristic**, not a vulnerability scanner. It reads mode bits
  and names, not file contents.
* It does not know about ACLs, extended attributes, Linux capabilities (some
  systems give `ping` a capability instead of SUID) or `nosuid` mounts.
* The list of expected SUID/SGID programs is Debian/Kali-oriented. A program
  from another distribution is shown as MEDIUM, meaning "review it", not "evil".
* Windows-formatted disks (NTFS/FAT, `/mnt/c` in WSL) show `0777` for every
  file, so everything would look HIGH. Scan the Linux filesystem.
* The folder you scan is resolved with `realpath()` first: the path rules need
  an absolute path, and a symlinked folder is scanned where it really is.
* On a stock Ubuntu 24.04 image: `/usr` (about 114,000 entries, around 1 second)
  gives 0 HIGH, 1 MEDIUM and 16 LOW (the normal SUID/SGID programs). Scanning
  `/` with the kernel views included reported 775 dangerous files, 753 of them
  inside `/proc` and `/sys`, which is why they are skipped by default.

## 9. Report Generator — Task 4, Person 8 (added)

Person 8 was missing: the scan printed a summary on screen, but nothing
was saved as a file. `src/report.c` / `src/report.h` fill that gap; it
only reads an `AuditResult`, it never changes the scan or the scoring.

```sh
./build/audit.exe /some/folder --csv report.csv --report report.txt
./build/audit.exe /some/folder --all --csv report.csv   # clean files too
```

* **CSV (`report_write_csv`)** — one row per stored entry, highest score
  first (call `audit_sort_by_risk()` first). Columns, in order:
  `path,type,permissions_symbolic,permissions_octal,uid,gid,size,score,level,rule_ids,findings,recommendations`.
  `rule_ids` / `findings` / `recommendations` join several findings with
  `"; "`. Every field is quoted, a quote inside is doubled, and a field
  starting with `=`, `+`, `-` or `@` gets a leading `'` so a spreadsheet
  never runs it as a formula. Control characters in a file name are
  written as `\xNN`, so one file is always exactly one CSV row.
* **Text report (`report_write_text`)** — Scan Summary (same numbers as
  the screen summary: totals, levels, dangerous, overall, findings by
  rule), then one section per file: level + score, permissions
  (symbolic and octal), owner uid:gid, size, every finding with its
  reason and recommendation, and the score breakdown
  (e.g. `Score: B001 +40 A004 +30 = 70`).
* **What it does not do:** the two files always contain every stored
  entry, whatever `--min` / `--top` shows on screen. `--csv` / `--report`
  with no file name, or a path that cannot be written, exits 1.
* **Tests:** `tests/test_report.c` (real scan read back, hostile file
  name, NULL / bad-path errors) plus a `--csv` / `--report` section in
  `tests/test_audit.sh`. Run everything with `make test`.

## 10. Ancestor Directory Exposure Analysis (Version 7)

`add_ancestor_exposure()` in `src/ancestor_exposure.c` (declared in
`src/audit.h`) checks every scanned item after `run_detection()` and before
`risk_assess()`:

1. Start from the item's path and walk its parent directories up to the scan root.
2. Stop at the scan root so directories outside the configured root are ignored.
3. Use `lstat()` and require a directory (no symlink following).
4. Flag `A010` when a parent has others-write (`S_IWOTH`) and no sticky bit (`S_ISVTX`).
5. Stop after the first exposed parent, so one scanned item gets one `A010`.

World-writable parents with the sticky bit (like `/tmp`) are not flagged.
`A010` has weight 20 in `risk_rules[]`; the existing score calculation is
unchanged. `tests/test_audit.sh` tests an exposed parent, a sticky parent, a
safe parent, and a world-writable directory outside the scan root.
