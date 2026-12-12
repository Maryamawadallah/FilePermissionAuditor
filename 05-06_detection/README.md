# Persons 5–6 — Detection Engine

The detection engine takes one file record (`path`, `type`, `mode`) and returns
the security findings for it. Every finding has a rule id, a title, the reason
it is dangerous, and a recommendation.

## Rules

| Rule | Finding |
|---|---|
| B001 | World-writable file or directory |
| B002 | World-writable directory with the sticky bit (a normal shared folder) |
| B003 | SUID bit set on a file |
| B004 | SGID bit set on a file |
| B005 | SGID bit set on a directory |
| A001 | SUID/SGID file that group or others can write |
| A002 | SUID/SGID file in `/tmp`, `/var/tmp`, `/dev/shm` or `/home` |
| A003 | World-writable directory without the sticky bit |
| A004 | World-writable executable |
| A005 | Exposed sensitive file (`shadow`, `gshadow`, SSH keys, `.env`, `.htpasswd`, `*.key`) |
| A006 | Group or others have more access than the owner |
| A007 | Writable system account file (`/etc/passwd`, `/etc/group`, `/etc/sudoers`, …) |
| A008 | Hidden SUID/SGID file (name starts with a dot) |

Normal on Debian/Kali and therefore not reported: `/etc/shadow` and
`/etc/gshadow` at `0640`, and keys in `/etc/ssl/private` at `0640`.

## Files

- `src/detection.h` — `FileRecord`, `Finding`, `MAX_FINDINGS`
- `src/detection.c` — the engine (`run_detection()`)
- `src/detect_basic.c` — the B rules (Person 5)
- `src/detect_advanced.c` — the A rules (Person 6)
- `tests/test_basic.c` — basic rules only
- `tests/test_detection.c` — the whole engine

## Build and test

From the repository root:

```sh
make test-basic
make test-detection
```
