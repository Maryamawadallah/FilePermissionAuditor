# Advanced Detection (Person 6)

Finds suspicious permission patterns and says why each one is a security risk.

| Rule | Finding |
|------|---------|
| A001 | SUID/SGID file that group or others can write |
| A002 | SUID/SGID file in /tmp, /var/tmp, /dev/shm or /home (possible backdoor) |
| A003 | World-writable directory without sticky bit |
| A004 | World-writable executable |
| A005 | Exposed sensitive file (shadow, gshadow, SSH keys, .env, .htpasswd, *.key) |
| A006 | Group or others have more access than the owner |
| A007 | Writable system account file (/etc/passwd, /etc/group, /etc/sudoers, /etc/sudoers.d/*) |
| A008 | Hidden SUID/SGID file (name starts with a dot) |

Normal on Kali/Debian, so not reported: /etc/shadow and /etc/gshadow at 0640,
and keys in /etc/ssl/private at 0640.

Every finding has a reason (why it is a risk) and a recommendation (how to fix it).

Files
- `detect_advanced.c`: the A rules
- `test_detection.c`: 50 tests for the whole engine (B and A rules)

Needs `../Basic_Detection` (the engine and the B rules).

Test: `make test`
