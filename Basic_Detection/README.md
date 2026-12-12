# Basic Detection (Person 5)

Finds the basic permission problems of one file or directory.

| Rule | Finding |
|------|---------|
| B001 | World-writable: any user can change it |
| B002 | World-writable directory with sticky bit (shared, like /tmp) |
| B003 | SUID bit set: the program runs with its owner's rights |
| B004 | SGID bit set on a file: the program runs with the file's group |
| B005 | SGID bit set on a directory: new files take the directory's group |

Every finding has a reason (why it is a risk) and a recommendation (how to fix it).

Files
- `detection.h`, `detection.c`: the engine; the rest of the project only calls `run_detection()`
- `detect_basic.c`: the B rules
- `test_basic.c`: tests for the B rules

Test: `make test`
