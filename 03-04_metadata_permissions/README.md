# Persons 3–4 — Metadata & Permissions

This module reads what the scanner found and turns it into data the detection
engine can use.

## Person 3 — Metadata reader

- `src/metadata.c` / `src/metadata.h`
- `read_file_metadata()` returns owner (`uid`), group (`gid`), size, mode and
  file type for one path, reusing the scanner's `get_file_type_stat()`.
- Test: `tests/test_metadata.c`

## Person 4 — Permission parser

- `src/permission_analyzer.c` / `src/permission_analyzer.h`
- `analyze_permissions()` converts a `mode_t` into symbolic permissions
  (`rwxr-xr-x`) plus the SUID, SGID and sticky flags.
- Tests: `tests/test_permission_analyzer.c`, `tests/test_special_permissions.c`

## Build and test

From the repository root:

```sh
make test-metadata
make test-permissions
```
