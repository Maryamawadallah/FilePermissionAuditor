/*
 * Person 5's tests: basic detection only (World-Writable, SUID, SGID).
 * Person 6's part is switched off below, so only the B rules are checked.
 *   make test   (or: gcc -std=gnu11 -Wall -Wextra detection.c detect_basic.c test_basic.c -o test_basic)
 */
#define _XOPEN_SOURCE 700   /* PATH_MAX, S_ISVTX and lstat() with -std=c17 */

#include <stdio.h>
#include <string.h>

#include "detection.h"

/* Empty on purpose: these tests check basic detection alone. */
void detect_advanced(FileRecord *record)
{
    (void)record;
}

static int failures = 0;

static void expect(DetType type, mode_t mode, const char *path, const char *expected)
{
    FileRecord record = {0};
    char got[128] = "";

    record.type = type;
    record.mode = mode;
    snprintf(record.path, sizeof record.path, "%s", path);
    run_detection(&record);

    for (int i = 0; i < record.finding_count; i++) {
        if (i > 0)
            strcat(got, " ");
        strcat(got, record.findings[i]->rule_id);
    }

    int passed = (strcmp(got, expected) == 0);
    if (!passed)
        failures++;
    printf("%s %04o %-20s expected [%s] got [%s]\n",
           passed ? "PASS" : "FAIL", (unsigned)mode, path, expected, got);
}

int main(void)
{
    /* B001 / B002: world-writable */
    expect(TYPE_FILE,      0644,  "/srv/app/data.txt", "");
    expect(TYPE_FILE,      0666,  "/srv/app/data.txt", "B001");
    expect(TYPE_FILE,      0777,  "/srv/app/run.sh",   "B001");
    expect(TYPE_DIRECTORY, 0777,  "/srv/upload",       "B001");
    expect(TYPE_DIRECTORY, 01777, "/tmp",              "B002");
    expect(TYPE_FILE,      01666, "/srv/app/data.txt", "B001");

    /* B003: SUID (ignored on directories) */
    expect(TYPE_FILE,      04755, "/usr/bin/tool",     "B003");
    expect(TYPE_DIRECTORY, 04755, "/srv/team",         "");

    /* B004 / B005: SGID on a file or a directory */
    expect(TYPE_FILE,      02755, "/usr/bin/tool",     "B004");
    expect(TYPE_DIRECTORY, 02755, "/srv/team",         "B005");

    /* more than one finding */
    expect(TYPE_FILE,      06755, "/usr/bin/tool",     "B003 B004");
    expect(TYPE_FILE,      04757, "/usr/bin/tool",     "B001 B003");
    expect(TYPE_DIRECTORY, 03777, "/srv/shared",       "B002 B005");

    /* symlinks and devices are skipped */
    expect(TYPE_SYMLINK,   0777,  "/srv/app/link",     "");
    expect(TYPE_OTHER,     0666,  "/dev/null",         "");

    printf("\n%d test(s) failed\n", failures);
    return failures != 0;
}
