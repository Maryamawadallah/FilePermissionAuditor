/*
 * Tries the Detection Engine on its own.
 *   make test   (or, from this folder:
 *   gcc -std=c17 -Wall -Wextra -I../Basic_Detection ../Basic_Detection/detection.c
 *       ../Basic_Detection/detect_basic.c detect_advanced.c test_detection.c -o test_detection)
 *   ./test_detection                  run the tests (fake records)
 *   ./test_detection /path1 /path2    check real files (absolute paths)
 */
#define _XOPEN_SOURCE 700   /* PATH_MAX, S_ISVTX and lstat() with -std=c17 */

#include <stdio.h>
#include <string.h>

#include "detection.h"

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
    printf("%s %04o %-26s expected [%s] got [%s]\n",
           passed ? "PASS" : "FAIL", (unsigned)mode, path, expected, got);
}

static void run_tests(void)
{
    expect(TYPE_FILE,      0644,  "/srv/app/data.txt",      "");
    expect(TYPE_FILE,      0666,  "/srv/app/data.txt",      "B001");
    expect(TYPE_FILE,      04755, "/usr/bin/tool",          "B003");
    expect(TYPE_FILE,      02755, "/usr/bin/tool",          "B004");
    expect(TYPE_DIRECTORY, 02755, "/srv/team",              "B005");
    expect(TYPE_DIRECTORY, 04755, "/srv/team",              "");
    expect(TYPE_DIRECTORY, 01777, "/tmp",                   "B002");
    expect(TYPE_DIRECTORY, 0777,  "/srv/upload",            "B001 A003");
    expect(TYPE_FILE,      0777,  "/srv/app/run.sh",        "B001 A004");
    expect(TYPE_FILE,      04757, "/usr/bin/tool",          "B001 B003 A001 A004");
    expect(TYPE_FILE,      04755, "/tmp/shell",             "B003 A002");
    expect(TYPE_FILE,      0644,  "/home/user/.ssh/id_rsa", "A005");
    expect(TYPE_FILE,      0640,  "/etc/shadow",            "");
    expect(TYPE_FILE,      0644,  "/etc/shadow",            "A005");
    expect(TYPE_FILE,      0660,  "/etc/shadow",            "A005");
    expect(TYPE_FILE,      0600,  "/home/user/.ssh/id_rsa", "");
    expect(TYPE_FILE,      0640,  "/home/user/.ssh/id_rsa", "A005");
    expect(TYPE_FILE,      0640,  "/srv/app/.env",          "A005");
    expect(TYPE_FILE,      0460,  "/srv/app/data.txt",      "A006");
    expect(TYPE_SYMLINK,   0777,  "/srv/app/link",          "");

    /* SGID versions of A001 / A002, and every unsafe folder */
    expect(TYPE_FILE,      02775, "/usr/bin/tool",          "B004 A001");
    expect(TYPE_FILE,      02755, "/var/tmp/x",             "B004 A002");
    expect(TYPE_FILE,      04755, "/dev/shm/x",             "B003 A002");
    expect(TYPE_FILE,      04755, "/home/user/bin/x",       "B003 A002");
    expect(TYPE_FILE,      04755, "/tmpfoo/x",              "B003");
    expect(TYPE_OTHER,     0666,  "/dev/null",              "");

    /* more sensitive names; gshadow is 0640 root:shadow like shadow */
    expect(TYPE_FILE,      0644,  "/srv/app/server.key",    "A005");
    expect(TYPE_FILE,      0644,  "/srv/app/.htpasswd",     "A005");
    expect(TYPE_FILE,      0644,  "/home/u/.ssh/id_ed25519","A005");
    expect(TYPE_FILE,      0644,  "/home/u/.ssh/id_rsa.pub","");
    expect(TYPE_FILE,      0640,  "/etc/gshadow",           "");
    expect(TYPE_FILE,      0644,  "/etc/gshadow",           "A005");
    expect(TYPE_FILE,      0660,  "/etc/gshadow",           "A005");
    expect(TYPE_FILE,      0640,  "/srv/backup/gshadow",    "A005");

    /* TLS keys: 0640 root:ssl-cert is normal in /etc/ssl/private only */
    expect(TYPE_FILE,      0640,  "/etc/ssl/private/ssl-cert-snakeoil.key", "");
    expect(TYPE_FILE,      0644,  "/etc/ssl/private/ssl-cert-snakeoil.key", "A005");
    expect(TYPE_FILE,      0660,  "/etc/ssl/private/ssl-cert-snakeoil.key", "A005");
    expect(TYPE_FILE,      0640,  "/etc/ssl/private.key",   "A005");
    expect(TYPE_FILE,      0640,  "/srv/app/server.key",    "A005");

    /* A007: account files writable by group or others */
    expect(TYPE_FILE,      0644,  "/etc/passwd",            "");
    expect(TYPE_FILE,      0440,  "/etc/sudoers",           "");
    expect(TYPE_FILE,      0664,  "/etc/passwd",            "A007");
    expect(TYPE_FILE,      0666,  "/etc/passwd",            "B001 A007");
    expect(TYPE_FILE,      0664,  "/etc/group",             "A007");
    expect(TYPE_FILE,      0660,  "/etc/sudoers.d/admins",  "A007");
    expect(TYPE_FILE,      0664,  "/srv/app/passwd",        "");

    /* A008: hidden privileged files */
    expect(TYPE_FILE,      04755, "/usr/bin/.hidden",       "B003 A008");
    expect(TYPE_FILE,      02755, "/tmp/.x",                "B004 A002 A008");
    expect(TYPE_FILE,      0755,  "/usr/bin/.hidden",       "");
    expect(TYPE_DIRECTORY, 02755, "/srv/.team",             "B005");
}

/* Reads the type and mode of one real path, then runs the engine on it. */
static void check_real_path(const char *path)
{
    FileRecord record = {0};
    struct stat info;

    snprintf(record.path, sizeof record.path, "%s", path);
    if (lstat(path, &info) != 0) {
        perror(path);
        return;
    }

    record.mode = info.st_mode;
    if (S_ISREG(info.st_mode))
        record.type = TYPE_FILE;
    else if (S_ISDIR(info.st_mode))
        record.type = TYPE_DIRECTORY;
    else if (S_ISLNK(info.st_mode))
        record.type = TYPE_SYMLINK;
    else
        record.type = TYPE_OTHER;

    run_detection(&record);

    printf("\n%s [%04o]: %d finding(s)\n",
           record.path, (unsigned)(record.mode & 07777), record.finding_count);
    for (int i = 0; i < record.finding_count; i++) {
        const Finding *f = record.findings[i];
        printf("  %s %s\n     Why: %s\n     Fix: %s\n",
               f->rule_id, f->title, f->reason, f->recommendation);
    }
}

int main(int argc, char **argv)
{
    if (argc > 1) {
        for (int i = 1; i < argc; i++)
            check_real_path(argv[i]);
        return 0;
    }

    run_tests();
    printf("\n%d test(s) failed\n", failures);
    return failures != 0;
}
