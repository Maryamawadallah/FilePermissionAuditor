/*
 * Tests for the Report Generator (Person 8).
 *
 *   make test            (from the risk_assessment folder)
 *
 * 1. real scan         a small tree is scanned, then CSV + text report
 *                      are written and read back: header, row count,
 *                      scores, levels, summary numbers, score breakdown
 * 2. hostile fields    a hand-made entry whose path starts with '='
 *                      and holds a comma, a quote and a newline:
 *                      the CSV must stay one row, quoted, doubled quotes,
 *                      formula guard "'" and \xNN for the newline
 * 3. errors            NULL arguments and an unwritable path fail
 */
#define _XOPEN_SOURCE 700   /* needed by audit.h with -std=c17 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "audit.h"
#include "report.h"

static int passed = 0;
static int failed = 0;

#define CHECK(condition, ...)                       \
    do {                                            \
        if (condition) {                            \
            passed++;                               \
        } else {                                    \
            failed++;                               \
            printf("FAIL: " __VA_ARGS__);           \
            printf("\n");                           \
        }                                           \
    } while (0)

static char *read_file(const char *path)
{
    FILE *f = fopen(path, "r");
    if (f == NULL)
        return NULL;
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (size < 0)
        size = 0;
    char *buf = malloc((size_t)size + 1);
    if (buf == NULL) {
        fclose(f);
        return NULL;
    }
    size_t got = fread(buf, 1, (size_t)size, f);
    buf[got] = '\0';
    fclose(f);
    return buf;
}

static long count_char(const char *text, char c)
{
    long n = 0;
    for (; *text; text++)
        if (*text == c)
            n++;
    return n;
}

static void write_file(const char *path, mode_t mode)
{
    FILE *f = fopen(path, "w");
    if (f != NULL) {
        fputs("x\n", f);
        fclose(f);
    }
    chmod(path, mode);
}

int main(void)
{
    /* ---- 1. real scan ---------------------------------------------- */
    char work[] = "/tmp/report_test.XXXXXX";
    if (mkdtemp(work) == NULL) {
        printf("FAIL: mkdtemp\n");
        return 1;
    }
    char tree[4096], ssh[4096], csv_path[4096], txt_path[4096];
    snprintf(tree, sizeof tree, "%s/tree", work);
    snprintf(ssh, sizeof ssh, "%s/tree/.ssh", work);
    mkdir(tree, 0755);
    mkdir(ssh, 0755);

    char p[4096];
    snprintf(p, sizeof p, "%s/tree/run.sh", work);
    write_file(p, 0777);              /* B001 + A004 = 70 HIGH */
    snprintf(p, sizeof p, "%s/tree/world.txt", work);
    write_file(p, 0666);              /* B001 = 40 MEDIUM */
    snprintf(p, sizeof p, "%s/tree/.ssh/id_rsa", work);
    write_file(p, 0644);              /* A005 + C03 = 70 HIGH */
    snprintf(p, sizeof p, "%s/tree/clean.txt", work);
    write_file(p, 0644);              /* clean, not stored */

    AuditResult result;
    AuditOptions options = { 0 };
    CHECK(audit_scan(tree, &options, &result) == 0, "scan runs");
    audit_sort_by_risk(&result);
    CHECK(result.count == 3, "3 entries with findings, got %zu", result.count);
    CHECK(result.summary.dangerous == 3, "3 dangerous");
    CHECK(result.summary.total == 6, "6 assessed, got %ld", result.summary.total);

    snprintf(csv_path, sizeof csv_path, "%s/out.csv", work);
    snprintf(txt_path, sizeof txt_path, "%s/out.txt", work);
    CHECK(report_write_csv(&result, csv_path) == 0, "CSV writes");
    CHECK(report_write_text(&result, txt_path) == 0, "text report writes");

    char *csv = read_file(csv_path);
    char *txt = read_file(txt_path);
    CHECK(csv != NULL, "CSV readable");
    CHECK(txt != NULL, "text report readable");
    if (csv != NULL) {
        const char *header =
            "\"path\",\"type\",\"permissions_symbolic\",\"permissions_octal\","
            "\"uid\",\"gid\",\"size\",\"score\",\"level\","
            "\"rule_ids\",\"findings\",\"recommendations\"\n";
        CHECK(strncmp(csv, header, strlen(header)) == 0, "CSV header");
        CHECK(count_char(csv, '\n') == 4, "CSV has header + 3 rows");
        CHECK(strstr(csv, "/tree/run.sh") != NULL, "CSV has run.sh");
        CHECK(strstr(csv, "\"70\",\"HIGH\",\"B001; A004\"") != NULL,
              "CSV run.sh row: 70 HIGH B001; A004");
        CHECK(strstr(csv, "\"rwxrwxrwx\",\"0777\"") != NULL,
              "CSV run.sh permissions");
        CHECK(strstr(csv, "/tree/world.txt") != NULL, "CSV has world.txt");
        CHECK(strstr(csv, "\"40\",\"MEDIUM\"") != NULL, "CSV world.txt 40 MEDIUM");
        CHECK(strstr(csv, "/tree/.ssh/id_rsa") != NULL, "CSV has id_rsa");
        CHECK(strstr(csv, "\"70\",\"HIGH\",\"A005\"") != NULL, "CSV id_rsa 70 HIGH A005");
        CHECK(strstr(csv, "clean.txt") == NULL, "CSV has no clean file");
        CHECK(strstr(csv, "World-writable executable") != NULL,
              "CSV findings carry titles");
        CHECK(strstr(csv, "chmod o-w") != NULL,
              "CSV carries recommendations");
    }
    if (txt != NULL) {
        CHECK(strstr(txt, "== Scan Summary ==") != NULL, "text has Scan Summary");
        CHECK(strstr(txt, "Dangerous (MEDIUM + HIGH): 3") != NULL,
              "text dangerous = 3");
        CHECK(strstr(txt, "Overall risk: HIGH (highest score 70)") != NULL,
              "text overall HIGH 70");
        CHECK(strstr(txt, "B001") != NULL, "text has rule hits");
        CHECK(strstr(txt, "[HIGH 70]") != NULL, "text has [HIGH 70] section");
        CHECK(strstr(txt, "/tree/run.sh") != NULL, "text has run.sh section");
        CHECK(strstr(txt, "Permissions: rwxrwxrwx (0777)") != NULL,
              "text permissions line");
        CHECK(strstr(txt, "Why: Any user on the system can change") != NULL,
              "text finding reason");
        CHECK(strstr(txt, "Fix: chmod o-w") != NULL, "text recommendation");
        CHECK(strstr(txt, "Score: B001 +40 A004 +30 = 70") != NULL,
              "text score breakdown adds up");
        CHECK(strstr(txt, "clean.txt") == NULL, "text has no clean file");
    }
    free(csv);
    free(txt);
    audit_free(&result);

    /* ---- 2. hostile fields ----------------------------------------- */
    static const Finding hostile_finding = {
        "B001", "World-writable",
        "Any user can change this file.",
        "Remove write access: chmod o-w <path>"
    };
    AuditEntry entry;
    memset(&entry, 0, sizeof entry);
    entry.path = strdup("=evil, \"quoted\"\nname");
    entry.type = TYPE_FILE;
    entry.mode = 0666;
    entry.uid = 1000;
    entry.gid = 1000;
    entry.size = 5;
    snprintf(entry.perm.symbolic, sizeof entry.perm.symbolic, "rw-rw-rw-");
    entry.findings[0] = &hostile_finding;
    entry.finding_count = 1;
    entry.risk.score = 40;
    entry.risk.level = RISK_MEDIUM;

    AuditResult hostile;
    memset(&hostile, 0, sizeof hostile);
    hostile.entries = &entry;
    hostile.count = 1;
    snprintf(hostile.root, sizeof hostile.root, "/tmp");
    hostile.summary.total = 1;
    hostile.summary.level_count[RISK_MEDIUM] = 1;
    hostile.summary.with_findings = 1;
    hostile.summary.dangerous = 1;
    hostile.summary.max_score = 40;
    hostile.summary.overall = RISK_MEDIUM;
    hostile.summary.rule_hits[0] = 1;

    snprintf(csv_path, sizeof csv_path, "%s/hostile.csv", work);
    CHECK(report_write_csv(&hostile, csv_path) == 0, "hostile CSV writes");
    csv = read_file(csv_path);
    CHECK(csv != NULL, "hostile CSV readable");
    if (csv != NULL) {
        CHECK(count_char(csv, '\n') == 2,
              "hostile CSV stays 2 lines (no raw newline in a field)");
        CHECK(strstr(csv, "\"'=evil, \"\"quoted\"\"\\x0aname\"") != NULL,
              "hostile path: formula guard, doubled quotes, \\x0a");
    }
    free(csv);

    snprintf(txt_path, sizeof txt_path, "%s/hostile.txt", work);
    CHECK(report_write_text(&hostile, txt_path) == 0, "hostile text writes");
    txt = read_file(txt_path);
    CHECK(txt != NULL && strstr(txt, "\\x0aname") != NULL,
          "hostile text shows newline as \\x0a");
    free(txt);
    free(entry.path);

    /* ---- 3. errors --------------------------------------------------- */
    CHECK(report_write_csv(NULL, csv_path) == -1 && errno == EINVAL,
          "CSV NULL result fails");
    CHECK(report_write_csv(&hostile, NULL) == -1 && errno == EINVAL,
          "CSV NULL path fails");
    CHECK(report_write_csv(&hostile, "/no/such/dir/out.csv") == -1,
          "CSV bad directory fails");
    CHECK(report_write_text(NULL, txt_path) == -1 && errno == EINVAL,
          "text NULL result fails");
    CHECK(report_write_text(&hostile, "/no/such/dir/out.txt") == -1,
          "text bad directory fails");
    CHECK(report_write_csv_fp(NULL, stdout) == -1, "CSV NULL result fp fails");
    CHECK(report_write_csv_fp(&hostile, NULL) == -1, "CSV NULL FILE fails");

    /* cleanup */
    char cmd[4096];
    snprintf(cmd, sizeof cmd, "chmod -R u+rwx %s; rm -rf %s", work, work);
    (void)system(cmd);

    printf("\nResult: %d passed, %d failed\n", passed, failed);
    return failed != 0;
}
