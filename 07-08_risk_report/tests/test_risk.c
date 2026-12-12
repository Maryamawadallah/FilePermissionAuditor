/*
 * Tests for the Risk Assessment (Person 7). They use the REAL Detection
 * Engine of Persons 5 and 6, so they also catch a change in their rules.
 *
 *   make test            (from the risk_assessment folder)
 *
 * 1. scenarios        known files -> expected reasons, score and level
 * 2. every mode       all 4096 permission modes through detection + risk
 * 3. every rule mix   all 8192 combinations of the 13 rules
 * 4. edge cases       NULL, unknown rules, repeated rules, small buffers
 * 5. summary          the totals of a scan
 */
#define _XOPEN_SOURCE 700   /* needed by detection.h with -std=c17 */

#include <stdio.h>
#include <string.h>

#include "risk.h"

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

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

/* ---- helpers -------------------------------------------------------- */

/* Runs the Detection Engine on a made-up file, then scores it. */
static RiskResult assess(DetType type, mode_t mode, const char *path,
                         uid_t uid, gid_t gid,
                         RiskFactor *factors, int *factor_count,
                         int *finding_count)
{
    static FileRecord record;   /* big (PATH_MAX): keep it off the stack */

    memset(&record, 0, sizeof record);
    record.type = type;
    record.mode = mode;
    snprintf(record.path, sizeof record.path, "%s", path);
    run_detection(&record);

    if (finding_count != NULL)
        *finding_count = record.finding_count;

    RiskInput in = {
        record.path, record.type, record.mode, uid, gid,
        record.findings, record.finding_count
    };
    return risk_evaluate(&in, factors, RISK_MAX_FACTORS, factor_count);
}

static int factor_sum(const RiskFactor *factors, int count)
{
    int sum = 0;

    for (int i = 0; i < count; i++)
        sum += factors[i].points;
    return sum;
}

static void codes_of(const RiskFactor *factors, int count, char *out, size_t size)
{
    out[0] = '\0';
    for (int i = 0; i < count; i++) {
        if (i > 0)
            strncat(out, " ", size - strlen(out) - 1);
        strncat(out, factors[i].code, size - strlen(out) - 1);
    }
}

/* ---- 1. scenarios --------------------------------------------------- */

typedef struct {
    DetType     type;
    mode_t      mode;
    const char *path;
    uid_t       uid;
    gid_t       gid;
    const char *codes;     /* expected factors, in order */
    int         score;
    RiskLevel   level;
} Scenario;

static const Scenario scenarios[] = {
    /* clean files */
    { TYPE_FILE,      0644,   "/srv/app/data.txt",      1000, 1000, "",                              0, RISK_NONE   },
    { TYPE_FILE,      0600,   "/home/u/.ssh/id_rsa",    1000, 1000, "",                              0, RISK_NONE   },
    { TYPE_FILE,      0640,   "/etc/shadow",               0,   42, "",                              0, RISK_NONE   },
    { TYPE_SYMLINK,   0777,   "/srv/app/link",          1000, 1000, "",                              0, RISK_NONE   },
    { TYPE_OTHER,     0666,   "/dev/null",                 0,    0, "",                              0, RISK_NONE   },

    /* world-writable */
    { TYPE_FILE,      0666,   "/srv/app/data.txt",      1000, 1000, "B001",                         40, RISK_MEDIUM },
    { TYPE_FILE,      0666,   "/etc/app.conf",             0,    0, "B001 C02",                     50, RISK_MEDIUM },
    { TYPE_FILE,      0666,   "/etcetera/data",         1000, 1000, "B001",                         40, RISK_MEDIUM },
    { TYPE_FILE,      0777,   "/srv/app/run.sh",        1000, 1000, "B001 A004",                    70, RISK_HIGH   },
    { TYPE_FILE,      0777,   "/usr/bin/helper",           0,    0, "B001 A004 C02",                80, RISK_HIGH   },
    { TYPE_DIRECTORY, 0777,   "/srv/upload",            1000, 1000, "B001 A003",                    65, RISK_MEDIUM },
    { TYPE_DIRECTORY, 0777,   "/etc/cron.d",               0,    0, "B001 A003 C02",                75, RISK_HIGH   },
    { TYPE_DIRECTORY, 0777,   "/etc",                      0,    0, "B001 A003 C02",                75, RISK_HIGH   },
    { TYPE_DIRECTORY, 01777,  "/tmp",                      0,    0, "B002",                         10, RISK_LOW    },

    /* SUID / SGID */
    { TYPE_FILE,      04755,  "/usr/bin/passwd",           0,    0, "B003 C01 C04",                 25, RISK_LOW    },
    { TYPE_FILE,      04755,  "/usr/bin/sudo",             0,    0, "B003 C01 C04",                 25, RISK_LOW    },
    { TYPE_FILE,      04755,  "/usr/bin/tool",             0,    0, "B003 C01",                     45, RISK_MEDIUM },
    { TYPE_FILE,      04755,  "/tmp/passwd",               0,    0, "B003 A002 C01",                80, RISK_HIGH   },
    { TYPE_FILE,      04755,  "/usr/bin/passwd",        1000, 1000, "B003",                         35, RISK_LOW    },
    { TYPE_FILE,      04755,  "/home/kali/bin/x",       1000, 1000, "B003 A002",                    70, RISK_HIGH   },
    { TYPE_FILE,      02755,  "/usr/bin/crontab",          0,  105, "B004 C04",                      5, RISK_LOW    },
    { TYPE_FILE,      02755,  "/usr/local/bin/tool",    1000, 1000, "B004",                         25, RISK_LOW    },
    { TYPE_FILE,      02755,  "/tmp/x",                 1000, 1000, "B004 A002",                    60, RISK_MEDIUM },
    { TYPE_DIRECTORY, 02755,  "/srv/team",              1000, 1000, "B005",                         10, RISK_LOW    },

    /* writable privileged program: the floor and the cap */
    { TYPE_FILE,      04775,  "/opt/tool",              1000, 1000, "B003 A001 F01",                85, RISK_HIGH   },
    { TYPE_FILE,      04775,  "/usr/bin/tool",             0,    0, "B003 A001 C01",                85, RISK_HIGH   },
    { TYPE_FILE,      04757,  "/usr/bin/tool",             0,    0, "B001 B003 A001 A004 C01 C02 CAP", 100, RISK_HIGH },

    /* keys and passwords */
    { TYPE_FILE,      0644,   "/home/u/.ssh/id_rsa",    1000, 1000, "A005 C03",                     70, RISK_HIGH   },
    { TYPE_FILE,      0640,   "/home/u/.ssh/id_rsa",    1000, 1000, "A005",                         45, RISK_MEDIUM },
    { TYPE_FILE,      0644,   "/etc/shadow",               0,    0, "A005 C03",                     70, RISK_HIGH   },
    { TYPE_FILE,      0660,   "/etc/shadow",               0,   42, "A005 C03",                     70, RISK_HIGH   },

    /* odd permissions */
    { TYPE_FILE,      0460,   "/srv/app/data.txt",      1000, 1000, "A006",                         10, RISK_LOW    },
};

static void test_scenarios(void)
{
    printf("== scenarios ==\n");

    for (size_t i = 0; i < COUNT(scenarios); i++) {
        const Scenario *s = &scenarios[i];
        RiskFactor factors[RISK_MAX_FACTORS];
        char codes[160];
        int count = 0;

        RiskResult r = assess(s->type, s->mode, s->path, s->uid, s->gid,
                              factors, &count, NULL);
        codes_of(factors, count, codes, sizeof codes);

        int ok = strcmp(codes, s->codes) == 0 &&
                 r.score == s->score &&
                 r.level == s->level &&
                 factor_sum(factors, count) == r.score;

        printf("  %s %05o uid=%-4u %-22s -> %3d %-6s [%s]\n",
               ok ? "PASS" : "FAIL", (unsigned)s->mode, (unsigned)s->uid,
               s->path, r.score, risk_level_name(r.level), codes);
        if (!ok)
            printf("       expected %3d %-6s [%s]\n",
                   s->score, risk_level_name(s->level), s->codes);

        CHECK(ok, "scenario %zu (%s)", i, s->path);
    }
}

/* ---- 2. every permission mode --------------------------------------- */

static void test_every_mode(void)
{
    static const char *const paths[] = {
        "/srv/a/file", "/tmp/x", "/home/u/.ssh/id_rsa", "/etc/shadow", "/srv/a/.env",
        "/etc/passwd", "/usr/bin/.hidden"
    };
    static FileRecord record;
    int seen[RISK_RULE_COUNT] = { 0 };
    long runs = 0, unknown_ids = 0, bad_math = 0, bad_zero = 0;

    printf("== every mode ==\n");

    for (int t = 0; t < 2; t++) {
        DetType type = (t == 0) ? TYPE_FILE : TYPE_DIRECTORY;

        for (unsigned mode = 0; mode <= 07777; mode++) {
            for (size_t p = 0; p < COUNT(paths); p++) {
                for (int owner = 0; owner < 2; owner++) {
                    uid_t id = owner ? 0 : 1000;
                    RiskFactor factors[RISK_MAX_FACTORS];
                    int count = 0;

                    memset(&record, 0, sizeof record);
                    record.type = type;
                    record.mode = (mode_t)mode;
                    snprintf(record.path, sizeof record.path, "%s", paths[p]);
                    run_detection(&record);

                    for (int i = 0; i < record.finding_count; i++) {
                        int index = risk_rule_index(record.findings[i]->rule_id);

                        if (index < 0)
                            unknown_ids++;
                        else
                            seen[index] = 1;
                    }

                    RiskInput in = {
                        record.path, record.type, record.mode, id, id,
                        record.findings, record.finding_count
                    };
                    RiskResult r = risk_evaluate(&in, factors, RISK_MAX_FACTORS, &count);

                    if (r.score < 0 || r.score > RISK_SCORE_MAX ||
                        r.level != risk_level_from_score(r.score) ||
                        factor_sum(factors, count) != r.score)
                        bad_math++;
                    if ((record.finding_count == 0) != (r.score == 0))
                        bad_zero++;
                    runs++;
                }
            }
        }
    }

    printf("  %ld evaluations\n", runs);
    CHECK(unknown_ids == 0,
          "the Detection Engine produced %ld finding(s) whose rule id is not in risk_rules[]", unknown_ids);
    CHECK(bad_math == 0, "%ld evaluation(s) broke range / level / factor-sum", bad_math);
    CHECK(bad_zero == 0, "%ld evaluation(s): score 0 and 'no findings' disagree", bad_zero);

    for (int i = 0; i < RISK_RULE_COUNT; i++)
        CHECK(seen[i], "rule %s in risk_rules[] never appears in detection output",
              risk_rules[i].rule_id);
}

/* ---- 3. every mix of rules ------------------------------------------ */

static void test_every_rule_mix(void)
{
    static const struct {
        DetType     type;
        mode_t      mode;
        const char *path;
        uid_t       uid;
        gid_t       gid;
    } contexts[] = {
        { TYPE_FILE,      04755, "/usr/bin/passwd",        0,    0 },
        { TYPE_FILE,      04777, "/tmp/x",              1000, 1000 },
        { TYPE_DIRECTORY, 0777,  "/etc/cron.d",            0,    0 },
        { TYPE_FILE,      02755, "/usr/bin/crontab",       0,  105 },
        { TYPE_FILE,      0644,  "/home/u/.ssh/id_rsa", 1000, 1000 },
    };
    Finding table[RISK_RULE_COUNT];
    long checked = 0, bad_math = 0, bad_zero = 0, not_monotonic = 0;

    printf("== every rule mix ==\n");

    for (int i = 0; i < RISK_RULE_COUNT; i++) {
        table[i].rule_id = risk_rules[i].rule_id;
        table[i].title = risk_rules[i].label;
        table[i].reason = "";
        table[i].recommendation = "";
    }

    for (size_t c = 0; c < COUNT(contexts); c++) {
        for (unsigned mask = 0; mask < (1u << RISK_RULE_COUNT); mask++) {
            const Finding *list[RISK_RULE_COUNT + 1];
            RiskFactor factors[RISK_MAX_FACTORS];
            int n = 0, count = 0;

            for (int i = 0; i < RISK_RULE_COUNT; i++)
                if (mask & (1u << i))
                    list[n++] = &table[i];

            RiskInput in = {
                contexts[c].path, contexts[c].type, contexts[c].mode,
                contexts[c].uid, contexts[c].gid, list, n
            };
            RiskResult r = risk_evaluate(&in, factors, RISK_MAX_FACTORS, &count);

            if (r.score < 0 || r.score > RISK_SCORE_MAX ||
                r.level != risk_level_from_score(r.score) ||
                factor_sum(factors, count) != r.score)
                bad_math++;
            if ((n == 0) != (r.score == 0))
                bad_zero++;

            /* Adding one more finding must never make the score lower. */
            for (int extra = 0; extra < RISK_RULE_COUNT; extra++) {
                if (mask & (1u << extra))
                    continue;

                list[n] = &table[extra];
                RiskInput more = in;
                more.finding_count = n + 1;

                if (risk_evaluate(&more, NULL, 0, NULL).score < r.score)
                    not_monotonic++;
            }
            checked++;
        }
    }

    printf("  %ld combinations\n", checked);
    CHECK(bad_math == 0, "%ld combination(s) broke range / level / factor-sum", bad_math);
    CHECK(bad_zero == 0, "%ld combination(s): score 0 and 'no findings' disagree", bad_zero);
    CHECK(not_monotonic == 0, "%ld case(s) where an extra finding LOWERED the score", not_monotonic);
}

/* ---- 4. edge cases -------------------------------------------------- */

static void test_levels_and_table(void)
{
    static const struct { int score; RiskLevel level; } bounds[] = {
        { -5, RISK_NONE }, { 0, RISK_NONE }, { 1, RISK_LOW }, { 39, RISK_LOW },
        { 40, RISK_MEDIUM }, { 69, RISK_MEDIUM }, { 70, RISK_HIGH },
        { 100, RISK_HIGH }, { 150, RISK_HIGH }
    };

    printf("== levels and rule table ==\n");

    for (size_t i = 0; i < COUNT(bounds); i++)
        CHECK(risk_level_from_score(bounds[i].score) == bounds[i].level,
              "score %d should be %s", bounds[i].score,
              risk_level_name(bounds[i].level));

    CHECK(strcmp(risk_level_name(RISK_NONE), "NONE") == 0, "name NONE");
    CHECK(strcmp(risk_level_name(RISK_LOW), "LOW") == 0, "name LOW");
    CHECK(strcmp(risk_level_name(RISK_MEDIUM), "MEDIUM") == 0, "name MEDIUM");
    CHECK(strcmp(risk_level_name(RISK_HIGH), "HIGH") == 0, "name HIGH");

    CHECK(!risk_is_dangerous(RISK_NONE), "NONE is not dangerous");
    CHECK(!risk_is_dangerous(RISK_LOW), "LOW is not dangerous");
    CHECK(risk_is_dangerous(RISK_MEDIUM), "MEDIUM is dangerous");
    CHECK(risk_is_dangerous(RISK_HIGH), "HIGH is dangerous");

    for (int i = 0; i < RISK_RULE_COUNT; i++) {
        CHECK(risk_rule_index(risk_rules[i].rule_id) == i,
              "rule id %s is duplicated or misplaced", risk_rules[i].rule_id);
        CHECK(risk_rules[i].points >= 1 && risk_rules[i].points <= RISK_SCORE_MAX,
              "rule %s has points outside 1..100", risk_rules[i].rule_id);
    }
    CHECK(risk_rule_index("X999") == -1, "unknown id gives -1");
    CHECK(risk_rule_index(NULL) == -1, "NULL id gives -1");
}

static void test_edge_cases(void)
{
    static const Finding world_writable = { "B001", "World-writable", "", "" };
    static const Finding custom = { "Z999", "Custom check", "", "" };
    static const Finding no_id = { NULL, NULL, "", "" };
    RiskFactor factors[RISK_MAX_FACTORS];
    RiskResult r;
    int count = -1;

    printf("== edge cases ==\n");

    /* nothing to score */
    r = risk_evaluate(NULL, factors, RISK_MAX_FACTORS, &count);
    CHECK(r.score == 0 && r.level == RISK_NONE && count == 0, "NULL input");

    RiskInput empty = { "/x", TYPE_FILE, 0644, 0, 0, NULL, 0 };
    r = risk_evaluate(&empty, factors, RISK_MAX_FACTORS, &count);
    CHECK(r.score == 0 && count == 0, "NULL findings array");

    const Finding *only_null[] = { NULL, NULL };
    RiskInput nulls = { "/x", TYPE_FILE, 0644, 0, 0, only_null, 2 };
    r = risk_evaluate(&nulls, factors, RISK_MAX_FACTORS, &count);
    CHECK(r.score == 0 && r.level == RISK_NONE && count == 0, "only NULL findings");

    r = risk_assess(NULL, 0, 0);
    CHECK(r.score == 0 && r.level == RISK_NONE, "risk_assess(NULL)");

    /* a repeated rule counts once, NULL entries are skipped */
    const Finding *twice[] = { &world_writable, NULL, &world_writable };
    RiskInput repeated = { "/srv/x", TYPE_FILE, 0666, 1000, 1000, twice, 3 };
    r = risk_evaluate(&repeated, factors, RISK_MAX_FACTORS, &count);
    CHECK(r.score == 40 && count == 1, "repeated rule counted once (got %d, %d factors)", r.score, count);

    /* a rule the table does not know is counted, not ignored */
    const Finding *unknown_only[] = { &custom };
    RiskInput unknown = { "/srv/x", TYPE_FILE, 0644, 1000, 1000, unknown_only, 1 };
    r = risk_evaluate(&unknown, factors, RISK_MAX_FACTORS, &count);
    CHECK(r.score == RISK_UNKNOWN_RULE_POINTS && r.level == RISK_LOW &&
          count == 1 && strcmp(factors[0].code, "Z999") == 0,
          "unknown rule gets the default points");

    const Finding *mixed[] = { &world_writable, &custom };
    RiskInput both = { "/srv/x", TYPE_FILE, 0666, 1000, 1000, mixed, 2 };
    r = risk_evaluate(&both, factors, RISK_MAX_FACTORS, &count);
    CHECK(r.score == 40 + RISK_UNKNOWN_RULE_POINTS && r.level == RISK_MEDIUM,
          "known + unknown rule add up (got %d)", r.score);

    const Finding *nameless[] = { &no_id };
    RiskInput bad = { "/srv/x", TYPE_FILE, 0644, 1000, 1000, nameless, 1 };
    r = risk_evaluate(&bad, factors, RISK_MAX_FACTORS, &count);
    CHECK(r.score == RISK_UNKNOWN_RULE_POINTS && strcmp(factors[0].code, "?") == 0,
          "finding without a rule id");

    /* missing path must not crash */
    const Finding *w[] = { &world_writable };
    RiskInput nopath = { NULL, TYPE_FILE, 0666, 1000, 1000, w, 1 };
    r = risk_evaluate(&nopath, NULL, 0, NULL);
    CHECK(r.score == 40, "NULL path");

    /* a buffer that is too small gives the same score and never overflows */
    RiskFactor small[2];
    int small_count = 0;
    RiskResult full = assess(TYPE_FILE, 04757, "/usr/bin/tool", 0, 0, factors, &count, NULL);
    RiskInput in = { "/usr/bin/tool", TYPE_FILE, 04757, 0, 0, NULL, 0 };
    static FileRecord record;
    memset(&record, 0, sizeof record);
    record.type = TYPE_FILE;
    record.mode = 04757;
    snprintf(record.path, sizeof record.path, "%s", "/usr/bin/tool");
    run_detection(&record);
    in.findings = record.findings;
    in.finding_count = record.finding_count;
    r = risk_evaluate(&in, small, 2, &small_count);
    CHECK(r.score == full.score && small_count == 2, "small factor buffer");

    /* risk_assess agrees with risk_evaluate */
    RiskResult via_wrapper = risk_assess(&record, 0, 0);
    CHECK(via_wrapper.score == full.score && via_wrapper.level == full.level,
          "risk_assess matches risk_evaluate");
}

/* ---- 5. summary ----------------------------------------------------- */

static void test_summary(void)
{
    static const Finding b001 = { "B001", "", "", "" };
    static const Finding b002 = { "B002", "", "", "" };
    static const Finding b003 = { "B003", "", "", "" };
    static const Finding custom = { "Z999", "", "", "" };
    const Finding *high_list[] = { &b001, &b003 };
    const Finding *medium_list[] = { &b001, &custom };
    const Finding *low_list[] = { &b002 };
    RiskSummary s;

    printf("== summary ==\n");

    risk_summary_init(&s);
    CHECK(s.total == 0 && s.overall == RISK_NONE && s.dangerous == 0, "fresh summary");

    risk_summary_init(&s);
    risk_summary_add(&s, high_list, 2, (RiskResult){ 100, RISK_HIGH });
    risk_summary_add(&s, medium_list, 2, (RiskResult){ 55, RISK_MEDIUM });
    risk_summary_add(&s, low_list, 1, (RiskResult){ 10, RISK_LOW });
    risk_summary_add(&s, NULL, 0, (RiskResult){ 0, RISK_NONE });
    risk_summary_add(&s, NULL, 0, (RiskResult){ 0, RISK_NONE });

    CHECK(s.total == 5, "total (got %ld)", s.total);
    CHECK(s.level_count[RISK_HIGH] == 1 && s.level_count[RISK_MEDIUM] == 1 &&
          s.level_count[RISK_LOW] == 1 && s.level_count[RISK_NONE] == 2,
          "level counts");
    CHECK(s.with_findings == 3, "with_findings (got %ld)", s.with_findings);
    CHECK(s.dangerous == 2, "dangerous = MEDIUM + HIGH (got %ld)", s.dangerous);
    CHECK(s.max_score == 100 && s.overall == RISK_HIGH, "max score and overall level");
    CHECK(s.rule_hits[risk_rule_index("B001")] == 2 &&
          s.rule_hits[risk_rule_index("B002")] == 1 &&
          s.rule_hits[risk_rule_index("B003")] == 1,
          "rule hits");
    CHECK(s.unknown_rule_hits == 1, "unknown rule hits (got %ld)", s.unknown_rule_hits);

    risk_summary_init(&s);
    risk_summary_add(&s, NULL, 0, (RiskResult){ 0, RISK_NONE });
    CHECK(s.overall == RISK_NONE && s.with_findings == 0, "clean scan stays NONE");

    risk_summary_add(NULL, NULL, 0, (RiskResult){ 0, RISK_NONE });   /* must not crash */
    risk_summary_init(NULL);
    CHECK(1, "NULL summary is ignored");
}

int main(void)
{
    test_scenarios();
    test_every_mode();
    test_every_rule_mix();
    test_levels_and_table();
    test_edge_cases();
    test_summary();

    printf("\nResult: %d passed, %d failed\n", passed, failed);
    return failed != 0;
}
