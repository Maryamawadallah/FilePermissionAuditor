/*
 * Task 4 - Person 7: Risk Assessment.
 *
 * The score of one file is built in five steps (details in RISK_ASSESSMENT.md):
 *   1. every finding adds the points of its rule        (risk_rules[] below)
 *   2. context adjustments C01..C04 add or remove points
 *   3. a floor: a writable SUID/SGID file is at least 85
 *   4. the score is limited to 100
 *   5. while a finding exists the score is at least 1
 * Every step is also written in the explanation, so the factors of a file
 * always add up to its score.
 */
#define _XOPEN_SOURCE 700   /* needed by detection.h with -std=c17 */

#include <string.h>

#include "risk.h"

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define BIT(rule) (1u << (rule))

/* Position of each rule inside risk_rules[]. */
enum {
    R_B001, R_B002, R_B003, R_B004, R_B005,
    R_A001, R_A002, R_A003, R_A004, R_A005, R_A006, R_A007, R_A008
};

_Static_assert(R_A008 + 1 == RISK_RULE_COUNT, "risk_rules[] and RISK_RULE_COUNT differ");

/*
 * THE WEIGHTS. The B rules are the base problem. Most A rules are add-ons to a
 * B rule (A003 and A004 add to B001, A002 and A001 add to B003/B004), so their
 * points are the EXTRA risk, and plain addition does not double count.
 */
const RiskRule risk_rules[RISK_RULE_COUNT] = {
    [R_B001] = { "B001", 40, "World-writable" },
    [R_B002] = { "B002", 10, "World-writable directory with sticky bit" },
    [R_B003] = { "B003", 35, "SUID bit set" },
    [R_B004] = { "B004", 25, "SGID bit set on a file" },
    [R_B005] = { "B005", 10, "SGID bit set on a directory" },
    [R_A001] = { "A001", 40, "Writable SUID/SGID file" },
    [R_A002] = { "A002", 35, "SUID/SGID file in unsafe location" },
    [R_A003] = { "A003", 25, "World-writable directory without sticky bit" },
    [R_A004] = { "A004", 30, "World-writable executable" },
    [R_A005] = { "A005", 45, "Exposed sensitive file" },
    [R_A006] = { "A006", 10, "Group/others have more access than owner" },
    [R_A007] = { "A007", 50, "Writable system account file" },
    [R_A008] = { "A008", 25, "Hidden SUID/SGID file" },
};

/* Context adjustments. */
#define C01_ROOT_OWNED          10
#define C02_CRITICAL_LOCATION   10
#define C03_SENSITIVE_OPEN      25
#define C04_EXPECTED_BINARY   (-20)
#define F01_FLOOR               85

/* A world-writable file or folder here is worse than anywhere else. */
static const char *const CRITICAL_DIRS[] = {
    "/etc", "/boot", "/root", "/bin", "/sbin", "/lib", "/lib64",
    "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/libexec",
    "/usr/local/bin", "/usr/local/sbin"
};

/* Folders where the distribution installs its own SUID/SGID programs. */
static const char *const SYSTEM_BIN_DIRS[] = {
    "/bin", "/sbin", "/lib", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/libexec"
};

/* SUID/SGID programs that Debian/Kali/Ubuntu ship on purpose. pkexec is left
   out on purpose: it has been attacked often, so it should stay visible. */
static const char *const EXPECTED_PRIVILEGED[] = {
    "su", "sudo", "passwd", "chsh", "chfn", "gpasswd", "newgrp",
    "mount", "umount", "ping", "ping6", "fusermount", "fusermount3",
    "chage", "expiry", "unix_chkpwd", "pam_extrausers_chkpwd",
    "crontab", "ssh-agent", "ssh-keysign", "wall", "write", "write.ul",
    "dotlockfile", "Xorg.wrap", "dbus-daemon-launch-helper",
    "polkit-agent-helper-1", "ntfs-3g"
};

/* ---- small helpers -------------------------------------------------- */

/* "/etc" matches "/etc" and "/etc/passwd", but not "/etcetera". */
static int path_is_under(const char *path, const char *dir)
{
    size_t length = strlen(dir);

    return strncmp(path, dir, length) == 0 &&
           (path[length] == '/' || path[length] == '\0');
}

static int under_any(const char *path, const char *const *dirs, size_t count)
{
    for (size_t i = 0; i < count; i++)
        if (path_is_under(path, dirs[i]))
            return 1;
    return 0;
}

static int is_expected_privileged(const char *path)
{
    const char *slash = strrchr(path, '/');
    const char *name = slash ? slash + 1 : path;

    for (size_t i = 0; i < COUNT(EXPECTED_PRIVILEGED); i++)
        if (strcmp(name, EXPECTED_PRIVILEGED[i]) == 0)
            return 1;
    return 0;
}

/* 1 if findings[i] is not NULL and no earlier finding has the same rule id. */
static int is_first_with_id(const Finding *const *findings, int i)
{
    const Finding *f = findings[i];

    if (f == NULL)
        return 0;

    const char *id = f->rule_id ? f->rule_id : "?";

    for (int j = 0; j < i; j++) {
        const Finding *earlier = findings[j];

        if (earlier != NULL &&
            strcmp(earlier->rule_id ? earlier->rule_id : "?", id) == 0)
            return 0;
    }
    return 1;
}

/* Collects the explanation. With list == NULL it does nothing. */
typedef struct {
    RiskFactor *list;
    int         max;
    int         count;
} FactorSink;

static void sink_add(FactorSink *sink, const char *code,
                     const char *description, int points)
{
    if (sink->list != NULL && sink->count < sink->max) {
        sink->list[sink->count].code = code;
        sink->list[sink->count].description = description;
        sink->list[sink->count].points = points;
        sink->count++;
    }
}

/* ---- levels --------------------------------------------------------- */

RiskLevel risk_level_from_score(int score)
{
    if (score >= RISK_HIGH_MIN)
        return RISK_HIGH;
    if (score >= RISK_MEDIUM_MIN)
        return RISK_MEDIUM;
    if (score >= 1)
        return RISK_LOW;
    return RISK_NONE;
}

const char *risk_level_name(RiskLevel level)
{
    switch (level) {
        case RISK_NONE:   return "NONE";
        case RISK_LOW:    return "LOW";
        case RISK_MEDIUM: return "MEDIUM";
        case RISK_HIGH:   return "HIGH";
    }
    return "UNKNOWN";
}

int risk_is_dangerous(RiskLevel level)
{
    return level >= RISK_MEDIUM;
}

int risk_rule_index(const char *rule_id)
{
    if (rule_id == NULL)
        return -1;

    for (int i = 0; i < RISK_RULE_COUNT; i++)
        if (strcmp(risk_rules[i].rule_id, rule_id) == 0)
            return i;
    return -1;
}

/* ---- scoring one file ----------------------------------------------- */

RiskResult risk_evaluate(const RiskInput *in,
                         RiskFactor *factors, int max_factors,
                         int *factor_count)
{
    RiskResult result = { 0, RISK_NONE };
    FactorSink sink = { factors, max_factors, 0 };
    unsigned hit = 0;      /* one bit per known rule that was found */
    int total = 0;
    int any = 0;

    if (factor_count != NULL)
        *factor_count = 0;
    if (in == NULL || in->findings == NULL)
        return result;

    /* Step 1: the points of every finding. A rule counts once. */
    for (int i = 0; i < in->finding_count; i++) {
        if (!is_first_with_id(in->findings, i))
            continue;

        const Finding *f = in->findings[i];
        int index = risk_rule_index(f->rule_id);
        int points;

        if (index >= 0) {
            points = risk_rules[index].points;
            hit |= BIT(index);
            sink_add(&sink, risk_rules[index].rule_id,
                     risk_rules[index].label, points);
        } else {
            /* A rule the table does not know yet: count it, do not ignore it. */
            points = RISK_UNKNOWN_RULE_POINTS;
            sink_add(&sink, f->rule_id ? f->rule_id : "?",
                     f->title ? f->title : "Unknown detection rule", points);
        }
        total += points;
        any = 1;
    }

    if (!any)
        return result;   /* nothing found: score 0, level NONE */

    /* Step 2: context adjustments. They only apply when a finding is there. */
    const char *path = in->path ? in->path : "";
    mode_t mode = in->mode;
    int suid_found = (hit & BIT(R_B003)) != 0;
    int sgid_found = (hit & BIT(R_B004)) != 0;

    /* C01: the program runs as root (SUID) or with the root group (SGID). */
    if ((suid_found && in->uid == 0) || (sgid_found && in->gid == 0)) {
        total += C01_ROOT_OWNED;
        sink_add(&sink, "C01",
                 "Privileged program owned by root (full system rights)",
                 C01_ROOT_OWNED);
    }

    /* C02: a write problem inside a system folder. */
    if ((hit & (BIT(R_B001) | BIT(R_A003) | BIT(R_A004))) &&
        under_any(path, CRITICAL_DIRS, COUNT(CRITICAL_DIRS))) {
        total += C02_CRITICAL_LOCATION;
        sink_add(&sink, "C02",
                 "System-critical location (/etc, /usr/bin, ...)",
                 C02_CRITICAL_LOCATION);
    }

    /* C03: a key/password file that everybody can read, or others can write. */
    if ((hit & BIT(R_A005)) && (mode & (S_IROTH | S_IWOTH | S_IWGRP))) {
        total += C03_SENSITIVE_OPEN;
        sink_add(&sink, "C03",
                 "Sensitive file readable by everyone or writable by others",
                 C03_SENSITIVE_OPEN);
    }

    /* C04: the usual SUID/SGID program of the system, in its usual folder. */
    if ((suid_found || sgid_found) && in->type == TYPE_FILE && in->uid == 0 &&
        !(mode & (S_IWGRP | S_IWOTH)) &&
        under_any(path, SYSTEM_BIN_DIRS, COUNT(SYSTEM_BIN_DIRS)) &&
        is_expected_privileged(path)) {
        total += C04_EXPECTED_BINARY;
        sink_add(&sink, "C04",
                 "Expected system program (standard name, root-owned, system folder)",
                 C04_EXPECTED_BINARY);
    }

    /* Step 3: anyone can replace a privileged program = direct escalation. */
    if ((hit & BIT(R_A001)) && total < F01_FLOOR) {
        sink_add(&sink, "F01",
                 "Floor: a privileged program that others can replace",
                 F01_FLOOR - total);
        total = F01_FLOOR;
    }

    /* Step 4: limit to 100. */
    if (total > RISK_SCORE_MAX) {
        sink_add(&sink, "CAP", "Score is limited to 100", RISK_SCORE_MAX - total);
        total = RISK_SCORE_MAX;
    }

    /* Step 5: a file with a finding is never reported as clean. */
    if (total < 1) {
        sink_add(&sink, "MIN", "At least LOW while a finding exists", 1 - total);
        total = 1;
    }

    result.score = total;
    result.level = risk_level_from_score(total);
    if (factor_count != NULL)
        *factor_count = sink.count;
    return result;
}

RiskResult risk_assess(const FileRecord *record, uid_t uid, gid_t gid)
{
    RiskResult none = { 0, RISK_NONE };

    if (record == NULL)
        return none;

    RiskInput in = {
        record->path, record->type, record->mode, uid, gid,
        record->findings, record->finding_count
    };
    return risk_evaluate(&in, NULL, 0, NULL);
}

/* ---- totals for a whole scan ---------------------------------------- */

void risk_summary_init(RiskSummary *summary)
{
    if (summary != NULL)
        memset(summary, 0, sizeof *summary);
}

void risk_summary_add(RiskSummary *summary,
                      const Finding *const *findings, int finding_count,
                      RiskResult result)
{
    if (summary == NULL)
        return;

    summary->total++;

    if ((unsigned)result.level < RISK_LEVEL_COUNT)
        summary->level_count[result.level]++;
    if (result.level != RISK_NONE)
        summary->with_findings++;
    if (risk_is_dangerous(result.level))
        summary->dangerous++;
    if (result.score > summary->max_score)
        summary->max_score = result.score;
    if (result.level > summary->overall)
        summary->overall = result.level;

    if (findings == NULL)
        return;

    for (int i = 0; i < finding_count; i++) {
        if (!is_first_with_id(findings, i))
            continue;

        int index = risk_rule_index(findings[i]->rule_id);

        if (index >= 0)
            summary->rule_hits[index]++;
        else
            summary->unknown_rule_hits++;
    }
}
