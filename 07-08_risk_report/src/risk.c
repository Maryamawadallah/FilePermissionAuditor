#define _XOPEN_SOURCE 700

#include <string.h>

#include "risk.h"

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define BIT(rule) (1u << (rule))

/* ---- Rule table ---- */
enum {
    R_B001, R_B002, R_B003, R_B004, R_B005,
    R_A001, R_A002, R_A003, R_A004, R_A005, R_A006, R_A007, R_A008, R_A010
};
_Static_assert(R_A010 + 1 == RISK_RULE_COUNT, "risk_rules[] and RISK_RULE_COUNT differ");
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
    [R_A010] = { "A010", 20, "World-writable parent directory" },
};

/* ---- Context adjustments and score limits ---- */
#define C01_ROOT_OWNED          10
#define C02_CRITICAL_LOCATION   10
#define C03_SENSITIVE_OPEN      25
#define C04_EXPECTED_BINARY   (-20)
#define F01_FLOOR               85

static const char *const CRITICAL_DIRS[] = {
    "/etc", "/boot", "/root", "/bin", "/sbin", "/lib", "/lib64",
    "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/libexec",
    "/usr/local/bin", "/usr/local/sbin"
};
static const char *const SYSTEM_BIN_DIRS[] = {
    "/bin", "/sbin", "/lib", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/libexec"
};
static const char *const EXPECTED_PRIVILEGED[] = {
    "su", "sudo", "passwd", "chsh", "chfn", "gpasswd", "newgrp",
    "mount", "umount", "ping", "ping6", "fusermount", "fusermount3",
    "chage", "expiry", "unix_chkpwd", "pam_extrausers_chkpwd",
    "crontab", "ssh-agent", "ssh-keysign", "wall", "write", "write.ul",
    "dotlockfile", "Xorg.wrap", "dbus-daemon-launch-helper",
    "polkit-agent-helper-1", "ntfs-3g"
};

/* ---- Helper functions ---- */
/* Check if a path is inside one of the listed directories. */
static int under_any(const char *path, const char *const *dirs, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        size_t length = strlen(dirs[i]);

        if (strncmp(path, dirs[i], length) == 0 &&
            (path[length] == '/' || path[length] == '\0'))
            return 1;
    }
    return 0;
}
/* Check if a file name is a known system program. */
static int is_expected_privileged(const char *path)
{
    const char *slash = strrchr(path, '/');
    const char *name = slash ? slash + 1 : path;

    for (size_t i = 0; i < COUNT(EXPECTED_PRIVILEGED); i++)
        if (strcmp(name, EXPECTED_PRIVILEGED[i]) == 0)
            return 1;
    return 0;
}
/* Check if this finding is the first with its rule id. */
static int is_first_with_id(const Finding *const *findings, int i)
{
    const Finding *f = findings[i];
    const char *id = f && f->rule_id ? f->rule_id : "?";

    if (f == NULL)
        return 0;
    for (int j = 0; j < i; j++)
        if (findings[j] != NULL &&
            strcmp(findings[j]->rule_id ? findings[j]->rule_id : "?", id) == 0)
            return 0;
    return 1;
}
/* Add one score factor if the output buffer has room. */
static void add_factor(RiskFactor *list, int max, int *count, const char *code,
                       const char *description, int points)
{
    if (list != NULL && *count < max)
        list[(*count)++] = (RiskFactor){ code, description, points };
}

/* ---- Risk level functions ---- */
/* Convert a numeric score to a risk level. */
RiskLevel risk_level_from_score(int score)
{
    if (score >= RISK_HIGH_MIN)
        return RISK_HIGH;
    if (score >= RISK_MEDIUM_MIN)
        return RISK_MEDIUM;
    return score >= 1 ? RISK_LOW : RISK_NONE;
}
/* Return the display name of a risk level. */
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
/* Check if a risk level is dangerous (MEDIUM or HIGH). */
int risk_is_dangerous(RiskLevel level)
{
    return level >= RISK_MEDIUM;
}
/* Find a rule id in the rule table, or return -1. */
int risk_rule_index(const char *rule_id)
{
    if (rule_id == NULL)
        return -1;
    for (int i = 0; i < RISK_RULE_COUNT; i++)
        if (strcmp(risk_rules[i].rule_id, rule_id) == 0)
            return i;
    return -1;
}

/* ---- Score calculation ---- */
/* Calculate the score and explanation factors for one item. */
RiskResult risk_evaluate(const RiskInput *in, RiskFactor *factors,
                         int max_factors, int *factor_count)
{
    RiskResult result = { 0, RISK_NONE };
    unsigned hit = 0;
    int total = 0, any = 0, shown = 0;

    if (factor_count != NULL)
        *factor_count = 0;
    if (in == NULL || in->findings == NULL)
        return result;

#define FACTOR(code, text, pts) add_factor(factors, max_factors, &shown, code, text, pts)

    /* Count each rule id only once. */
    for (int i = 0; i < in->finding_count; i++) {
        const Finding *f = in->findings[i];
        int index;

        if (!is_first_with_id(in->findings, i))
            continue;
        index = risk_rule_index(f->rule_id);
        if (index >= 0) {
            hit |= BIT(index);
            total += risk_rules[index].points;
            FACTOR(risk_rules[index].rule_id, risk_rules[index].label,
                   risk_rules[index].points);
        } else {
            total += RISK_UNKNOWN_RULE_POINTS;
            FACTOR(f->rule_id ? f->rule_id : "?",
                   f->title ? f->title : "Unknown detection rule",
                   RISK_UNKNOWN_RULE_POINTS);
        }
        any = 1;
    }
    if (!any)
        return result;

    const char *path = in->path ? in->path : "";
    mode_t mode = in->mode;
    int suid = (hit & BIT(R_B003)) != 0, sgid = (hit & BIT(R_B004)) != 0;

    if ((suid && in->uid == 0) || (sgid && in->gid == 0)) {
        total += C01_ROOT_OWNED;
        FACTOR("C01", "Privileged program owned by root (full system rights)",
               C01_ROOT_OWNED);
    }
    if ((hit & (BIT(R_B001) | BIT(R_A003) | BIT(R_A004))) &&
        under_any(path, CRITICAL_DIRS, COUNT(CRITICAL_DIRS))) {
        total += C02_CRITICAL_LOCATION;
        FACTOR("C02", "System-critical location (/etc, /usr/bin, ...)",
               C02_CRITICAL_LOCATION);
    }
    if ((hit & BIT(R_A005)) && (mode & (S_IROTH | S_IWOTH | S_IWGRP))) {
        total += C03_SENSITIVE_OPEN;
        FACTOR("C03", "Sensitive file readable by everyone or writable by others",
               C03_SENSITIVE_OPEN);
    }
    if ((suid || sgid) && in->type == TYPE_FILE && in->uid == 0 &&
        !(mode & (S_IWGRP | S_IWOTH)) &&
        under_any(path, SYSTEM_BIN_DIRS, COUNT(SYSTEM_BIN_DIRS)) &&
        is_expected_privileged(path)) {
        total += C04_EXPECTED_BINARY;
        FACTOR("C04", "Expected system program (standard name, root-owned, system folder)",
               C04_EXPECTED_BINARY);
    }

    /* Apply the writable-SUID floor, 100 cap, and minimum for any finding. */
    if ((hit & BIT(R_A001)) && total < F01_FLOOR) {
        FACTOR("F01", "Floor: a privileged program that others can replace",
               F01_FLOOR - total);
        total = F01_FLOOR;
    }
    if (total > RISK_SCORE_MAX) {
        FACTOR("CAP", "Score is limited to 100", RISK_SCORE_MAX - total);
        total = RISK_SCORE_MAX;
    }
    if (total < 1) {
        FACTOR("MIN", "At least LOW while a finding exists", 1 - total);
        total = 1;
    }
#undef FACTOR

    result.score = total;
    result.level = risk_level_from_score(total);
    if (factor_count != NULL)
        *factor_count = shown;
    return result;
}
/* Score one file record using its findings and owner. */
RiskResult risk_assess(const FileRecord *record, uid_t uid, gid_t gid)
{
    RiskInput in;

    if (record == NULL)
        return (RiskResult){ 0, RISK_NONE };
    in = (RiskInput){ record->path, record->type, record->mode, uid, gid,
                      record->findings, record->finding_count };
    return risk_evaluate(&in, NULL, 0, NULL);
}

/* ---- Scan summary ---- */
/* Reset a scan summary to zero. */
void risk_summary_init(RiskSummary *summary)
{
    if (summary != NULL)
        memset(summary, 0, sizeof *summary);
}
/* Add one scored item and its findings to the summary. */
void risk_summary_add(RiskSummary *summary, const Finding *const *findings,
                      int finding_count, RiskResult result)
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
        int index;

        if (!is_first_with_id(findings, i))
            continue;
        index = risk_rule_index(findings[i]->rule_id);
        if (index >= 0)
            summary->rule_hits[index]++;
        else
            summary->unknown_rule_hits++;
    }
}
