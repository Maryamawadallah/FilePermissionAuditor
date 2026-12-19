#define _XOPEN_SOURCE 700
#include <string.h>
#include "risk.h"
/* COUNT: number of items in a fixed-size array. */
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
/* BIT: set one bit in an integer, used as a set of rule hits. */
#define BIT(rule) (1u << (rule))

/* ---- Rule table ---- */
enum { B001, B002, B003, B004, B005, A001, A002, A003, A004, A005, A006, A007, A008, A010 };
/* _Static_assert: compile-time check; the build fails if it is false. */
_Static_assert(A010 + 1 == RISK_RULE_COUNT, "risk_rules[] and RISK_RULE_COUNT differ");
/* #id turns the enum name into a string, e.g. B001 becomes "B001". */
#define R(id, pts, label) [id] = { #id, pts, label }
const RiskRule risk_rules[RISK_RULE_COUNT] = {
    R(B001, 40, "World-writable"), R(B002, 10, "World-writable directory with sticky bit"), R(B003, 35, "SUID bit set"), R(B004, 25, "SGID bit set on a file"),
    R(B005, 10, "SGID bit set on a directory"), R(A001, 40, "Writable SUID/SGID file"), R(A002, 35, "SUID/SGID file in unsafe location"), R(A003, 25, "World-writable directory without sticky bit"),
    R(A004, 30, "World-writable executable"), R(A005, 45, "Exposed sensitive file"), R(A006, 10, "Group/others have more access than owner"), R(A007, 50, "Writable system account file"),
    R(A008, 25, "Hidden SUID/SGID file"), R(A010, 20, "World-writable parent directory"),
};
#undef R

/* ---- Context adjustments and score limits ---- */
enum { C01_ROOT_OWNED = 10, C02_CRITICAL_LOCATION = 10, C03_SENSITIVE_OPEN = 25, C04_EXPECTED_BINARY = -20, F01_FLOOR = 85 };
static const char *const CRITICAL_DIRS[] = { "/etc", "/boot", "/root", "/bin", "/sbin", "/lib", "/lib64", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/libexec", "/usr/local/bin", "/usr/local/sbin" };
static const char *const SYSTEM_BIN_DIRS[] = { "/bin", "/sbin", "/lib", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/libexec" };
static const char *const EXPECTED_PRIVILEGED[] = {
    "su", "sudo", "passwd", "chsh", "chfn", "gpasswd", "newgrp", "mount", "umount", "ping", "ping6", "fusermount", "fusermount3", "chage", "expiry", "unix_chkpwd",
    "pam_extrausers_chkpwd", "crontab", "ssh-agent", "ssh-keysign", "wall", "write", "write.ul", "dotlockfile", "Xorg.wrap", "dbus-daemon-launch-helper", "polkit-agent-helper-1", "ntfs-3g"
};

/* ---- Helper functions ---- */
/* Check if a path is inside one of the listed directories. */
static int under_any(const char *path, const char *const *dirs, size_t count)
{
    /* strlen: string length; strncmp: compare only the first n characters. */
    for (size_t i = 0; i < count; i++) { size_t n = strlen(dirs[i]); if (strncmp(path, dirs[i], n) == 0 && (path[n] == '/' || path[n] == '\0')) return 1; }
    return 0;
}
/* Check if this finding is the first with its rule id. */
static int is_first_with_id(const Finding *const *f, int i)
{
    const char *id = f[i] && f[i]->rule_id ? f[i]->rule_id : "?";
    if (f[i] == NULL) return 0;
    /* strcmp: compare two whole strings; 0 means they are equal. */
    for (int j = 0; j < i; j++) if (f[j] && strcmp(f[j]->rule_id ? f[j]->rule_id : "?", id) == 0) return 0;
    return 1;
}
/* Add one score factor if the output buffer has room. */
static void add_factor(RiskFactor *list, int max, int *count, const char *code, const char *text, int points)
{
    if (list != NULL && *count < max) list[(*count)++] = (RiskFactor){ code, text, points };
}

/* ---- Risk level functions ---- */
/* Convert a numeric score to a risk level. */
RiskLevel risk_level_from_score(int score) { return score >= RISK_HIGH_MIN ? RISK_HIGH : score >= RISK_MEDIUM_MIN ? RISK_MEDIUM : score >= 1 ? RISK_LOW : RISK_NONE; }
/* Return the display name of a risk level. */
const char *risk_level_name(RiskLevel level)
{
    static const char *const names[] = { "NONE", "LOW", "MEDIUM", "HIGH" };
    return (unsigned)level < RISK_LEVEL_COUNT ? names[level] : "UNKNOWN";
}
/* Check if a risk level is dangerous (MEDIUM or HIGH). */
int risk_is_dangerous(RiskLevel level) { return level >= RISK_MEDIUM; }
/* Find a rule id in the rule table, or return -1. */
int risk_rule_index(const char *rule_id)
{
    for (int i = 0; rule_id != NULL && i < RISK_RULE_COUNT; i++) if (strcmp(risk_rules[i].rule_id, rule_id) == 0) return i;
    return -1;
}

/* ---- Score calculation ---- */
/* Calculate the score and explanation factors for one item. */
RiskResult risk_evaluate(const RiskInput *in, RiskFactor *factors, int max_factors, int *factor_count)
{
    RiskResult result = { 0, RISK_NONE };
    unsigned hit = 0; int total = 0, any = 0, shown = 0;
    if (factor_count != NULL) *factor_count = 0;
    if (in == NULL || in->findings == NULL) return result;
#define FACTOR(code, text, pts) add_factor(factors, max_factors, &shown, code, text, pts)
#define ADD(cond, pts, code, text) do { if (cond) { total += (pts); FACTOR(code, text, pts); } } while (0)
    /* Count each rule id only once. */
    for (int i = 0; i < in->finding_count; i++) {
        const Finding *f = in->findings[i]; int index;
        if (!is_first_with_id(in->findings, i)) continue;
        index = risk_rule_index(f->rule_id);
        if (index >= 0) { hit |= BIT(index); total += risk_rules[index].points;
            FACTOR(risk_rules[index].rule_id, risk_rules[index].label, risk_rules[index].points); }
        else { total += RISK_UNKNOWN_RULE_POINTS;
            FACTOR(f->rule_id ? f->rule_id : "?", f->title ? f->title : "Unknown detection rule", RISK_UNKNOWN_RULE_POINTS); }
        any = 1;
    }
    if (!any) return result;
    /* strrchr: find the last '/' so name points to the file name only. */
    const char *path = in->path ? in->path : "", *slash = strrchr(path, '/'), *name = slash ? slash + 1 : path;
    mode_t mode = in->mode;
    int suid = (hit & BIT(B003)) != 0, sgid = (hit & BIT(B004)) != 0, expected = 0;
    for (size_t i = 0; i < COUNT(EXPECTED_PRIVILEGED); i++) if (strcmp(name, EXPECTED_PRIVILEGED[i]) == 0) { expected = 1; break; }
    ADD((suid && in->uid == 0) || (sgid && in->gid == 0), C01_ROOT_OWNED, "C01", "Privileged program owned by root (full system rights)");
    ADD((hit & (BIT(B001) | BIT(A003) | BIT(A004))) && under_any(path, CRITICAL_DIRS, COUNT(CRITICAL_DIRS)), C02_CRITICAL_LOCATION, "C02", "System-critical location (/etc, /usr/bin, ...)");
    /* S_IROTH/S_IWOTH/S_IWGRP: read/write permission bits for other and group. */
    ADD((hit & BIT(A005)) && (mode & (S_IROTH | S_IWOTH | S_IWGRP)), C03_SENSITIVE_OPEN, "C03", "Sensitive file readable by everyone or writable by others");
    ADD((suid || sgid) && in->type == TYPE_FILE && in->uid == 0 && !(mode & (S_IWGRP | S_IWOTH)) &&
        under_any(path, SYSTEM_BIN_DIRS, COUNT(SYSTEM_BIN_DIRS)) && expected, C04_EXPECTED_BINARY, "C04", "Expected system program (standard name, root-owned, system folder)");
    /* Apply the writable-SUID floor, 100 cap, and minimum for any finding. */
    if ((hit & BIT(A001)) && total < F01_FLOOR) { FACTOR("F01", "Floor: a privileged program that others can replace", F01_FLOOR - total); total = F01_FLOOR; }
    if (total > RISK_SCORE_MAX) { FACTOR("CAP", "Score is limited to 100", RISK_SCORE_MAX - total); total = RISK_SCORE_MAX; }
    if (total < 1) { FACTOR("MIN", "At least LOW while a finding exists", 1 - total); total = 1; }
#undef ADD
#undef FACTOR
    result.score = total; result.level = risk_level_from_score(total);
    if (factor_count != NULL) *factor_count = shown;
    return result;
}
/* Score one file record using its findings and owner. */
RiskResult risk_assess(const FileRecord *record, uid_t uid, gid_t gid)
{
    if (record == NULL) return (RiskResult){ 0, RISK_NONE };
    /* (RiskInput){...}: compound literal, a temporary struct value. */
    return risk_evaluate(&(RiskInput){ record->path, record->type, record->mode, uid, gid, record->findings, record->finding_count }, NULL, 0, NULL);
}

/* ---- Scan summary ---- */
/* Reset a scan summary to zero. */
/* memset: fill a memory block with zero bytes. */
void risk_summary_init(RiskSummary *summary) { if (summary != NULL) memset(summary, 0, sizeof *summary); }
/* Add one scored item and its findings to the summary. */
void risk_summary_add(RiskSummary *summary, const Finding *const *findings, int finding_count, RiskResult result)
{
    if (summary == NULL) return;
    summary->total++;
    if ((unsigned)result.level < RISK_LEVEL_COUNT) summary->level_count[result.level]++;
    summary->with_findings += result.level != RISK_NONE;
    summary->dangerous += risk_is_dangerous(result.level);
    if (result.score > summary->max_score) summary->max_score = result.score;
    if (result.level > summary->overall) summary->overall = result.level;
    if (findings == NULL) return;
    for (int i = 0; i < finding_count; i++) {
        if (!is_first_with_id(findings, i)) continue;
        int index = risk_rule_index(findings[i]->rule_id);
        if (index >= 0) summary->rule_hits[index]++; else summary->unknown_rule_hits++;
    }
}
