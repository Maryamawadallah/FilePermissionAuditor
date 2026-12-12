/*
 * Risk Assessment - Task 4, Person 7.
 *
 *   Input : what the Detection Engine (Persons 5 and 6) found for one file,
 *           plus the owner (uid/gid) that Person 3's metadata reader gives.
 *   Output: a score from 0 to 100, a level (NONE / LOW / MEDIUM / HIGH),
 *           the list of reasons behind the score, and totals for a whole scan.
 *
 * Everything here is a pure function: no file access, no printing, no state
 * that changes. It is safe to call from a GUI thread or a worker thread.
 *
 * Every .c file that includes this header needs this line before any #include
 * (detection.h asks for it, otherwise -std=c17 fails):
 *     #define _XOPEN_SOURCE 700
 *
 * How the score is built is explained in RISK_ASSESSMENT.md.
 */
#ifndef RISK_H
#define RISK_H

#include <stddef.h>
#include <sys/types.h>

#include "detection.h"   /* FileRecord, Finding, DetType (Persons 5 and 6) */

/* ---- Levels --------------------------------------------------------- */

typedef enum {
    RISK_NONE   = 0,   /* no findings                */
    RISK_LOW    = 1,   /* score  1 - 39              */
    RISK_MEDIUM = 2,   /* score 40 - 69              */
    RISK_HIGH   = 3    /* score 70 - 100             */
} RiskLevel;

#define RISK_LEVEL_COUNT   4
#define RISK_MEDIUM_MIN   40
#define RISK_HIGH_MIN     70
#define RISK_SCORE_MAX   100

RiskLevel   risk_level_from_score(int score);
const char *risk_level_name(RiskLevel level);      /* "NONE" "LOW" "MEDIUM" "HIGH" */

/* "Dangerous file" = MEDIUM or HIGH. One place to change if the team decides
   otherwise; everything (summary, report, GUI) should call this function. */
int         risk_is_dangerous(RiskLevel level);

/* ---- Scoring one file ----------------------------------------------- */

typedef struct {
    int       score;   /* 0 .. 100 */
    RiskLevel level;
} RiskResult;

/* One line of the explanation. All factors of one file add up to its score. */
typedef struct {
    const char *code;         /* a detection rule ("B003") or an adjustment ("C01") */
    const char *description;
    int         points;       /* can be negative */
} RiskFactor;

#define RISK_MAX_FACTORS 24   /* 12 findings + 4 context + floor + cap + min fits */

/* Everything the scoring needs about one file. */
typedef struct {
    const char           *path;           /* absolute path (location rules need it) */
    DetType               type;
    mode_t                mode;           /* st_mode from lstat() */
    uid_t                 uid;            /* owner */
    gid_t                 gid;            /* group */
    const Finding *const *findings;       /* findings[0 .. finding_count-1] */
    int                   finding_count;
} RiskInput;

/*
 * The real function. If `factors` is not NULL it is filled with the
 * explanation (at most max_factors entries) and *factor_count says how many.
 * A file with no findings always gets score 0 / RISK_NONE.
 */
RiskResult risk_evaluate(const RiskInput *in,
                         RiskFactor *factors, int max_factors,
                         int *factor_count);

/* Shortcut for the usual case: a FileRecord that run_detection() has filled. */
RiskResult risk_assess(const FileRecord *record, uid_t uid, gid_t gid);

/* ---- The rule table (the weights live here) ------------------------- */

#define RISK_RULE_COUNT 11
#define RISK_UNKNOWN_RULE_POINTS 15   /* for a rule id this table does not know */

typedef struct {
    const char *rule_id;    /* same ids as the Detection Engine */
    int         points;
    const char *label;
} RiskRule;

extern const RiskRule risk_rules[RISK_RULE_COUNT];

int risk_rule_index(const char *rule_id);   /* position in risk_rules[], or -1 */

/* ---- Totals for a whole scan ---------------------------------------- */

typedef struct {
    long      total;                        /* everything assessed            */
    long      level_count[RISK_LEVEL_COUNT];/* index with a RiskLevel         */
    long      with_findings;                /* LOW + MEDIUM + HIGH            */
    long      dangerous;                    /* MEDIUM + HIGH                  */
    int       max_score;
    RiskLevel overall;                      /* the worst level seen           */
    long      rule_hits[RISK_RULE_COUNT];   /* files hit by each rule         */
    long      unknown_rule_hits;            /* findings with an unknown id    */
} RiskSummary;

void risk_summary_init(RiskSummary *summary);
void risk_summary_add(RiskSummary *summary,
                      const Finding *const *findings, int finding_count,
                      RiskResult result);

#endif
