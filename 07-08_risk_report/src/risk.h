#ifndef RISK_H
#define RISK_H

#include <stddef.h>
#include <sys/types.h>

#include "detection.h"


/* Risk bands derived from the 0-100 score. */
typedef enum {
    RISK_NONE   = 0,
    RISK_LOW    = 1,
    RISK_MEDIUM = 2,
    RISK_HIGH   = 3
} RiskLevel;

#define RISK_LEVEL_COUNT   4
#define RISK_MEDIUM_MIN   40
#define RISK_HIGH_MIN     70
#define RISK_SCORE_MAX   100

RiskLevel   risk_level_from_score(int score);
const char *risk_level_name(RiskLevel level);

int         risk_is_dangerous(RiskLevel level);


/* Final score and its risk band. */
typedef struct {
    int       score;
    RiskLevel level;
} RiskResult;

/* One line in the --explain score breakdown. */
typedef struct {
    const char *code;
    const char *description;
    int         points;
} RiskFactor;

#define RISK_MAX_FACTORS 24

/* Inputs for scoring one scanned item. */
typedef struct {
    const char           *path;
    DetType               type;
    mode_t                mode;
    uid_t                 uid;
    gid_t                 gid;
    const Finding *const *findings;
    int                   finding_count;
} RiskInput;

RiskResult risk_evaluate(const RiskInput *in,
                         RiskFactor *factors, int max_factors,
                         int *factor_count);

RiskResult risk_assess(const FileRecord *record, uid_t uid, gid_t gid);


#define RISK_RULE_COUNT 14
#define RISK_UNKNOWN_RULE_POINTS 15

/* Rule table entry: id, weight in points, and display label. */
typedef struct {
    const char *rule_id;
    int         points;
    const char *label;
} RiskRule;

extern const RiskRule risk_rules[RISK_RULE_COUNT];

int risk_rule_index(const char *rule_id);


/* Totals collected across a whole scan. */
typedef struct {
    long      total;
    long      level_count[RISK_LEVEL_COUNT];
    long      with_findings;
    long      dangerous;
    int       max_score;
    RiskLevel overall;
    long      rule_hits[RISK_RULE_COUNT];
    long      unknown_rule_hits;
} RiskSummary;

void risk_summary_init(RiskSummary *summary);
void risk_summary_add(RiskSummary *summary,
                      const Finding *const *findings, int finding_count,
                      RiskResult result);

#endif
