#ifndef AUDIT_H
#define AUDIT_H

#include <limits.h>
#include <stddef.h>
#include <sys/types.h>

#include "metadata.h"
#include "permission_analyzer.h"
#include "risk.h"

typedef struct {
    char          *path;
    DetType        type;
    mode_t         mode;
    uid_t          uid;
    gid_t          gid;
    off_t          size;
    PermissionInfo perm;
    const Finding *findings[MAX_FINDINGS];
    int            finding_count;
    RiskResult     risk;
} AuditEntry;

#define AUDIT_PSEUDO_COUNT 2
extern const char *const audit_pseudo_dirs[AUDIT_PSEUDO_COUNT];

typedef struct {
    int store_clean;
    int verbose;
    int include_pseudo_fs;

    int  (*progress)(const char *path, long scanned, void *user);
    void  *progress_user;
} AuditOptions;

typedef struct {
    AuditEntry *entries;
    size_t      count;
    size_t      capacity;

    RiskSummary summary;
    char        root[PATH_MAX];

    long files;
    long directories;
    long symlinks;
    long others;
    long errors;
    int  pseudo_skipped[AUDIT_PSEUDO_COUNT];

    int  cancelled;
    int  out_of_memory;
} AuditResult;

int  audit_scan(const char *root, const AuditOptions *options, AuditResult *result);

void audit_free(AuditResult *result);

void audit_sort_by_risk(AuditResult *result);

void add_ancestor_exposure(const char *root, FileRecord *record);

RiskResult audit_entry_explain(const AuditEntry *entry,
                               RiskFactor *factors, int max_factors,
                               int *factor_count);

#endif
