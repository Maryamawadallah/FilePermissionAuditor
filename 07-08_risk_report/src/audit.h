#ifndef AUDIT_H
#define AUDIT_H
#include <limits.h>
#include <stddef.h>
#include <sys/types.h>
#include "metadata.h"
#include "permission_analyzer.h"
#include "risk.h"
/* ---- Data structures ---- */
/* One stored scan result: metadata, findings, and risk score. */
typedef struct {
    /* mode_t: permission bits; uid_t/gid_t: owner IDs; off_t: file size type. */
    char *path; DetType type; mode_t mode; uid_t uid; gid_t gid; off_t size; PermissionInfo perm;
    const Finding *findings[MAX_FINDINGS]; int finding_count; RiskResult risk;
} AuditEntry;
#define AUDIT_PSEUDO_COUNT 2
/* extern: the array is defined in audit.c and declared here for other files. */
extern const char *const audit_pseudo_dirs[AUDIT_PSEUDO_COUNT];
/* Options controlling clean-entry storage, errors, and progress callbacks. */
typedef struct {
    int store_clean, verbose, include_pseudo_fs;
    /* function pointer: called during the scan to report progress. */
    int (*progress)(const char *path, long scanned, void *user); void *progress_user;
} AuditOptions;
/* Complete result returned by audit_scan(). */
typedef struct {
    /* size_t: unsigned type used for counts and array sizes. */
    AuditEntry *entries; size_t count, capacity; RiskSummary summary; char root[PATH_MAX];
    long files, directories, symlinks, others, errors; int pseudo_skipped[AUDIT_PSEUDO_COUNT];
    int cancelled, out_of_memory;
} AuditResult;
/* ---- Public API ---- */
/* Scan a directory tree and score every item. */
int audit_scan(const char *root, const AuditOptions *options, AuditResult *result);
/* Release all memory owned by a scan result. */
void audit_free(AuditResult *result);
/* Sort stored entries from highest risk score to lowest. */
void audit_sort_by_risk(AuditResult *result);
/* Add A010 when an ancestor is world-writable without the sticky bit. */
void add_ancestor_exposure(const char *root, FileRecord *record);
/* Rebuild the score breakdown for one stored entry. */
RiskResult audit_entry_explain(const AuditEntry *entry, RiskFactor *factors, int max_factors, int *factor_count);
#endif
