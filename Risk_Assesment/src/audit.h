/*
 * Integration layer: connects the tasks of Persons 1-7 into one scan.
 *
 *   folders        walked here (a small copy of the Person 1/2 traversal, see
 *                  the note in audit.c)
 *   Person 2/3     read_file_metadata()    src/metadata.c
 *   Person 4       analyze_permissions()   src/permission_analyzer.c
 *   Person 5/6     run_detection()         detection_engine_v3/
 *   Person 7       risk_assess()           risk.c
 *
 * Person 8 (report) and Persons 9/10 (GUI) can start from AuditResult:
 * the report loops over result.entries, the dashboard reads result.summary.
 *
 * audit_scan() blocks until the scan ends. In a GUI, run it in a worker
 * thread and use the progress callback (it can also cancel the scan).
 * Every .c file that includes this header needs, before any #include:
 *     #define _XOPEN_SOURCE 700
 * Needs a POSIX system (Linux / Kali / WSL).
 */
#ifndef AUDIT_H
#define AUDIT_H

#include <limits.h>
#include <stddef.h>
#include <sys/types.h>

#include "metadata.h"              /* FileMetadata, FileType  (Persons 2, 3) */
#include "permission_analyzer.h"   /* PermissionInfo          (Person 4)     */
#include "risk.h"                  /* RiskResult, RiskSummary, detection.h   */

/* Everything known about one file or directory. */
typedef struct {
    char          *path;                     /* absolute; owned by the AuditResult */
    DetType        type;
    mode_t         mode;                     /* st_mode */
    uid_t          uid;
    gid_t          gid;
    off_t          size;
    PermissionInfo perm;                     /* symbolic "rwsr-xr-x", suid, sgid, sticky */
    const Finding *findings[MAX_FINDINGS];   /* rule_id, title, reason, recommendation */
    int            finding_count;
    RiskResult     risk;                     /* score 0-100 + level */
} AuditEntry;

/* Kernel views whose permissions are set by the kernel, not by an admin
   (the attr files under /proc/<pid>/ are world-writable by design). They are not entered
   unless the scan starts inside them or include_pseudo_fs is set. */
#define AUDIT_PSEUDO_COUNT 2
extern const char *const audit_pseudo_dirs[AUDIT_PSEUDO_COUNT];   /* "/proc", "/sys" */

typedef struct {
    int store_clean;       /* 1: keep entries without findings too (uses more memory) */
    int verbose;           /* 1: print every unreadable path to stderr                */
    int include_pseudo_fs; /* 1: also scan /proc and /sys (very noisy)                */

    /* Called about every 200 entries and once at the end. `path` is only valid
       during the call. Return non-zero to cancel the scan. May be NULL. */
    int  (*progress)(const char *path, long scanned, void *user);
    void  *progress_user;
} AuditOptions;

typedef struct {
    AuditEntry *entries;       /* entries with findings (all, if store_clean) */
    size_t      count;
    size_t      capacity;

    RiskSummary summary;       /* totals over EVERYTHING that was scanned */
    char        root[PATH_MAX];/* the scanned folder, as an absolute path */

    long files;
    long directories;
    long symlinks;             /* seen, not followed, not scored */
    long others;               /* sockets, devices, FIFOs: seen, not scored */
    long errors;               /* paths that could not be read */
    int  pseudo_skipped[AUDIT_PSEUDO_COUNT];   /* 1 = audit_pseudo_dirs[i] was not entered */

    int  cancelled;            /* the progress callback stopped the scan */
    int  out_of_memory;        /* the scan stopped early: results are partial */
} AuditResult;

/* 0 = the scan ran (check .cancelled / .out_of_memory); -1 = it could not
   start, and errno says why (not a folder, no such path, ...). */
int  audit_scan(const char *root, const AuditOptions *options, AuditResult *result);

void audit_free(AuditResult *result);

/* Highest score first; the same score is ordered by path. */
void audit_sort_by_risk(AuditResult *result);

/* The reasons behind one entry's score (for a details panel or a report). */
RiskResult audit_entry_explain(const AuditEntry *entry,
                               RiskFactor *factors, int max_factors,
                               int *factor_count);

#endif
