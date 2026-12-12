/*
 * Integration layer: one scan = folder walk + metadata + permissions +
 * detection + risk, for every file and directory.
 *
 * NOTE for the team: scanner.c (Persons 1/2) keeps its traversal inside a
 * static function that prints directly, so it cannot be called from here
 * without changing their file. This file therefore has its own small copy of
 * the same idea (opendir/readdir, lstat, never follow symlinks). When the
 * team is ready, replace walk() with a call into scanner.c.
 */
#define _XOPEN_SOURCE 700   /* needed by detection.h with -std=c17 */

#ifdef _WIN32
#error "audit.c needs a POSIX system (Linux, Kali, WSL): the SUID/SGID bits and uid/gid do not exist on native Windows."
#endif

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "audit.h"

#define PROGRESS_STEP 200

const char *const audit_pseudo_dirs[AUDIT_PSEUDO_COUNT] = { "/proc", "/sys" };

typedef struct {
    AuditResult        *result;
    const AuditOptions *options;
    const char         *root;             /* the scanned folder, absolute */
    char                path[PATH_MAX];   /* the path being visited, shared by all levels */
    size_t              length;
    long                since_progress;
    int                 stop;             /* out of memory, or cancelled */
} Walker;

static DetType to_det_type(FileType type)
{
    switch (type) {
        case FS_FILE:           return TYPE_FILE;
        case FS_DIRECTORY:      return TYPE_DIRECTORY;
        case FS_SYMLINK:
        case FS_BROKEN_SYMLINK: return TYPE_SYMLINK;
        default:                return TYPE_OTHER;
    }
}

/* "/proc" matches "/proc" and "/proc/1", but not "/procedure". */
static int path_is_under(const char *path, const char *dir)
{
    size_t length = strlen(dir);

    return strncmp(path, dir, length) == 0 &&
           (path[length] == '/' || path[length] == '\0');
}

/* Should visit() stay out of this directory? (a kernel view, see audit.h) */
static int is_skipped_pseudo_dir(Walker *w)
{
    if (w->options->include_pseudo_fs)
        return 0;

    for (int i = 0; i < AUDIT_PSEUDO_COUNT; i++) {
        if (strcmp(w->path, audit_pseudo_dirs[i]) != 0)
            continue;

        /* The user pointed the scan inside it on purpose: respect that. */
        if (path_is_under(w->root, audit_pseudo_dirs[i]))
            return 0;

        w->result->pseudo_skipped[i] = 1;
        return 1;
    }
    return 0;
}

static void note_error(Walker *w, const char *path, int error)
{
    w->result->errors++;
    if (w->options->verbose)
        fprintf(stderr, "[!] %s: %s\n", path, strerror(error));
}

static void report_progress(Walker *w)
{
    if (w->options->progress == NULL)
        return;

    if (w->options->progress(w->path, w->result->summary.total,
                             w->options->progress_user) != 0) {
        w->result->cancelled = 1;
        w->stop = 1;
    }
}

static int store_entry(const Walker *w, const FileRecord *record,
                       const FileMetadata *metadata, const PermissionInfo *perm,
                       RiskResult risk)
{
    AuditResult *result = w->result;

    if (result->count == result->capacity) {
        size_t capacity = result->capacity ? result->capacity * 2 : 64;
        AuditEntry *grown = realloc(result->entries, capacity * sizeof *grown);

        if (grown == NULL)
            return -1;
        result->entries = grown;
        result->capacity = capacity;
    }

    AuditEntry *entry = &result->entries[result->count];

    memset(entry, 0, sizeof *entry);
    entry->path = strdup(w->path);
    if (entry->path == NULL)
        return -1;

    entry->type = record->type;
    entry->mode = metadata->mode;
    entry->uid = metadata->uid;
    entry->gid = metadata->gid;
    entry->size = metadata->size;
    entry->perm = *perm;
    entry->finding_count = record->finding_count;
    memcpy(entry->findings, record->findings, sizeof entry->findings);
    entry->risk = risk;

    result->count++;
    return 0;
}

/*
 * One path: metadata -> permissions -> detection -> risk.
 * Returns 1 if it is a directory that the caller should walk into.
 */
static int visit(Walker *w)
{
    AuditResult *result = w->result;
    FileMetadata metadata;
    PermissionInfo perm;
    FileRecord record;
    int error = 0;

    if (read_file_metadata(w->path, &metadata, &error) != 0) {   /* Person 3 */
        note_error(w, w->path, error);
        return 0;
    }

    (void)analyze_permissions(metadata.mode, &perm);             /* Person 4 */

    DetType type = to_det_type(metadata.type);

    switch (type) {
        case TYPE_FILE:      result->files++;       break;
        case TYPE_DIRECTORY: result->directories++; break;
        case TYPE_SYMLINK:   result->symlinks++;    break;
        case TYPE_OTHER:     result->others++;      break;
    }

    memset(&record, 0, sizeof record);
    snprintf(record.path, sizeof record.path, "%s", w->path);
    record.type = type;
    record.mode = metadata.mode;
    run_detection(&record);                                      /* Persons 5, 6 */

    RiskResult risk = risk_assess(&record, metadata.uid, metadata.gid);   /* Person 7 */
    risk_summary_add(&result->summary, record.findings, record.finding_count, risk);

    if (risk.level != RISK_NONE || w->options->store_clean) {
        if (store_entry(w, &record, &metadata, &perm, risk) != 0) {
            result->out_of_memory = 1;
            w->stop = 1;
            return 0;
        }
    }

    if (++w->since_progress >= PROGRESS_STEP) {
        w->since_progress = 0;
        report_progress(w);
    }

    return type == TYPE_DIRECTORY && !w->stop && !is_skipped_pseudo_dir(w);
}

/* w->path is a directory: visit everything inside it. */
static void walk(Walker *w)
{
    DIR *dir = opendir(w->path);

    if (dir == NULL) {
        note_error(w, w->path, errno);
        return;
    }

    size_t base = w->length;
    struct dirent *entry;

    while (!w->stop && (entry = readdir(dir)) != NULL) {
        const char *name = entry->d_name;

        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
            continue;

        size_t name_length = strlen(name);
        size_t start = base;
        int need_slash = (base == 0 || w->path[base - 1] != '/');   /* "/" already has one */

        if (start + (size_t)need_slash + name_length >= sizeof w->path) {
            note_error(w, w->path, ENAMETOOLONG);
            continue;
        }

        if (need_slash)
            w->path[start++] = '/';
        memcpy(w->path + start, name, name_length + 1);
        w->length = start + name_length;

        if (visit(w))
            walk(w);

        w->length = base;          /* go back to the folder path */
        w->path[base] = '\0';
    }

    closedir(dir);
}

int audit_scan(const char *root, const AuditOptions *options, AuditResult *result)
{
    static const AuditOptions no_options = { 0, 0, 0, NULL, NULL };
    char resolved[PATH_MAX];
    struct stat info;

    if (result == NULL) {
        errno = EINVAL;
        return -1;
    }

    memset(result, 0, sizeof *result);
    risk_summary_init(&result->summary);

    if (root == NULL || root[0] == '\0') {
        errno = EINVAL;
        return -1;
    }

    /* The detection rules compare absolute paths (/tmp/, /etc/shadow ...). */
    if (realpath(root, resolved) == NULL)
        return -1;
    if (stat(resolved, &info) != 0)
        return -1;
    if (!S_ISDIR(info.st_mode)) {
        errno = ENOTDIR;
        return -1;
    }

    snprintf(result->root, sizeof result->root, "%s", resolved);

    Walker w;

    memset(&w, 0, sizeof w);
    w.result = result;
    w.options = options ? options : &no_options;
    w.root = result->root;
    w.length = strlen(resolved);
    memcpy(w.path, resolved, w.length + 1);

    if (visit(&w))      /* the folder itself counts too: it can be world-writable */
        walk(&w);

    if (!w.stop)
        report_progress(&w);

    return 0;
}

void audit_free(AuditResult *result)
{
    if (result == NULL)
        return;

    for (size_t i = 0; i < result->count; i++)
        free(result->entries[i].path);
    free(result->entries);
    memset(result, 0, sizeof *result);
}

static int compare_by_risk(const void *a, const void *b)
{
    const AuditEntry *x = a;
    const AuditEntry *y = b;

    if (x->risk.score != y->risk.score)
        return y->risk.score - x->risk.score;
    return strcmp(x->path, y->path);
}

void audit_sort_by_risk(AuditResult *result)
{
    if (result != NULL && result->count > 1)
        qsort(result->entries, result->count, sizeof *result->entries, compare_by_risk);
}

RiskResult audit_entry_explain(const AuditEntry *entry,
                               RiskFactor *factors, int max_factors,
                               int *factor_count)
{
    RiskResult none = { 0, RISK_NONE };

    if (factor_count != NULL)
        *factor_count = 0;
    if (entry == NULL)
        return none;

    RiskInput in = {
        entry->path, entry->type, entry->mode, entry->uid, entry->gid,
        entry->findings, entry->finding_count
    };
    return risk_evaluate(&in, factors, max_factors, factor_count);
}
