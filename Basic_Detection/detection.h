/*
 * Detection Engine - Person 5 and Person 6.
 *   Input:  path, type and mode of one file.
 *   Output: the security findings of that file.
 *
 * Every .c file that includes this header needs this line before any #include,
 * otherwise -std=c17 fails:   #define _XOPEN_SOURCE 700
 */
#ifndef DETECTION_H
#define DETECTION_H

#include <limits.h>
#include <sys/stat.h>
#include <sys/types.h>

#define MAX_FINDINGS 12

typedef enum { TYPE_FILE, TYPE_DIRECTORY, TYPE_SYMLINK, TYPE_OTHER } DetType;  /* not "FileType": that name is used by file_system.h */

/* One security problem. */
typedef struct {
    const char *rule_id;
    const char *title;
    const char *reason;
    const char *recommendation;
} Finding;

/* One file or directory. Set it to zero ( = {0} ) before filling it. */
typedef struct {
    /* Input */
    char     path[PATH_MAX];   /* absolute path */
    DetType  type;
    mode_t   mode;             /* st_mode from lstat() */

    /* Output */
    const Finding *findings[MAX_FINDINGS];
    int finding_count;
} FileRecord;

void run_detection(FileRecord *record);    /* the engine: runs both parts */
void detect_basic(FileRecord *record);     /* Person 5 */
void detect_advanced(FileRecord *record);  /* Person 6 */
void add_finding(FileRecord *record, const Finding *finding);

#endif
