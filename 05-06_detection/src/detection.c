/* Task 3 engine. The rest of the project only calls run_detection(). */
#define _XOPEN_SOURCE 700   /* PATH_MAX, S_ISVTX and lstat() with -std=c17 */

#include "detection.h"

void add_finding(FileRecord *record, const Finding *finding)
{
    if (record->finding_count < MAX_FINDINGS)
        record->findings[record->finding_count++] = finding;
}

void run_detection(FileRecord *record)
{
    record->finding_count = 0;

    /* Skip symlinks (their permissions mean nothing) and devices or sockets
       (often world-writable by design). */
    if (record->type != TYPE_FILE && record->type != TYPE_DIRECTORY)
        return;

    detect_basic(record);
    detect_advanced(record);
}
