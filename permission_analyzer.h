#ifndef PERMISSION_ANALYZER_H
#define PERMISSION_ANALYZER_H

#include <sys/types.h>
#include <sys/stat.h>

typedef struct {
    char owner[4];
    char group[4];
    char others[4];
    char symbolic[10];

    int suid;
    int sgid;
    int sticky;
} PermissionInfo;

int analyze_permissions(mode_t mode, PermissionInfo *info);

#endif
