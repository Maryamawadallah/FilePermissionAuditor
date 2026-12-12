#include "permission_analyzer.h"
#include <stddef.h>

int analyze_permissions(mode_t mode, PermissionInfo *info)
{
    if (info == NULL) {
        return -1;
    }

    mode_t permissions = mode & 07777;

    info->owner[0] = (permissions & S_IRUSR) ? 'r' : '-';
    info->owner[1] = (permissions & S_IWUSR) ? 'w' : '-';
    info->owner[2] = (permissions & S_IXUSR) ? 'x' : '-';
    info->owner[3] = '\0';

    info->group[0] = (permissions & S_IRGRP) ? 'r' : '-';
    info->group[1] = (permissions & S_IWGRP) ? 'w' : '-';
    info->group[2] = (permissions & S_IXGRP) ? 'x' : '-';
    info->group[3] = '\0';

    info->others[0] = (permissions & S_IROTH) ? 'r' : '-';
    info->others[1] = (permissions & S_IWOTH) ? 'w' : '-';
    info->others[2] = (permissions & S_IXOTH) ? 'x' : '-';
    info->others[3] = '\0';

    info->suid = (permissions & S_ISUID) != 0;
    info->sgid = (permissions & S_ISGID) != 0;
    info->sticky = (permissions & S_ISVTX) != 0;

    info->symbolic[0] = info->owner[0];
    info->symbolic[1] = info->owner[1];
    info->symbolic[2] = info->suid
        ? (info->owner[2] == 'x' ? 's' : 'S')
        : info->owner[2];

    info->symbolic[3] = info->group[0];
    info->symbolic[4] = info->group[1];
    info->symbolic[5] = info->sgid
        ? (info->group[2] == 'x' ? 's' : 'S')
        : info->group[2];

    info->symbolic[6] = info->others[0];
    info->symbolic[7] = info->others[1];
    info->symbolic[8] = info->sticky
        ? (info->others[2] == 'x' ? 't' : 'T')
        : info->others[2];

    info->symbolic[9] = '\0';

    return 0;
}
