/* A010 ancestor directory exposure analysis. */
#define _XOPEN_SOURCE 700

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include "audit.h"

static const Finding EXPOSED_ANCESTOR = {
    "A010", "World-writable parent directory",
    "A parent directory is writable by everyone and has no sticky bit, so another user can replace or remove this path.",
    "chmod o-w <parent>, or chmod +t <parent> if it must stay shared"
};

/* Walk parents up to the scan root and flag the first exposed directory. */
void add_ancestor_exposure(const char *root, FileRecord *record)
{
    char path[PATH_MAX];
    size_t root_length = strlen(root);

    snprintf(path, sizeof path, "%s", record->path);

    for (;;) {
        char *slash = strrchr(path, '/');

        if (slash == NULL || slash == path)
            break;
        /* Strip the last component to reach the parent directory. */
        *slash = '\0';

        /* Ignore parents outside the configured scan root. */
        if (strncmp(path, root, root_length) != 0 ||
            (root_length > 1 && path[root_length] != '/' &&
             path[root_length] != '\0'))
            break;

        struct stat info;

        /* Real directory, writable by others, and no sticky bit. */
        if (lstat(path, &info) == 0 && S_ISDIR(info.st_mode) &&
            (info.st_mode & S_IWOTH) && !(info.st_mode & S_ISVTX)) {
            add_finding(record, &EXPOSED_ANCESTOR);
            return;
        }

        /* Never check above the scan root. */
        if (strcmp(path, root) == 0)
            break;
    }
}
