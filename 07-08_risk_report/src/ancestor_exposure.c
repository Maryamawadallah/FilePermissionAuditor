/* A010 ancestor directory exposure analysis. */
#define _XOPEN_SOURCE 700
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
    char path[PATH_MAX], *slash; size_t root_length = strlen(root); struct stat info;
    /* strcpy: copy the file path into a local buffer. */
    strcpy(path, record->path);
    /* strrchr: find the last '/' so we can move up one folder. */
    while ((slash = strrchr(path, '/')) != NULL && slash != path) {
        *slash = '\0';
        /* strncmp: check the parent is still inside the scan root. */
        if (strncmp(path, root, root_length) != 0 || (root_length > 1 && path[root_length] != '/' && path[root_length] != '\0')) break;
        /* lstat: read parent info; S_ISDIR: folder; S_IWOTH: others write; S_ISVTX: sticky. */
        if (lstat(path, &info) == 0 && S_ISDIR(info.st_mode) && (info.st_mode & (S_IWOTH | S_ISVTX)) == S_IWOTH) { add_finding(record, &EXPOSED_ANCESTOR); return; }
        /* strcmp: 0 means the two strings are equal. */
        if (strcmp(path, root) == 0) break;
    }
}
