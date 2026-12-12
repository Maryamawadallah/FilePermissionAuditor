/* Task 3 - Person 5: basic detection (World-Writable, SUID, SGID). */
#define _XOPEN_SOURCE 700   /* PATH_MAX, S_ISVTX and lstat() with -std=c17 */

#include "detection.h"

static const Finding WORLD_WRITABLE = {
    "B001", "World-writable",
    "Any user on the system can change this file or directory.",
    "Remove write access for others: chmod o-w <path>"
};

static const Finding WORLD_WRITABLE_STICKY = {
    "B002", "World-writable directory with sticky bit",
    "Any user can create files here, but cannot delete other users' files.",
    "Make sure it is meant to be a shared directory, like /tmp."
};

static const Finding SUID_FILE = {
    "B003", "SUID bit set",
    "The program runs with the rights of its owner; if the owner is root, a flaw in it can give full root access.",
    "If SUID is not needed: chmod u-s <path>"
};

static const Finding SGID_FILE = {
    "B004", "SGID bit set on a file",
    "The program runs with the rights of the file's group.",
    "If SGID is not needed: chmod g-s <path>"
};

static const Finding SGID_DIRECTORY = {
    "B005", "SGID bit set on a directory",
    "New files inside it inherit the directory's group.",
    "If this sharing is not intended: chmod g-s <path>"
};

void detect_basic(FileRecord *record)
{
    mode_t mode = record->mode;
    int is_dir = (record->type == TYPE_DIRECTORY);

    if (mode & S_IWOTH) {
        if (is_dir && (mode & S_ISVTX))
            add_finding(record, &WORLD_WRITABLE_STICKY);
        else
            add_finding(record, &WORLD_WRITABLE);
    }

    /* Linux ignores SUID on directories. */
    if (!is_dir && (mode & S_ISUID))
        add_finding(record, &SUID_FILE);

    if (mode & S_ISGID)
        add_finding(record, is_dir ? &SGID_DIRECTORY : &SGID_FILE);
}
