/* Task 3 - Person 6: suspicious permission patterns and why they are dangerous. */
#define _XOPEN_SOURCE 700   /* PATH_MAX, S_ISVTX and lstat() with -std=c17 */

#include <stdlib.h>
#include <string.h>

#include "detection.h"

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static const Finding WRITABLE_PRIVILEGED = {
    "A001", "Writable SUID/SGID file",
    "A privileged program can be tampered with by users other than its owner.",
    "chmod go-w <path>"
};

static const Finding UNSAFE_LOCATION = {
    "A002", "SUID/SGID file in unsafe location",
    "Privileged programs do not belong in temporary or user folders (possible backdoor).",
    "Investigate the file, then: chmod ug-s <path>"
};

static const Finding NO_STICKY = {
    "A003", "World-writable directory without sticky bit",
    "Any user can delete or rename other users' files inside it.",
    "chmod o-w <path>, or chmod +t <path> if it must stay shared"
};

static const Finding WRITABLE_EXECUTABLE = {
    "A004", "World-writable executable",
    "Anyone can inject malicious code into a program that others may run.",
    "chmod o-w <path>"
};

static const Finding EXPOSED_SENSITIVE = {
    "A005", "Exposed sensitive file",
    "The name suggests keys or passwords, but users other than the owner can read or change it.",
    "chmod go-rw <path>"
};

/* Same rule for /etc/shadow and /etc/gshadow, where the group is allowed to read. */
static const Finding EXPOSED_SHADOW = {
    "A005", "Exposed sensitive file",
    "Password hashes can be read by others, or changed by users other than the owner.",
    "chmod g-w,o-rw <path>"
};

/* Same rule for private TLS keys in /etc/ssl/private (group ssl-cert may read). */
static const Finding EXPOSED_TLS_KEY = {
    "A005", "Exposed sensitive file",
    "A private TLS key can be read by others, or changed by users other than the owner.",
    "chmod g-w,o-rw <path>"
};

static const Finding INVERTED_PERMISSIONS = {
    "A006", "Group/others have more access than owner",
    "This unusual pattern usually means the permissions were set by mistake.",
    "Do not give group or others a permission that the owner does not have."
};

static const Finding WRITABLE_ACCOUNT_FILE = {
    "A007", "Writable system account file",
    "Users other than the owner can change accounts or sudo rights (for example add a second root user).",
    "chmod go-w <path>"
};

static const Finding HIDDEN_PRIVILEGED = {
    "A008", "Hidden SUID/SGID file",
    "A privileged program with a hidden name (starting with a dot) is a common way to hide a backdoor.",
    "Investigate the file, then: chmod ug-s <path>"
};

/* The file name after the last '/'. */
static const char *base_name(const char *path)
{
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

/* Files that decide who has an account or root rights. Readable by everyone
   is normal for most of them; writable by group or others is not. */
static int is_account_file(const char *path)
{
    static const char *const files[] = { "/etc/passwd", "/etc/group", "/etc/sudoers" };
    static const char sudoers_dir[] = "/etc/sudoers.d/";

    for (size_t i = 0; i < COUNT(files); i++)
        if (strcmp(path, files[i]) == 0)
            return 1;
    return strncmp(path, sudoers_dir, strlen(sudoers_dir)) == 0;
}

/* SUID/SGID files are suspicious in these folders. */
static int in_unsafe_location(const char *path)
{
    static const char *const folders[] = { "/tmp/", "/var/tmp/", "/dev/shm/", "/home/" };

    for (size_t i = 0; i < COUNT(folders); i++)
        if (strncmp(path, folders[i], strlen(folders[i])) == 0)
            return 1;
    return 0;
}

/* File names that usually hold keys or passwords. */
static int is_sensitive_file(const char *path)
{
    static const char *const names[] = {
        "id_rsa", "id_ecdsa", "id_ed25519", ".env", ".htpasswd", "shadow", "gshadow"
    };
    const char *name = base_name(path);
    size_t length = strlen(name);

    for (size_t i = 0; i < COUNT(names); i++)
        if (strcmp(name, names[i]) == 0)
            return 1;
    return length >= 4 && strcmp(name + length - 4, ".key") == 0;
}

void detect_advanced(FileRecord *record)
{
    /* The path rules below need an absolute path. If the scanner gave a
       relative one (./data, tool), resolve it here; keep the original if it fails. */
    char resolved[PATH_MAX];
    const char *path = record->path;

    if (path[0] != '/' && realpath(path, resolved) != NULL)
        path = resolved;

    mode_t mode = record->mode;
    int is_file = (record->type == TYPE_FILE);
    int is_dir = (record->type == TYPE_DIRECTORY);
    int privileged = (mode & (S_ISUID | S_ISGID)) != 0;

    if (is_file && privileged && (mode & (S_IWGRP | S_IWOTH)))
        add_finding(record, &WRITABLE_PRIVILEGED);

    if (is_file && privileged && in_unsafe_location(path))
        add_finding(record, &UNSAFE_LOCATION);

    if (is_dir && (mode & S_IWOTH) && !(mode & S_ISVTX))
        add_finding(record, &NO_STICKY);

    if (is_file && (mode & S_IWOTH) && (mode & (S_IXUSR | S_IXGRP | S_IXOTH)))
        add_finding(record, &WRITABLE_EXECUTABLE);

    if (is_file && is_sensitive_file(path)) {
        /* Ubuntu, Debian and Kali keep /etc/shadow and /etc/gshadow as
           0640 root:shadow, and keys in /etc/ssl/private as 0640 root:ssl-cert
           (e.g. ssl-cert-snakeoil.key). Group read is normal for those only. */
        static const char tls_dir[] = "/etc/ssl/private/";
        int is_shadow = (strcmp(path, "/etc/shadow") == 0 ||
                         strcmp(path, "/etc/gshadow") == 0);
        int is_tls_key = (strncmp(path, tls_dir, strlen(tls_dir)) == 0);
        mode_t exposed = S_IWGRP | S_IROTH | S_IWOTH;

        if (!is_shadow && !is_tls_key)
            exposed |= S_IRGRP;

        if (mode & exposed)
            add_finding(record, is_shadow  ? &EXPOSED_SHADOW
                              : is_tls_key ? &EXPOSED_TLS_KEY
                                           : &EXPOSED_SENSITIVE);
    }

    /* Compare the three rwx groups, e.g. 0460: group can write, owner cannot. */
    unsigned owner = (mode >> 6) & 7;
    unsigned group = (mode >> 3) & 7;
    unsigned others = mode & 7;

    if ((group | others) & ~owner)
        add_finding(record, &INVERTED_PERMISSIONS);

    if (is_file && is_account_file(path) && (mode & (S_IWGRP | S_IWOTH)))
        add_finding(record, &WRITABLE_ACCOUNT_FILE);

    if (is_file && privileged && base_name(path)[0] == '.')
        add_finding(record, &HIDDEN_PRIVILEGED);
}
