
#define _DEFAULT_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "file_system.h"

#ifdef _WIN32

#include <windows.h>

static int g_pass = 0, g_fail = 0, g_skip = 0;
static char root[MAX_PATH];

#define CHECK(cond, name) do { \
    if (cond) { g_pass++; printf("  PASS  %s\n", name); } \
    else { g_fail++; printf("  FAIL  %s (line %d)\n", name, __LINE__); } \
} while (0)

#define SKIP(name, why) do { \
    g_skip++; printf("  SKIP  %s (%s)\n", name, why); \
} while (0)

static void make_path(char *out, size_t size, const char *name)
{
    snprintf(out, size, "%s\\%s", root, name);
}

int main(void)
{
    char temp[MAX_PATH];
    char file[MAX_PATH];
    char dir[MAX_PATH];
    char missing[MAX_PATH];
    char link[MAX_PATH];

    DWORD len = GetTempPathA(MAX_PATH, temp);

    if (len == 0 || len >= MAX_PATH) {
        puts("FAIL: Cannot get temporary directory.");
        return 1;
    }

    if (!GetTempFileNameA(temp, "fst", 0, root)) {
        puts("FAIL: Cannot create temporary name.");
        return 1;
    }

    DeleteFileA(root);

    if (!CreateDirectoryA(root, NULL)) {
        puts("FAIL: Cannot create temporary directory.");
        return 1;
    }

    make_path(file, sizeof(file), "file.txt");
    make_path(dir, sizeof(dir), "folder");
    make_path(missing, sizeof(missing), "missing.txt");
    make_path(link, sizeof(link), "link.txt");

    FILE *f = fopen(file, "w");
    if (!f) {
        RemoveDirectoryA(root);
        puts("FAIL: Cannot create test file.");
        return 1;
    }
    fputs("test", f);
    fclose(f);

    CreateDirectoryA(dir, NULL);

    int err = 0;

    puts("== Windows basic tests ==");

    CHECK(get_file_type(file, &err) == FS_FILE && err == 0,
          "regular file");

    CHECK(get_file_type(dir, &err) == FS_DIRECTORY && err == 0,
          "directory");

    CHECK(get_file_type(missing, &err) == FS_ERROR &&
          (err == ERROR_FILE_NOT_FOUND ||
           err == ERROR_PATH_NOT_FOUND),
          "missing file");

    CHECK(get_file_type(NULL, &err) == FS_ERROR &&
          err == ERROR_INVALID_PARAMETER,
          "NULL path");

    CHECK(get_file_type("", &err) == FS_ERROR &&
          err == ERROR_INVALID_PARAMETER,
          "empty path");

    CHECK(get_file_type(file, NULL) == FS_FILE,
          "err_out == NULL");

    puts("== Windows symbolic link test ==");

if (CreateSymbolicLinkA(link, file, 0x2)) {
        CHECK(get_file_type(link, &err) == FS_SYMLINK,
              "valid symbolic link");
        DeleteFileA(link);
    } else {
        SKIP("symbolic link", "Windows permissions or policy prevent creation");
    }

    puts("== File type names ==");

    CHECK(strcmp(file_type_name(FS_FILE), "FILE") == 0 &&
          strcmp(file_type_name(FS_DIRECTORY), "DIR") == 0 &&
          strcmp(file_type_name(FS_ERROR), "ERROR") == 0,
          "file type names");

    DeleteFileA(file);
    RemoveDirectoryA(dir);
    RemoveDirectoryA(root);

    printf("\nResult: %d passed, %d failed, %d skipped\n",
           g_pass, g_fail, g_skip);

    return g_fail ? 1 : 0;
}

#else
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0, g_fail = 0, g_skip = 0;

#define CHECK(cond, name) do { \
    if (cond) { g_pass++; printf("  PASS  %s\n", name); } \
    else      { g_fail++; printf("  FAIL  %s  (line %d)\n", name, __LINE__); } \
} while (0)

#define SKIP(name, why) do { g_skip++; printf("  SKIP  %s (%s)\n", name, why); } while (0)

static char root[256];

static void p(char *out, size_t n, const char *name)
{
    snprintf(out, n, "%s/%s", root, name);
}

static void touch(const char *name)
{
    char path[512];
    p(path, sizeof(path), name);
    FILE *f = fopen(path, "w");
    if (f) { fputs("x", f); fclose(f); }
}

static FileType type_of(const char *name, int *err)
{
    char path[512];
    p(path, sizeof(path), name);
    return get_file_type(path, err);
}

static void make_unix_socket(const char *name)
{
    char path[512];
    p(path, sizeof(path), name);
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) return;
    struct sockaddr_un a;
    memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(a.sun_path)) { close(s); return; }
    strcpy(a.sun_path, path);
    bind(s, (struct sockaddr *)&a, sizeof(a));
    close(s);                      /* the socket file stays on disk */
}

static void build_tree(void)
{
    char a[512], b[512];

    touch("file.txt");
    touch("we ird \xc3\xa9 \xd9\x85\xd9\x84\xd9\x81 *?.txt");   /* spaces, UTF-8, wildcards */
    p(a, sizeof(a), "dir");           mkdir(a, 0755);
    p(a, sizeof(a), "noperm");        mkdir(a, 0755);
    p(a, sizeof(a), "noperm/inner");  FILE *f = fopen(a, "w"); if (f) fclose(f);
    p(a, sizeof(a), "noperm");        chmod(a, 0000);

    symlink("file.txt",   (p(a, sizeof(a), "good_link"), a));      /* relative, valid */
    symlink("nothing_here", (p(a, sizeof(a), "broken_link"), a));
    symlink("dir",        (p(a, sizeof(a), "dir_link"), a));
    symlink(".",          (p(a, sizeof(a), "self_loop_dir"), a));  /* points to its own parent */
    p(a, sizeof(a), "loop1"); p(b, sizeof(b), "loop2");
    symlink("loop2", a);
    symlink("loop1", b);                                           /* loop1 <-> loop2 */

    p(a, sizeof(a), "fifo");          mkfifo(a, 0644);
    make_unix_socket("sock");
}

static void cleanup_tree(void)
{
    char cmd[600], a[512];
    p(a, sizeof(a), "noperm");
    chmod(a, 0755);
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", root);
    if (system(cmd) != 0) fprintf(stderr, "warning: cleanup failed for %s\n", root);
}

int main(void)
{
    snprintf(root, sizeof(root), "/tmp/fs_test_XXXXXX");
    if (!mkdtemp(root)) { perror("mkdtemp"); return 1; }
    build_tree();

    int err;

    puts("== Basic types ==");
    CHECK(type_of("file.txt", &err) == FS_FILE && err == 0,              "regular file");
    CHECK(type_of("dir", &err) == FS_DIRECTORY && err == 0,              "directory");
    CHECK(type_of("fifo", &err) == FS_FIFO,                              "FIFO");
    CHECK(type_of("sock", &err) == FS_SOCKET,                            "unix socket");
    CHECK(get_file_type("/dev/null", &err) == FS_CHAR_DEV,               "char device (/dev/null)");
    {
        const char *blk[] = { "/dev/loop0", "/dev/sda", "/dev/vda", "/dev/nvme0n1" };
        int found = 0;
        for (size_t i = 0; i < sizeof(blk)/sizeof(blk[0]); i++) {
            if (get_file_type(blk[i], &err) == FS_BLOCK_DEV) { found = 1; break; }
        }
        if (found) CHECK(1, "block device");
        else SKIP("block device", "none found on this machine");
    }

    puts("== Symlinks (never followed) ==");
    CHECK(type_of("good_link", &err) == FS_SYMLINK && err == 0,          "valid symlink to file");
    CHECK(type_of("dir_link", &err) == FS_SYMLINK,                       "symlink to directory is SYMLINK, not DIR");
    CHECK(type_of("broken_link", &err) == FS_BROKEN_SYMLINK && err == ENOENT, "broken symlink (ENOENT)");
    CHECK(type_of("loop1", &err) == FS_BROKEN_SYMLINK && err == ELOOP,   "symlink loop loop1<->loop2 (ELOOP)");
    CHECK(type_of("self_loop_dir", &err) == FS_SYMLINK,                  "symlink to '.' is a SYMLINK (scanner must not recurse)");

    puts("== Names ==");
    CHECK(type_of("we ird \xc3\xa9 \xd9\x85\xd9\x84\xd9\x81 *?.txt", &err) == FS_FILE,
          "spaces / UTF-8 / wildcard chars in name");

    puts("== Errors ==");
    CHECK(type_of("does_not_exist", &err) == FS_ERROR && err == ENOENT,  "missing file -> FS_ERROR/ENOENT");
    CHECK(get_file_type(NULL, &err) == FS_ERROR && err == EINVAL,        "NULL path -> FS_ERROR/EINVAL");
    CHECK(get_file_type("", &err) == FS_ERROR && err == EINVAL,          "empty path -> FS_ERROR/EINVAL");
    CHECK(type_of("file.txt", NULL) == FS_FILE,                          "err_out == NULL is allowed");
    {
        char *longp = malloc(6000);
        if (longp) {
            snprintf(longp, 6000, "%s/", root);
            size_t l = strlen(longp);
            memset(longp + l, 'a', 5000);
            longp[l + 5000] = '\0';
            CHECK(get_file_type(longp, &err) == FS_ERROR && err == ENAMETOOLONG,
                  "path too long -> FS_ERROR/ENAMETOOLONG");
            free(longp);
        }
    }
    if (geteuid() == 0) {
        SKIP("EACCES on unreadable directory", "running as root; run as a normal user");
    } else {
        CHECK(type_of("noperm", &err) == FS_DIRECTORY,                   "unreadable dir itself is still DIR");
        CHECK(type_of("noperm/inner", &err) == FS_ERROR && err == EACCES, "inside unreadable dir -> FS_ERROR/EACCES");
    }

    puts("== get_file_type_stat ==");
    {
        struct stat st; char path[512];
        p(path, sizeof(path), "file.txt");
        FileType t = get_file_type_stat(path, &st, &err);
        CHECK(t == FS_FILE && S_ISREG(st.st_mode) && st.st_size == 1,    "returns the lstat data too");
        p(path, sizeof(path), "good_link");
        t = get_file_type_stat(path, &st, &err);
        CHECK(t == FS_SYMLINK && S_ISLNK(st.st_mode),                    "stat data describes the link itself");
    }

    puts("== file_type_name ==");
    CHECK(strcmp(file_type_name(FS_FIFO), "FIFO") == 0 &&
          strcmp(file_type_name(FS_ERROR), "ERROR") == 0,                "names");

    cleanup_tree();
    printf("\nResult: %d passed, %d failed, %d skipped\n", g_pass, g_fail, g_skip);
    return g_fail ? 1 : 0;
}
#endif
