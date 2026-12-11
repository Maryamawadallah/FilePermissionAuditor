#include "file_system.h"

#include <errno.h>
#include <stddef.h>
#include <stdlib.h>

#ifdef _WIN32
#include <windows.h>
#endif

const char *file_type_name(FileType type)
{
    switch (type) {
        case FS_FILE:           return "FILE";
        case FS_DIRECTORY:      return "DIR";
        case FS_SYMLINK:        return "SYMLINK";
        case FS_BROKEN_SYMLINK: return "BROKEN SYMLINK";
        case FS_FIFO:           return "FIFO";
        case FS_SOCKET:         return "SOCKET";
        case FS_BLOCK_DEV:      return "BLOCK DEVICE";
        case FS_CHAR_DEV:       return "CHAR DEVICE";
        case FS_UNKNOWN:        return "UNKNOWN";
        case FS_ERROR:          return "ERROR";
    }
    return "UNKNOWN";
}

#ifdef _WIN32

FileType get_file_type(const char *path, int *err_out)
{
    int dummy;
    int *err = err_out ? err_out : &dummy;
    *err = 0;

    if (path == NULL || path[0] == '\0') {
        *err = ERROR_INVALID_PARAMETER;
        return FS_ERROR;
    }

    int len = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS,
        path, -1, NULL, 0
    );

    if (len == 0) {
        *err = (int)GetLastError();
        return FS_ERROR;
    }

    wchar_t *wide_path = malloc((size_t)len * sizeof(wchar_t));

    if (wide_path == NULL) {
        *err = ERROR_NOT_ENOUGH_MEMORY;
        return FS_ERROR;
    }

    if (MultiByteToWideChar(
            CP_UTF8, MB_ERR_INVALID_CHARS,
            path, -1, wide_path, len
        ) == 0) {
        *err = (int)GetLastError();
        free(wide_path);
        return FS_ERROR;
    }

    WIN32_FILE_ATTRIBUTE_DATA data;

    if (!GetFileAttributesExW(
            wide_path, GetFileExInfoStandard, &data)) {
        *err = (int)GetLastError();
        free(wide_path);
        return FS_ERROR;
    }

    if (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
        HANDLE h = CreateFileW(
            wide_path,
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            NULL,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            NULL
        );

        if (h == INVALID_HANDLE_VALUE) {
            DWORD e = GetLastError();
            *err = (int)e;
            free(wide_path);

            if (e == ERROR_FILE_NOT_FOUND ||
                e == ERROR_PATH_NOT_FOUND ||
                e == ERROR_CANT_ACCESS_FILE ||
                e == ERROR_CANT_RESOLVE_FILENAME) {
                return FS_BROKEN_SYMLINK;
            }

            return FS_SYMLINK;
        }

        CloseHandle(h);
        free(wide_path);
        return FS_SYMLINK;
    }

    free(wide_path);

    if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        return FS_DIRECTORY;
    }

    return FS_FILE;
}

#else 

FileType get_file_type_stat(const char *path, struct stat *st_out, int *err_out)
{
    struct stat local;
    struct stat *st = st_out ? st_out : &local;
    int dummy;
    int *err = err_out ? err_out : &dummy;
    *err = 0;

    if (path == NULL || path[0] == '\0') {
        *err = EINVAL;
        return FS_ERROR;
    }

    if (lstat(path, st) != 0) {
        *err = errno;
        return FS_ERROR;
    }

    if (S_ISLNK(st->st_mode)) {
        struct stat target;

        if (stat(path, &target) != 0) {
            int e = errno;
            *err = e;

            if (e == ENOENT || e == ELOOP || e == ENOTDIR) {
                return FS_BROKEN_SYMLINK;
            }

            return FS_SYMLINK;
        }

        return FS_SYMLINK;
    }

    if (S_ISREG(st->st_mode)) return FS_FILE;
    if (S_ISDIR(st->st_mode)) return FS_DIRECTORY;
    if (S_ISFIFO(st->st_mode)) return FS_FIFO;
    if (S_ISSOCK(st->st_mode)) return FS_SOCKET;
    if (S_ISBLK(st->st_mode)) return FS_BLOCK_DEV;
    if (S_ISCHR(st->st_mode)) return FS_CHAR_DEV;

    return FS_UNKNOWN;
}

FileType get_file_type(const char *path, int *err_out)
{
    return get_file_type_stat(path, NULL, err_out);
}

#endif