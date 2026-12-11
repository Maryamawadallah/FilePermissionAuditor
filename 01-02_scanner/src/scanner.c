
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <dirent.h>
#include <sys/stat.h>
#include "metadata.h"
#include "permission_analyzer.h"
#endif

#define MAX_PATH_LEN 4096

#ifndef _WIN32
static void print_permissions(const char *path)
{
    FileMetadata metadata;
    PermissionInfo info;
    int error = 0;

    if (read_file_metadata(path, &metadata, &error) != 0) {
        fprintf(stderr, "       [!] Metadata error: %s\n",
                strerror(error));
        return;
    }

    if (analyze_permissions(metadata.mode, &info) != 0) {
        fprintf(stderr, "       [!] Permission analysis failed\n");
        return;
    }

    printf("       Permissions: %s\n", info.symbolic);
    printf("       Owner: %s | Group: %s | Others: %s\n",
           info.owner, info.group, info.others);

    printf("       SUID: %s | SGID: %s | Sticky: %s\n",
           info.suid ? "Yes" : "No",
           info.sgid ? "Yes" : "No",
           info.sticky ? "Yes" : "No");
}
#endif

static void traverse_recursive(const char *dir_path,
                               int *file_count,
                               int *dir_count)
{
#ifdef _WIN32

    char search_path[MAX_PATH_LEN];

    int written = snprintf(search_path, sizeof(search_path),
                           "%s\\*", dir_path);

    if (written < 0 || written >= (int)sizeof(search_path)) {
        fprintf(stderr, "[!] Path too long: %s\n", dir_path);
        return;
    }

    WIN32_FIND_DATAA find_data;
    HANDLE hFind = FindFirstFileA(search_path, &find_data);

    if (hFind == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "[!] Failed to open directory: %s\n", dir_path);
        return;
    }

    do {
        if (strcmp(find_data.cFileName, ".") == 0 ||
            strcmp(find_data.cFileName, "..") == 0) {
            continue;
        }

        char full_path[MAX_PATH_LEN];

        int path_len = snprintf(full_path, sizeof(full_path),
                                "%s\\%s", dir_path,
                                find_data.cFileName);

        if (path_len < 0 || path_len >= (int)sizeof(full_path)) {
            fprintf(stderr, "[!] Path too long, skipped\n");
            continue;
        }

        if (find_data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            (*dir_count)++;
            printf("[DIR]  %s\n", full_path);
            traverse_recursive(full_path, file_count, dir_count);
        } else {
            (*file_count)++;
            printf("[FILE] %s\n", full_path);
        }

    } while (FindNextFileA(hFind, &find_data) != 0);

    FindClose(hFind);

#else

    DIR *dir = opendir(dir_path);

    if (!dir) {
        fprintf(stderr, "[!] Failed to open directory %s: %s\n",
                dir_path, strerror(errno));
        return;
    }

    struct dirent *entry;
    char full_path[MAX_PATH_LEN];

    while ((entry = readdir(dir)) != NULL) {

        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        int written = snprintf(full_path, sizeof(full_path),
                               "%s/%s", dir_path, entry->d_name);

        if (written < 0 || written >= (int)sizeof(full_path)) {
            fprintf(stderr, "[!] Path too long, skipped\n");
            continue;
        }

        struct stat st;

        if (lstat(full_path, &st) != 0) {
            fprintf(stderr, "[!] Failed to read %s: %s\n",
                    full_path, strerror(errno));
            continue;
        }

        if (S_ISDIR(st.st_mode)) {
            (*dir_count)++;
            printf("[DIR]  %s\n", full_path);
            print_permissions(full_path);
            traverse_recursive(full_path, file_count, dir_count);
        } else {
            (*file_count)++;
            printf("[FILE] %s\n", full_path);
            print_permissions(full_path);
        }
    }

    closedir(dir);

#endif
}

static int is_valid_directory(const char *path)
{
#ifdef _WIN32

    DWORD attrs = GetFileAttributesA(path);

    if (attrs == INVALID_FILE_ATTRIBUTES) {
        fprintf(stderr, "Unable to access path: %s\n", path);
        return 0;
    }

    if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        fprintf(stderr, "Target path is not a directory: %s\n", path);
        return 0;
    }

    return 1;

#else

    struct stat root_stat;

    if (stat(path, &root_stat) != 0) {
        fprintf(stderr, "Unable to access %s: %s\n",
                path, strerror(errno));
        return 0;
    }

    if (!S_ISDIR(root_stat.st_mode)) {
        fprintf(stderr, "Target path is not a directory: %s\n", path);
        return 0;
    }

    return 1;

#endif
}

int main(int argc, char *argv[])
{
    char target_path[MAX_PATH_LEN];

    if (argc > 1) {
        snprintf(target_path, sizeof(target_path), "%s", argv[1]);
    } else {
        printf("Enter target directory path: ");

        if (!fgets(target_path, sizeof(target_path), stdin)) {
            fprintf(stderr, "Failed to read input path.\n");
            return 1;
        }

        target_path[strcspn(target_path, "\r\n")] = '\0';
    }

    if (target_path[0] == '\0') {
        fprintf(stderr, "Target path cannot be empty.\n");
        return 1;
    }

    if (!is_valid_directory(target_path)) {
        return 1;
    }

    int file_count = 0;
    int dir_count = 0;

    printf("\n--- Scanning Directory: %s ---\n", target_path);

    traverse_recursive(target_path, &file_count, &dir_count);

    printf("\n--- Scan Summary ---\n");
    printf("Total Directories: %d\n", dir_count);
    printf("Total Files: %d\n", file_count);

    return 0;
}
