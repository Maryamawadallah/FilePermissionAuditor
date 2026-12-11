
#include <stdio.h>
#include <string.h>
#include "file_system.h"

#ifdef _WIN32
#include <windows.h>
#endif

#define LINE_MAX_LEN 8192

int main(void)
{
    char line[LINE_MAX_LEN];
    int counts[FS_ERROR + 1] = {0};

    while (fgets(line, sizeof(line), stdin)) {
        line[strcspn(line, "\r\n")] = '\0';

        if (strncmp(line, "[DIR]  ", 7) != 0 && strncmp(line, "[FILE] ", 7) != 0) {
            continue;                     
        }
        const char *path = line + 7;

        int err = 0;
        FileType t = get_file_type(path, &err);
        counts[t]++;

        if (err != 0) {
#ifdef _WIN32
            printf("%s\t%s\t(error code %d)\n", file_type_name(t), path, err);
#else
            printf("%s\t%s\t(%s)\n", file_type_name(t), path, strerror(err));
#endif
        } else {
            printf("%s\t%s\n", file_type_name(t), path);
        }
    }

    printf("\n--- Type Summary ---\n");
    for (int i = 0; i <= FS_ERROR; i++) {
        if (counts[i]) printf("%-15s %d\n", file_type_name((FileType)i), counts[i]);
    }
    return 0;
}
