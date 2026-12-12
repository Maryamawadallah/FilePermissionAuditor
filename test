#include <stdio.h>
#include "metadata.h"

int main(void)
{
    FileMetadata metadata;
    int error = 0;

    int result = read_file_metadata("03-04_metadata_permissions/tests/test_metadata.c",
                                   &metadata,
                                   &error);

    if (result != 0) {
        printf("FAIL: Could not read metadata. Error: %d\n", error);
        return 1;
    }

    printf("PASS: Metadata read successfully\n");
    printf("UID: %u\n", (unsigned)metadata.uid);
    printf("GID: %u\n", (unsigned)metadata.gid);
    printf("File Size: %lld bytes\n", (long long)metadata.size);
    printf("Permission Mode: %04o\n",
           (unsigned)(metadata.mode & 07777));
    printf("File Type: %s\n", file_type_name(metadata.type));

    return 0;
}
