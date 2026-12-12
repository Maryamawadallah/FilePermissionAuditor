#ifndef METADATA_H
#define METADATA_H

#include <sys/types.h>
#include <sys/stat.h>
#include "file_system.h"

typedef struct {
    uid_t uid;
    gid_t gid;
    off_t size;
    mode_t mode;
    FileType type;
} FileMetadata;

int read_file_metadata(const char *path,
                       FileMetadata *metadata,
                       int *err_out);

#endif
