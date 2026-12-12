#include "metadata.h"
#include <errno.h>
#include <stddef.h>

int read_file_metadata(const char *path,
                       FileMetadata *metadata,
                       int *err_out)
{
    if (err_out != NULL) {
        *err_out = 0;
    }

    if (path == NULL || metadata == NULL) {
        if (err_out != NULL) {
            *err_out = EINVAL;
        }
        errno = EINVAL;
        return -1;
    }

    struct stat st;
    int error = 0;

    FileType type = get_file_type_stat(path, &st, &error);

    if (type == FS_ERROR) {
        if (err_out != NULL) {
            *err_out = error;
        }
        return -1;
    }

    metadata->uid = st.st_uid;
    metadata->gid = st.st_gid;
    metadata->size = st.st_size;
    metadata->mode = st.st_mode;
    metadata->type = type;

    return 0;
}
