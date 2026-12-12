#ifndef FILE_SYSTEM_H
#define FILE_SYSTEM_H


#ifndef _WIN32
#include <sys/stat.h>
#endif

typedef enum {
    FS_FILE,
    FS_DIRECTORY,
    FS_SYMLINK,                           
    FS_BROKEN_SYMLINK,  
    FS_FIFO,
    FS_SOCKET,
    FS_BLOCK_DEV,
    FS_CHAR_DEV,
    FS_UNKNOWN,                         
    FS_ERROR             
} FileType;


FileType get_file_type(const char *path, int *err_out);

#ifndef _WIN32

FileType get_file_type_stat(const char *path, struct stat *st_out, int *err_out);
#endif

const char *file_type_name(FileType type);

#endif
