#include <stdio.h>
#include <string.h>
#include "permission_analyzer.h"

int main(void)
{
    PermissionInfo info;

    if (analyze_permissions(0755, &info) != 0) {
        printf("FAIL: Could not analyze permissions\n");
        return 1;
    }

    if (strcmp(info.owner, "rwx") != 0 ||
        strcmp(info.group, "r-x") != 0 ||
        strcmp(info.others, "r-x") != 0 ||
        strcmp(info.symbolic, "rwxr-xr-x") != 0) {
        printf("FAIL: Incorrect permission parsing\n");
        return 1;
    }

    printf("PASS: Permission analysis successful\n");
    printf("Owner: %s\n", info.owner);
    printf("Group: %s\n", info.group);
    printf("Others: %s\n", info.others);
    printf("Symbolic: %s\n", info.symbolic);

    return 0;
}
