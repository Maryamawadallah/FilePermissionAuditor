#include <stdio.h>
#include <string.h>
#include "permission_analyzer.h"

int check_permission(mode_t mode, const char *expected,
                     int suid, int sgid, int sticky)
{
    PermissionInfo info;

    if (analyze_permissions(mode, &info) != 0) {
        printf("FAIL: Could not analyze mode %04o\n", mode);
        return 1;
    }

    if (strcmp(info.symbolic, expected) != 0 ||
        info.suid != suid ||
        info.sgid != sgid ||
        info.sticky != sticky) {

        printf("FAIL: Mode %04o\n", mode);
        printf("Expected: %s\n", expected);
        printf("Actual:   %s\n", info.symbolic);
        return 1;
    }

    printf("PASS: Mode %04o -> %s\n", mode, info.symbolic);
    return 0;
}

int main(void)
{
    int failures = 0;

    failures += check_permission(0644, "rw-r--r--", 0, 0, 0);
    failures += check_permission(0755, "rwxr-xr-x", 0, 0, 0);

    failures += check_permission(04755, "rwsr-xr-x", 1, 0, 0);
    failures += check_permission(02755, "rwxr-sr-x", 0, 1, 0);
    failures += check_permission(01755, "rwxr-xr-t", 0, 0, 1);

    failures += check_permission(04644, "rwSr--r--", 1, 0, 0);
    failures += check_permission(02644, "rw-r-Sr--", 0, 1, 0);
    failures += check_permission(01644, "rw-r--r-T", 0, 0, 1);

    if (failures > 0) {
        printf("\nFAILED: %d test(s)\n", failures);
        return 1;
    }

    printf("\nALL TESTS PASSED SUCCESSFULLY!\n");
    return 0;
}
