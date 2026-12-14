#include <Security/Authorization.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    const char prefix[] = "io.clevo0078.lab.authorization.deny.";
    if (argc != 2 || strncmp(argv[1], prefix, sizeof(prefix)-1) != 0 ||
        strspn(argv[1] + sizeof(prefix)-1, "0123456789") != strlen(argv[1] + sizeof(prefix)-1) ||
        argv[1][sizeof(prefix)-1] == '\0') return 2;
    AuthorizationRef ref = NULL;
    fputs("AUTHZ_STAGE: AuthorizationCreate start\n", stderr);
    OSStatus status = AuthorizationCreate(NULL, kAuthorizationEmptyEnvironment, kAuthorizationFlagDefaults, &ref);
    if (status != errAuthorizationSuccess) {
        fprintf(stderr, "AuthorizationCreate failed: %d\n", (int)status);
        return 2;
    }
    AuthorizationItem item = { .name = argv[1], .valueLength = 0, .value = NULL, .flags = 0 };
    AuthorizationRights rights = { .count = 1, .items = &item };
    fputs("AUTHZ_STAGE: AuthorizationCopyRights start\n", stderr);
    status = AuthorizationCopyRights(ref, &rights, kAuthorizationEmptyEnvironment, kAuthorizationFlagExtendRights, NULL);
    fprintf(stderr, "AUTHZ_STAGE: AuthorizationCopyRights returned %d\n", (int)status);
    fputs("AUTHZ_STAGE: AuthorizationFree start\n", stderr);
    OSStatus cleanup_status = AuthorizationFree(ref, kAuthorizationFlagDestroyRights);
    fprintf(stderr, "AUTHZ_STAGE: AuthorizationFree returned %d\n", (int)cleanup_status);
    if (cleanup_status != errAuthorizationSuccess) return 5;
    if (status == errAuthorizationSuccess) {
        fputs("FAIL: lab-only right was unexpectedly granted.\n", stderr);
        return 3;
    }
    fprintf(stderr, "LAB RIGHT RESULT: %d\n", (int)status);
    return status == errAuthorizationDenied ? 0 : 4;
}
