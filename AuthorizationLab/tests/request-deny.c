#include <Security/Authorization.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    const char prefix[] = "io.clevo0078.lab.authorization.deny.";
    if (argc != 2 || strncmp(argv[1], prefix, sizeof(prefix)-1) != 0 ||
        strspn(argv[1] + sizeof(prefix)-1, "0123456789") != strlen(argv[1] + sizeof(prefix)-1) ||
        argv[1][sizeof(prefix)-1] == '\0') return 2;
    AuthorizationRef ref = NULL;
    OSStatus status = AuthorizationCreate(NULL, kAuthorizationEmptyEnvironment, kAuthorizationFlagDefaults, &ref);
    if (status != errAuthorizationSuccess) {
        fprintf(stderr, "AuthorizationCreate failed: %d\n", (int)status);
        return 2;
    }
    AuthorizationItem item = { .name = argv[1], .valueLength = 0, .value = NULL, .flags = 0 };
    AuthorizationRights rights = { .count = 1, .items = &item };
    status = AuthorizationCopyRights(ref, &rights, kAuthorizationEmptyEnvironment, kAuthorizationFlagExtendRights, NULL);
    AuthorizationFree(ref, kAuthorizationFlagDestroyRights);
    if (status == errAuthorizationSuccess) {
        fputs("FAIL: lab-only right was unexpectedly granted.\n", stderr);
        return 3;
    }
    fprintf(stderr, "LAB RIGHT RESULT: %d\n", (int)status);
    return status == errAuthorizationDenied ? 0 : 4;
}
