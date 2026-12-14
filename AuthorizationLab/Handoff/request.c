/* Requests exactly one custom lab-only right. No UI prompt or credentials. */
#include <Security/Authorization.h>
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    const char prefix[] = "io.clevo0078.lab.handoff.";
    const size_t n = sizeof(prefix) - 1;
    if (argc != 3 || strncmp(argv[1], prefix, n) || !argv[1][n] ||
        strspn(argv[1] + n, "0123456789") != strlen(argv[1] + n) ||
        (strcmp(argv[2], "allow") && strcmp(argv[2], "deny"))) return 2;
    AuthorizationRef ref = NULL;
    if (AuthorizationCreate(NULL, kAuthorizationEmptyEnvironment, kAuthorizationFlagDefaults, &ref)) return 3;
    AuthorizationItem item = { .name = argv[1] };
    AuthorizationRights rights = { .count = 1, .items = &item };
    OSStatus status = AuthorizationCopyRights(ref, &rights, kAuthorizationEmptyEnvironment,
                                              kAuthorizationFlagExtendRights, NULL);
    OSStatus freed = AuthorizationFree(ref, kAuthorizationFlagDestroyRights);
    printf("AUTHORIZATION_RESULT: %d; FREE: %d\n", (int)status, (int)freed);
    if (freed || status != (!strcmp(argv[2], "allow") ? errAuthorizationSuccess : errAuthorizationDenied)) return 4;
    printf("LAB_VERDICT: %s\n", argv[2]);
    return 0;
}
