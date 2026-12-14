/* Use the exported entry point and actual Security.framework types, without
 * installing the bundle or modifying the authorization database. */
#include <Security/AuthorizationPlugin.h>
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

static unsigned decisions;
static AuthorizationResult verdict;
static OSStatus result(AuthorizationEngineRef ref, AuthorizationResult value) {
    if (!ref) return errAuthorizationInternal;
    decisions++;
    verdict = value;
    return errAuthorizationSuccess;
}
static OSStatus deactivate(AuthorizationEngineRef ref) {
    return ref ? errAuthorizationSuccess : errAuthorizationInternal;
}
int main(int argc, const char **argv) {
    if (argc != 3 || (strcmp(argv[2], "allow") && strcmp(argv[2], "deny"))) return 2;
    void *bundle = dlopen(argv[1], RTLD_LOCAL | RTLD_NOW);
    if (!bundle) return 3;
    OSStatus (*create)(const AuthorizationCallbacks *, AuthorizationPluginRef *,
                       const AuthorizationPluginInterface **) = (__typeof__(create))dlsym(bundle, "AuthorizationPluginCreate");
    AuthorizationCallbacks cb = { .SetResult = result, .DidDeactivate = deactivate };
    AuthorizationPluginRef plug = NULL;
    AuthorizationMechanismRef m = NULL;
    const AuthorizationPluginInterface *iface = NULL;
    if (!create || create(&cb, &plug, &iface) || !iface) return 4;
    if (!iface->MechanismCreate(plug, (AuthorizationEngineRef)&decisions, "system.login.console", &m)) return 5;
    if (iface->MechanismCreate(plug, (AuthorizationEngineRef)&decisions, "clevo-lab-only", &m) || !m) return 6;
    if (iface->MechanismInvoke(m) || iface->MechanismDestroy(m) || iface->PluginDestroy(plug)) return 7;
    if (dlclose(bundle)) return 8;
    AuthorizationResult expected = !strcmp(argv[2], "allow") ? kAuthorizationResultAllow : kAuthorizationResultDeny;
    if (decisions != 1 || verdict != expected) return 9;
    printf("LAB_VERDICT: %s\n", argv[2]);
    return 0;
}
