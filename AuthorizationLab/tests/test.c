#if defined(CLEVO_AUTHZ_TEST)
#include "abi_shim.h"
#else
#include <Security/AuthorizationPlugin.h>
#include <dlfcn.h>
#endif
#include <assert.h>
#include <stdio.h>

typedef struct { int decisions, deactivations; OSStatus callback_error; } TestState;

static OSStatus capture(AuthorizationEngineRef token, AuthorizationResult result) {
    TestState *s = (TestState *)token;
    assert(result == kAuthorizationResultDeny);
    s->decisions++;
    return s->callback_error;
}

static OSStatus deactivate(AuthorizationEngineRef token) {
    ((TestState *)token)->deactivations++;
    return errAuthorizationSuccess;
}

int main(int argc, char **argv) {
    OSStatus (*entry)(const AuthorizationCallbacks *, AuthorizationPluginRef *, const AuthorizationPluginInterface **);
#ifdef CLEVO_AUTHZ_TEST
    (void)argc;
    (void)argv;
    entry = AuthorizationPluginCreate;
#else
    assert(argc == 2);
    void *bundle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!bundle) { fprintf(stderr, "%s\n", dlerror()); return 2; }
    entry = (__typeof__(entry))dlsym(bundle, "AuthorizationPluginCreate");
    assert(entry);
#endif
    AuthorizationCallbacks cb = { .SetResult = capture, .DidDeactivate = deactivate };
    const AuthorizationPluginInterface *api = NULL;
    AuthorizationPluginRef plug = NULL;
    TestState a = {0};
    TestState b = {.callback_error = errAuthorizationInternal };
    AuthorizationMechanismRef action = NULL, stopped = NULL, bad = NULL;
    assert(entry(NULL, &plug, &api) == errAuthorizationInvalidPointer);
    assert(entry(&cb, &plug, &api) == errAuthorizationSuccess);
    assert(api->version == kAuthorizationPluginInterfaceVersion);
    assert(api->MechanismCreate(plug, (AuthorizationEngineRef)&a, "other", &bad) == errAuthorizationDenied);
    assert(bad == NULL && a.decisions == 0);
    assert(api->MechanismCreate(plug, (AuthorizationEngineRef)&a, "clevo-lab-only", &action) == errAuthorizationSuccess);
    assert(api->MechanismInvoke(action) == errAuthorizationSuccess && a.decisions == 1);
    assert(api->MechanismInvoke(action) == errAuthorizationSuccess && a.decisions == 2);
    assert(api->MechanismDeactivate(action) == errAuthorizationSuccess && a.deactivations == 1);
    assert(api->MechanismDeactivate(action) == errAuthorizationSuccess && a.deactivations == 1);
    assert(api->MechanismDestroy(action) == errAuthorizationSuccess);
    assert(api->MechanismCreate(plug, (AuthorizationEngineRef)&a, "clevo-lab-only", &stopped) == errAuthorizationSuccess);
    assert(api->MechanismDeactivate(stopped) == errAuthorizationSuccess);
    assert(api->MechanismInvoke(stopped) == errAuthorizationDenied && a.decisions == 2);
    assert(api->MechanismDestroy(stopped) == errAuthorizationSuccess);
    assert(api->MechanismCreate(plug, (AuthorizationEngineRef)&b, "clevo-lab-only", &action) == errAuthorizationSuccess);
    assert(api->MechanismInvoke(action) == errAuthorizationInternal && b.decisions == 1);
    assert(api->MechanismInvoke(action) == errAuthorizationInternal && b.decisions == 2);
    assert(api->MechanismDestroy(action) == errAuthorizationSuccess);
    assert(api->PluginDestroy(plug) == errAuthorizationSuccess);
#ifndef CLEVO_AUTHZ_TEST
    dlclose(bundle);
#endif
    puts("PASS: rejects unknown mechanisms, denies by default, denies every active invocation, handles cancellation and callback error");
    return 0;
}
