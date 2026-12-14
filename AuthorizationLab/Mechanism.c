/* Lab-only Authorization Services adapter. Default build can only deny.
 * No credential reads, external processes, device access, or policy changes.
 */
#if defined(CLEVO_AUTHZ_TEST)
#include "tests/abi_shim.h"
#else
#include <Security/AuthorizationPlugin.h>
#include <os/log.h>
#endif
#if defined(CLEVO_HANDOFF_LAB)
#include "Handoff/peer.h"
#endif
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    OSStatus (*set_result)(AuthorizationEngineRef, AuthorizationResult);
    OSStatus (*did_deactivate)(AuthorizationEngineRef);
} Plugin;

typedef struct {
    Plugin callbacks;
    AuthorizationEngineRef engine;
    bool deactivated;
} Mechanism;

static OSStatus plugin_destroy(AuthorizationPluginRef ref) {
    free(ref);
    return errAuthorizationSuccess;
}

static OSStatus mechanism_create(AuthorizationPluginRef ref, AuthorizationEngineRef engine,
                                 AuthorizationMechanismId name, AuthorizationMechanismRef *out) {
    if (!out) return errAuthorizationInvalidPointer;
    *out = NULL;
    if (!ref || !engine || !name) return errAuthorizationInvalidPointer;
    if (strcmp(name, "clevo-lab-only") != 0) return errAuthorizationDenied;
    Mechanism *m = calloc(1, sizeof(*m));
    if (!m) return errAuthorizationInternal;
    m->callbacks = *(Plugin *)ref;
    m->engine = engine;
    *out = m;
    return errAuthorizationSuccess;
}

static OSStatus mechanism_invoke(AuthorizationMechanismRef ref) {
    Mechanism *m = ref;
    if (!m) return errAuthorizationInvalidPointer;
    if (m->deactivated) return errAuthorizationDenied;
    // Each active invocation, including an engine retry, reports its own denial.
#if !defined(CLEVO_AUTHZ_TEST)
#if defined(CLEVO_HANDOFF_LAB)
    os_log_error(OS_LOG_DEFAULT, "CLEVO_AUTHZ_HANDOFF_INVOKED_V1");
#else
    os_log_error(OS_LOG_DEFAULT, "CLEVO_AUTHZ_LAB_INVOKED_DENY_V1");
#endif
#endif
    AuthorizationResult decision = kAuthorizationResultDeny;
#if defined(CLEVO_HANDOFF_LAB)
    if (clevo_lab_peer_confirmed()) decision = kAuthorizationResultAllow;
#endif
    OSStatus status = m->callbacks.set_result(m->engine, decision);
#if !defined(CLEVO_AUTHZ_TEST)
    if (decision == kAuthorizationResultDeny && status == errAuthorizationSuccess)
        os_log_error(OS_LOG_DEFAULT, "CLEVO_AUTHZ_LAB_REPORTED_DENY_V1");
#endif
    return status;
}

static OSStatus mechanism_deactivate(AuthorizationMechanismRef ref) {
    Mechanism *m = ref;
    if (!m) return errAuthorizationInvalidPointer;
    if (m->deactivated) return errAuthorizationSuccess;
    m->deactivated = true;
    return m->callbacks.did_deactivate(m->engine);
}

static OSStatus mechanism_destroy(AuthorizationMechanismRef ref) {
    free(ref);
    return errAuthorizationSuccess;
}

static const AuthorizationPluginInterface lab_interface = {
    .version = kAuthorizationPluginInterfaceVersion,
    .PluginDestroy = plugin_destroy,
    .MechanismCreate = mechanism_create,
    .MechanismInvoke = mechanism_invoke,
    .MechanismDeactivate = mechanism_deactivate,
    .MechanismDestroy = mechanism_destroy,
};

__attribute__((visibility("default")))
OSStatus AuthorizationPluginCreate(const AuthorizationCallbacks *callbacks, AuthorizationPluginRef *out,
                                   const AuthorizationPluginInterface **iface) {
    if (out) *out = NULL;
    if (iface) *iface = NULL;
    if (!callbacks || !out || !iface || !callbacks->SetResult || !callbacks->DidDeactivate)
        return errAuthorizationInvalidPointer;
    Plugin *p = calloc(1, sizeof(*p));
    if (!p) return errAuthorizationInternal;
    p->set_result = callbacks->SetResult;
    p->did_deactivate = callbacks->DidDeactivate;
    *out = p;
    *iface = &lab_interface;
    return errAuthorizationSuccess;
}
