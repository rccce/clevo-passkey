#pragma once
/* Minimal test doubles. Not installed and not compiled into the macOS bundle. */
typedef int OSStatus;
typedef void *AuthorizationEngineRef;
typedef void *AuthorizationPluginRef;
typedef void *AuthorizationMechanismRef;
typedef const char *AuthorizationMechanismId;
typedef enum { kAuthorizationResultAllow, kAuthorizationResultDeny } AuthorizationResult;
enum { kAuthorizationPluginInterfaceVersion = 0, errAuthorizationSuccess = 0,
       errAuthorizationInvalidPointer = -1, errAuthorizationDenied = -2, errAuthorizationInternal = -3 };
typedef struct {
    unsigned version;
    OSStatus (*SetResult)(AuthorizationEngineRef, AuthorizationResult);
    OSStatus (*DidDeactivate)(AuthorizationEngineRef);
} AuthorizationCallbacks;
typedef struct {
    unsigned version;
    OSStatus (*PluginDestroy)(AuthorizationPluginRef);
    OSStatus (*MechanismCreate)(AuthorizationPluginRef, AuthorizationEngineRef, AuthorizationMechanismId, AuthorizationMechanismRef *);
    OSStatus (*MechanismInvoke)(AuthorizationMechanismRef);
    OSStatus (*MechanismDeactivate)(AuthorizationMechanismRef);
    OSStatus (*MechanismDestroy)(AuthorizationMechanismRef);
} AuthorizationPluginInterface;
OSStatus AuthorizationPluginCreate(const AuthorizationCallbacks *, AuthorizationPluginRef *, const AuthorizationPluginInterface **);
