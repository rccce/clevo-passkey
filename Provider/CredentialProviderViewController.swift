import AuthenticationServices

// Build probe only. Never send any completion containing a credential.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private func cancelLab() {
        extensionContext.cancelRequest(withError: NSError(
            domain: ASExtensionErrorDomain,
            code: ASExtensionError.Code.userCanceled.rawValue,
            userInfo: [NSLocalizedDescriptionKey: "Clevo lab backend is not connected."]
        ))
    }

    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        cancelLab()
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        cancelLab()
    }
}
