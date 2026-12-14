import AppKit
import AuthenticationServices

final class CredentialProviderViewController: ASCredentialProviderViewController {
    private var pending: LocalhostPasskey.Request?
    private var username = ""
    private var operation: Task<Void, Never>?
    private let code = NSSecureTextField()
    private let status = NSTextField(wrappingLabelWithString: "")
    private lazy var verifyButton = NSButton(title: "Verify with Clevo", target: self, action: #selector(verify))

    override func loadView() {
        let content = NSView(frame: NSRect(x: 0, y: 0, width: 460, height: 190))
        let title = NSTextField(labelWithString: "Clevo Passkey Lab · localhost only")
        title.font = .boldSystemFont(ofSize: 15)
        code.placeholderString = "Temporary code from the Clevo terminal helper"
        let cancelButton = NSButton(title: "Cancel", target: self, action: #selector(cancel))
        let actions = NSStackView(views: [verifyButton, cancelButton])
        let stack = NSStackView(views: [title, code, status, actions])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 12
        stack.translatesAutoresizingMaskIntoConstraints = false
        content.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 20),
            stack.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -20),
            stack.topAnchor.constraint(equalTo: content.topAnchor, constant: 20),
            code.widthAnchor.constraint(equalTo: stack.widthAnchor),
            status.widthAnchor.constraint(equalTo: stack.widthAnchor)
        ])
        view = content
    }

    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        prepare(registrationRequest, isRegistration: true)
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        prepare(credentialRequest, isRegistration: false)
    }

    private func prepare(_ incoming: any ASCredentialRequest, isRegistration: Bool) {
        guard let passkey = incoming as? ASPasskeyCredentialRequest,
              let identity = incoming.credentialIdentity as? ASPasskeyCredentialIdentity,
              !isRegistration || passkey.supportedAlgorithms.contains(where: { $0.rawValue == -7 }) else {
            cancel()
            return
        }
        let request = LocalhostPasskey.Request(rpID: identity.relyingPartyIdentifier, clientDataHash: passkey.clientDataHash,
                                              userHandle: identity.userHandle,
                                              credentialID: isRegistration ? nil : identity.credentialID)
        guard (try? request.validate()) != nil else { cancel(); return }
        _ = view
        pending = request
        username = identity.userName
        status.stringValue = isRegistration ? "Create a disposable localhost passkey." : "Use your enrolled finger for this localhost request."
        verifyButton.isEnabled = true
    }

    // This extension never performs a silent or background match.
    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain,
            code: ASExtensionError.Code.userInteractionRequired.rawValue, userInfo: nil))
    }

    @objc private func verify() {
        guard let request = pending, operation == nil else { return }
        let pairingCode = code.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        code.stringValue = ""
        verifyButton.isEnabled = false
        status.stringValue = "Confirm the request in Terminal, then follow its touch prompt."
        operation = Task { @MainActor in
            defer { operation = nil }
            do {
                try await LocalhostMatch.verify(request, code: pairingCode)
                try Task.checkCancellation()
                guard pending == request else { return }
                if let id = request.credentialID {
                    let record = try LabKeychain.load(id, user: request.userHandle)
                    let result = try LocalhostPasskey.assert(request, record: record, verifiedRequest: request)
                    let assertion = ASPasskeyAssertionCredential(userHandle: request.userHandle, relyingParty: request.rpID,
                        signature: result.signature, clientDataHash: request.clientDataHash,
                        authenticatorData: result.authenticatorData, credentialID: id)
                    pending = nil
                    extensionContext.completeAssertionRequest(using: assertion, completionHandler: nil)
                } else {
                    let registration = try LocalhostPasskey.register(request, verifiedRequest: request)
                    let id = registration.key.credentialID
                    let identity = ASPasskeyCredentialIdentity(relyingPartyIdentifier: request.rpID, userName: username,
                        credentialID: id, userHandle: request.userHandle, recordIdentifier: nil)
                    try LabKeychain.store(registration.key)
                    let credential = ASPasskeyRegistrationCredential(relyingParty: request.rpID,
                        clientDataHash: request.clientDataHash, credentialID: id,
                        attestationObject: registration.attestationObject)
                    pending = nil
                    extensionContext.completeRegistrationRequest(using: credential) { expired in
                        if expired { LabKeychain.remove(id) }
                        else { ASCredentialIdentityStore.shared.saveCredentialIdentities([identity as any ASCredentialIdentity], completion: nil) }
                    }
                }
            } catch {
                guard pending == request, !Task.isCancelled else { return }
                status.stringValue = "Verification failed. No credential was returned."
                verifyButton.isEnabled = true
            }
        }
    }

    @objc private func cancel() {
        pending = nil
        code.stringValue = ""
        operation?.cancel()
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain,
            code: ASExtensionError.Code.userCanceled.rawValue, userInfo: nil))
    }
}
