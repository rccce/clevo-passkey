import CryptoKit
import Foundation

/// Experimental WebAuthn primitives. This type is deliberately not wired to
/// ASCredentialProviderViewController until a real one-shot matcher is available.
enum LocalhostPasskey {
    enum Rejection: Error { case unsupportedRequest, wrongCredential, verificationRequired }
    static let relyingParty = "localhost"

    struct Request: Equatable {
        let rpID: String
        let clientDataHash: Data
        let userHandle: Data
        let credentialID: Data? // nil on registration

        func validate() throws {
            guard rpID == LocalhostPasskey.relyingParty, clientDataHash.count == 32,
                  (1...64).contains(userHandle.count),
                  credentialID == nil || credentialID?.count == 32
            else { throw Rejection.unsupportedRequest }
        }
    }

    struct Registration {
        let attestationObject: Data
        let key: Record
    }

    /// Store only via the platform Keychain when integrating. Do not serialize to disk.
    struct Record {
        let credentialID: Data
        let userHandle: Data
        fileprivate let key: P256.Signing.PrivateKey
        var publicKey: P256.Signing.PublicKey { key.publicKey }
    }

    struct Assertion {
        let authenticatorData: Data
        let signature: Data
    }

    // The caller must only supply a fresh positive match for the exact request.
    // Failure throws before generating a key or returning a signature.
    static func register(_ request: Request, verifiedRequest: Request?) throws -> Registration {
        try request.validate()
        guard request.credentialID == nil else { throw Rejection.unsupportedRequest }
        guard request == verifiedRequest else { throw Rejection.verificationRequired }

        let key = P256.Signing.PrivateKey()
        let id = Data((0..<32).map { _ in UInt8.random(in: .min ... .max) })
        let point = key.publicKey.x963Representation
        // COSE EC2/ES256/P-256 map, in canonical key order.
        var cose = Data([0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32])
        cose.append(point[1..<33])
        cose.append(contentsOf: [0x22, 0x58, 32])
        cose.append(point[33..<65])

        var authData = authenticatorData(flags: 0x45) // UP, UV, attested credential data
        authData.append(Data(repeating: 0, count: 16)) // no claimed hardware AAGUID
        authData.append(contentsOf: [0, 32])
        authData.append(id)
        authData.append(cose)

        // CBOR {"fmt":"none","attStmt":{},"authData":bstr}.
        precondition(authData.count <= 255)
        var attestation = Data([0xa3, 0x63])
        attestation.append(Data("fmt".utf8))
        attestation.append(0x64)
        attestation.append(Data("none".utf8))
        attestation.append(0x67)
        attestation.append(Data("attStmt".utf8))
        attestation.append(contentsOf: [0xa0, 0x68])
        attestation.append(Data("authData".utf8))
        attestation.append(contentsOf: [0x58, UInt8(authData.count)])
        attestation.append(authData)
        return Registration(attestationObject: attestation,
                            key: Record(credentialID: id, userHandle: request.userHandle, key: key))
    }

    static func assert(_ request: Request, record: Record,
                       verifiedRequest: Request?) throws -> Assertion {
        try request.validate()
        guard request.credentialID == record.credentialID, request.userHandle == record.userHandle
        else { throw Rejection.wrongCredential }
        guard request == verifiedRequest else { throw Rejection.verificationRequired }
        let data = authenticatorData(flags: 0x05) // UP and UV; no extensions yet
        return Assertion(authenticatorData: data,
                         signature: try record.key.signature(for: data + request.clientDataHash).derRepresentation)
    }

    private static func authenticatorData(flags: UInt8) -> Data {
        // A constant zero signCount explicitly signals an unsupported counter.
        Data(SHA256.hash(data: Data(relyingParty.utf8))) + Data([flags, 0, 0, 0, 0])
    }
}
