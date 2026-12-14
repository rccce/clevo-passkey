import CryptoKit
import Foundation

@main
struct LocalhostPasskeySmoke {
    struct CheckFailed: Error {}
    static func check(_ value: Bool) throws {
        if !value { throw CheckFailed() }
    }
    static func rejects(_ op: () throws -> Void) throws {
        do { try op() } catch is LocalhostPasskey.Rejection { return }
        throw CheckFailed()
    }
    static func main() throws {
        let hash = Data(repeating: 0xa3, count: 32)
        let alteredHash = Data(repeating: 0xa4, count: 32)
        let user = Data([31, 7])
        let otherUser = Data([31, 8])
        func request(_ rp: String = "localhost", _ h: Data? = nil, _ u: Data? = nil, _ id: Data? = nil) -> LocalhostPasskey.Request {
            .init(rpID: rp, clientDataHash: h ?? hash, userHandle: u ?? user, credentialID: id)
        }
        let create = request()
        try rejects { _ = try LocalhostPasskey.register(create, verifiedRequest: nil) }
        let external = request("example.org")
        try rejects { _ = try LocalhostPasskey.register(external, verifiedRequest: external) }
        let shortHash = request("localhost", Data([1]))
        try rejects { _ = try LocalhostPasskey.register(shortHash, verifiedRequest: shortHash) }
        // All positive match values here are synthetic. The extension never uses them.
        let registered = try LocalhostPasskey.register(create, verifiedRequest: create)
        let id = registered.key.credentialID
        let attestation = registered.attestationObject
        let header = Data([0xa3, 0x63]) + Data("fmt".utf8) +
            Data([0x64]) + Data("none".utf8) + Data([0x67]) +
            Data("attStmt".utf8) + Data([0xa0, 0x68]) + Data("authData".utf8)
        try check(attestation.starts(with: header))
        let blob = Data(attestation.dropFirst(header.count + 2))
        try check(blob.count == 164)
        try check(blob[0..<32] == Data(SHA256.hash(data: Data("localhost".utf8))))
        try check(blob[32] == 0x45)
        try check(blob[37..<53] == Data(repeating: 0, count: 16))
        try check(blob[53..<55] == Data([0, 32]))
        try check(blob[55..<87] == id)
        let use = request("localhost", hash, user, id)
        let altered = request("localhost", alteredHash, user, id)
        let other = request("localhost", hash, otherUser, id)
        let wrongID = request("localhost", hash, user, Data(id.map { $0 ^ 0xff }))
        try rejects { _ = try LocalhostPasskey.assert(use, record: registered.key, verifiedRequest: nil) }
        try rejects { _ = try LocalhostPasskey.assert(use, record: registered.key, verifiedRequest: altered) }
        try rejects { _ = try LocalhostPasskey.assert(other, record: registered.key, verifiedRequest: other) }
        try rejects { _ = try LocalhostPasskey.assert(wrongID, record: registered.key, verifiedRequest: wrongID) }
        let result = try LocalhostPasskey.assert(use, record: registered.key, verifiedRequest: use)
        let publicKey = registered.key.publicKey
        let sig = try P256.Signing.ECDSASignature(derRepresentation: result.signature)
        try check(result.authenticatorData.count == 37)
        try check(result.authenticatorData[32] == 0x05)
        try check(publicKey.isValidSignature(sig, for: result.authenticatorData + hash))
        try check(!publicKey.isValidSignature(sig, for: result.authenticatorData + alteredHash))
        print("PASS: localhost ES256; wrong RP, request, credential, user and missing match rejected")
    }
}
