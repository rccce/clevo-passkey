// Test fixture: key generated per run, consumed only by this ordinary process.
import Foundation
import CryptoKit

do {
    let input = FileHandle.standardInput.readDataToEndOfFile()
    switch CommandLine.arguments.dropFirst().first {
    case "generate":
        let key = P256.Signing.PrivateKey()
        FileHandle.standardOutput.write(key.rawRepresentation + key.publicKey.x963Representation)
    case "sign":
        guard input.count == 32 + 17 + 32 + 32 + 1 else { exit(2) }
        let key = try P256.Signing.PrivateKey(rawRepresentation: input.prefix(32))
        let signature = try key.signature(for: input.dropFirst(32))
        FileHandle.standardOutput.write(signature.derRepresentation)
    default:
        exit(2)
    }
} catch {
    exit(1)
}
