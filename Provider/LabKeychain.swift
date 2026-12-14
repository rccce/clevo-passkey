import CryptoKit
import Foundation
import Security

enum LabKeychain {
    struct Failure: Error {}
    private static func query(_ id: Data) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: "io.clevo0078.lab.localhost.es256.v1",
         kSecAttrAccount as String: id.base64EncodedString(),
         kSecUseDataProtectionKeychain as String: true]
    }

    static func store(_ record: LocalhostPasskey.Record) throws {
        var q = query(record.credentialID)
        q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        q[kSecValueData as String] = record.key.rawRepresentation + record.userHandle
        guard SecItemAdd(q as CFDictionary, nil) == errSecSuccess else { throw Failure() }
    }

    static func load(_ id: Data, user: Data) throws -> LocalhostPasskey.Record {
        var q = query(id)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess, let data = item as? Data,
              data.count == 32 + user.count, Data(data.dropFirst(32)) == user else { throw Failure() }
        return try .init(credentialID: id, userHandle: user,
                         key: P256.Signing.PrivateKey(rawRepresentation: Data(data.prefix(32))))
    }

    static func remove(_ id: Data) {
        SecItemDelete(query(id) as CFDictionary)
    }
}
