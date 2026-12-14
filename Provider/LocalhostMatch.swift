import CryptoKit
import Foundation

/// Short-lived, localhost-only, test pairing. Not a production local auth trust boundary.
enum LocalhostMatch {
    enum Failed: Error { case invalidCode, denied }
    struct Message: Encodable { let nonce: String; let binding: String; let mac: String }
    struct Reply: Decodable { let ok: Bool; let mac: String }

    private static func hex(_ bytes: Data) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    private static func decode(_ value: String) -> Data? {
        let chars = Array(value.utf8)
        guard chars.count == 64, chars.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { return nil }
        return Data(stride(from: 0, to: 64, by: 2).compactMap {
            UInt8(String(decoding: chars[$0..<$0+2], as: UTF8.self), radix: 16)
        })
    }

    static func verify(_ request: LocalhostPasskey.Request, code: String) async throws {
        try request.validate()
        guard let material = decode(code) else { throw Failed.invalidCode }
        let key = SymmetricKey(data: material)
        let nonce = Data((0..<32).map { _ in UInt8.random(in: .min ... .max) })
        var scope = Data("clevo-localhost-request-v1\u{0}".utf8)
        scope.append(request.clientDataHash)
        scope.append(UInt8(request.userHandle.count))
        scope.append(request.userHandle)
        scope.append(request.credentialID ?? Data())
        let binding = Data(SHA256.hash(data: scope))
        let payload = nonce + binding
        let sig = HMAC<SHA256>.authenticationCode(for: Data("clevo-request-v1\u{0}".utf8) + payload, using: key)
        let msg = Message(nonce: hex(nonce), binding: hex(binding), mac: hex(Data(sig)))
        var http = URLRequest(url: URL(string: "http://127.0.0.1:41978/verify")!, timeoutInterval: 120)
        http.httpMethod = "POST"
        http.setValue("application/json", forHTTPHeaderField: "Content-Type")
        http.httpBody = try JSONEncoder().encode(msg)
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpShouldSetCookies = false
        config.connectionProxyDictionary = [:]
        config.timeoutIntervalForResource = 120
        let session = URLSession(configuration: config, delegate: NoRedirect(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let (bytes, response) = try await session.bytes(for: http)
        guard let status = response as? HTTPURLResponse, status.statusCode == 200 else { throw Failed.denied }
        var data = Data()
        for try await byte in bytes {
            guard data.count < 512 else { throw Failed.denied }
            data.append(byte)
        }
        let reply = try JSONDecoder().decode(Reply.self, from: data)
        guard reply.ok, let proof = decode(reply.mac),
              HMAC<SHA256>.isValidAuthenticationCode(proof,
                authenticating: Data("clevo-response-v1\u{0}".utf8) + payload + Data([1]), using: key)
        else { throw Failed.denied }
    }

    final class NoRedirect: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
        func urlSession(_ session: URLSession, task: URLSessionTask,
                        willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest,
                        completionHandler: @escaping (URLRequest?) -> Void) {
            completionHandler(nil)
        }
    }
}
