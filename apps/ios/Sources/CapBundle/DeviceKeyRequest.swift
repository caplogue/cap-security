// What the vault page may ask of the app's device key store (audit T-38), checked before the
// Keychain is touched. The page posts {op: "get"|"set"|"remove", email, key?} to
// window.webkit.messageHandlers.capKeys; anything else is refused. The account is the email,
// trimmed and lowercased (the same slot the page and the other apps use).
import Foundation

public struct DeviceKeyRequest: Equatable {
    public enum Op: String, Equatable { case get, set, remove }
    public let op: Op
    /// The Keychain account: the email, trimmed and lowercased.
    public let account: String
    /// set only: the device key as the page holds it.
    public let key: String?

    public init(op: Op, account: String, key: String?) {
        self.op = op
        self.account = account
        self.key = key
    }

    static func account(_ email: String) -> String? {
        let a = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard (3...254).contains(a.count), a.contains("@") else { return nil }
        guard a.unicodeScalars.allSatisfy({ $0.value > 0x20 && $0.value != 0x7f }) else { return nil }
        return a
    }

    static func validKey(_ k: String) -> Bool {
        (1...512).contains(k.utf8.count) && k.unicodeScalars.allSatisfy { $0.value > 0x20 && $0.value < 0x7f }
    }

    /// The request in a message body, or nil when it is not exactly one of the three shapes.
    public static func parse(_ body: Any?) -> DeviceKeyRequest? {
        guard let m = body as? [String: Any], let opName = m["op"] as? String, let op = Op(rawValue: opName),
              let email = m["email"] as? String, let account = account(email) else { return nil }
        let allowed: Set<String> = op == .set ? ["op", "email", "key"] : ["op", "email"]
        guard Set(m.keys).isSubset(of: allowed) else { return nil }
        if op == .set {
            guard let k = m["key"] as? String, validKey(k) else { return nil }
            return DeviceKeyRequest(op: op, account: account, key: k)
        }
        return DeviceKeyRequest(op: op, account: account, key: nil)
    }
}
