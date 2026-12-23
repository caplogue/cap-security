// #1663: what the vault page asks the iOS app's YubiKey bridge (App/Sources/YubiKeyBridge.swift), checked
// and answered here without UIKit so the tests run anywhere. The same messages as the Android bridge (#1659,
// apps/web/src/appkey.ts):
//   {id, op: "get", options: {challenge, rpId, timeout, userVerification, allowCredentials: [{id}]}, salts: {credId: salt}}
//   {id, op: "create", options: <the server's registration options>}
//   answered {id, ok, credential (the page's toJSON shape), prf (base64url or absent), enabled?, error?}
//   {op: "unlocked", on, minutes}: the vault was opened with the key (keypull.ts); no answer
import Foundation

public struct KeyRequest {
    public enum Op: Equatable {
        case get
        case create
        case unlocked(on: Bool, minutes: Int)
    }

    public static let defaultMinutes = 15

    public let id: String
    public let op: Op
    public let options: [String: Any]
    public let salts: [String: String]

    /// The page's message, refused unless the challenge is the server's (base64url) and the rp the vault's own host.
    public static func parse(_ body: Any, origin: String) throws -> KeyRequest {
        let m: [String: Any]
        if let s = body as? String, let d = s.data(using: .utf8), let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any] {
            m = o
        } else if let o = body as? [String: Any] {
            m = o
        } else {
            throw Ctap.Bad("bad request")
        }
        let id = m["id"] as? String ?? ""
        switch m["op"] as? String {
        case "unlocked":
            let n = (m["minutes"] as? NSNumber)?.intValue ?? defaultMinutes
            return KeyRequest(id: id, op: .unlocked(on: m["on"] as? Bool ?? false, minutes: [5, 15, 60].contains(n) ? n : defaultMinutes), options: [:], salts: [:])
        case "get", "create":
            let create = m["op"] as? String == "create"
            guard let o = m["options"] as? [String: Any], let challenge = o["challenge"] as? String else { throw Ctap.Bad("bad request") }
            _ = try Ctap.clientDataJson(type: create ? "webauthn.create" : "webauthn.get", challenge: challenge, origin: origin)
            let host = URLComponents(string: origin)?.host ?? ""
            let rp = create ? ((o["rp"] as? [String: Any])?["id"] as? String ?? host) : (o["rpId"] as? String ?? host)
            guard rp == host else { throw Ctap.Bad("rp") }
            var salts: [String: String] = [:]
            for (k, v) in m["salts"] as? [String: Any] ?? [:] { if let s = v as? String { salts[k] = s } }
            return KeyRequest(id: id, op: create ? .create : .get, options: o, salts: salts)
        default:
            throw Ctap.Bad("bad request")
        }
    }

    public var rpId: String {
        if op == .create { return (options["rp"] as? [String: Any])?["id"] as? String ?? "" }
        return options["rpId"] as? String ?? ""
    }

    public var allow: [Data] {
        (options["allowCredentials"] as? [[String: Any]] ?? []).compactMap { ($0["id"] as? String).flatMap(Ctap.unb64) }
    }

    /**
     Talks to the key: a PIN token, then getAssertion (with the PRF salt of the credential the key holds) or
     makeCredential (with hmac-secret on). The answer for the page; the PRF output is beside the credential,
     never inside it. transport: "nfc" or "usb" (Lightning and USB-C both are "usb" to WebAuthn).
     */
    public func run(_ client: Ctap2Client, pin: String, origin: String, transport: String) throws -> [String: Any] {
        let host = URLComponents(string: origin)?.host ?? ""
        let challenge = options["challenge"] as? String ?? ""
        if op == .create {
            let cd = try Ctap.clientDataJson(type: "webauthn.create", challenge: challenge, origin: origin)
            let token = try client.pinToken(pin, permissions: 0x01, rpId: host)
            let r = try client.makeCredential(options: options, clientDataHash: Ctap.sha256(cd), token: token)
            return ["id": id, "ok": true, "enabled": r.prfEnabled,
                    "credential": Ctap.attestationJson(credentialId: r.credentialId, clientDataJson: cd, attestationObject: r.attestationObject, transports: [transport])]
        }
        let cd = try Ctap.clientDataJson(type: "webauthn.get", challenge: challenge, origin: origin)
        let token = try client.pinToken(pin, permissions: 0x02, rpId: host)
        let a = try client.getAssertion(rpId: host, clientDataHash: Ctap.sha256(cd), allow: allow, token: token, salts: salts)
        var out: [String: Any] = ["id": id, "ok": true,
                                  "credential": Ctap.assertionJson(credentialId: a.credentialId, clientDataJson: cd, authData: a.authData, signature: a.signature, userHandle: a.userHandle)]
        if let p = a.prf { out["prf"] = Ctap.b64(p) }
        return out
    }

    public static func failure(_ id: String, _ error: String) -> [String: Any] { ["id": id, "ok": false, "error": error] }

    /// The answer as the JSON string the page's "message" event carries.
    public static func json(_ answer: [String: Any]) -> String {
        guard let d = try? JSONSerialization.data(withJSONObject: answer, options: [.sortedKeys]), let s = String(data: d, encoding: .utf8) else { return "{\"ok\":false}" }
        return s
    }
}
