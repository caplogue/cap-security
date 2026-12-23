// #1673: the list of the vault's passkeys the system may show before the vault is open (iOS 17+ / macOS 14+
// ASCredentialIdentityStore: the QuickType bar on iOS, the passkey sheet of Safari and the Mac's apps).
// Only what names a passkey goes there: the rpId, the user name, the credential id and the user handle.
// Never the private key. The page (apps/web/src/ui/apppasskey.ts identitiesOf) sends it as JSON text each
// time the vault is open in the provider (after its sync) and after a passkey was saved; the extension
// replaces the whole list with it, so a passkey deleted elsewhere drops out on the next open.
import Foundation

public struct PasskeyIdentity: Equatable {
    public let rpId: String
    public let userName: String
    public let credentialId: Data
    public let userHandle: Data

    /// at most this many go to the system (a vault with more keeps the first ones by rpId and user name)
    public static let limit = 2000

    /// The page's list, checked: entries that are not a passkey's name (a bad rpId, no credential id, a private
    /// key in it) are skipped, duplicates of a credential id count once, sorted by rpId then user name.
    public static func parse(_ json: String) -> [PasskeyIdentity] {
        guard let d = json.data(using: .utf8), let arr = try? JSONSerialization.jsonObject(with: d) as? [Any] else { return [] }
        var seen = Set<Data>()
        var out: [PasskeyIdentity] = []
        for case let m as [String: Any] in arr {
            // a list that carries secrets is a page bug: refuse the entry rather than hand it on
            if m["privateKey"] != nil { continue }
            guard let rp = m["rpId"] as? String, rpIdOk(rp),
                  let cs = m["credentialId"] as? String, let cid = Ctap.unb64(cs), !cid.isEmpty, cid.count <= 1023,
                  !seen.contains(cid) else { continue }
            let user = (m["userName"] as? String) ?? ""
            let handle = (m["userHandle"] as? String).flatMap(Ctap.unb64) ?? Data()
            guard user.count <= 256, handle.count <= 64 else { continue }
            seen.insert(cid)
            out.append(PasskeyIdentity(rpId: rp, userName: user, credentialId: cid, userHandle: handle))
        }
        out.sort { ($0.rpId, $0.userName) < ($1.rpId, $1.userName) }
        return Array(out.prefix(limit))
    }

    /// a host name as a WebAuthn rpId: lower case letters, digits, "-" and "." labels, no scheme, port or path
    static func rpIdOk(_ s: String) -> Bool {
        guard !s.isEmpty, s.count <= 253, !s.hasPrefix("."), !s.hasSuffix("."), !s.contains("..") else { return false }
        return s.unicodeScalars.allSatisfy { ("a"..."z").contains($0) || ("0"..."9").contains($0) || $0 == "-" || $0 == "." }
    }
}
