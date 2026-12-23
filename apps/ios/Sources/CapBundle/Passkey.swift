// #1663: the iOS app as the iPhone's passkey provider (AutoFill/CredentialProviderViewController.swift, iOS 17+):
// signs in to a site or an app with one of the vault's passkeys, or makes a new one for the vault to keep.
// The same keys and the same authenticator data as the Android provider (apps/android Passkey.java, #1660) and the
// browser extension: ES256, the private key as PKCS#8 in the vault item (StoredPasskey), flags UP|UV|BE|BS.
// iOS gives the provider the rpId and the clientDataHash (it built the client data itself), so nothing here
// sees a challenge or an origin: what is signed is authenticatorData || clientDataHash, as WebAuthn says.
import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public enum Passkey {
    public static let es256 = -7
    static let up: UInt8 = 0x01, uv: UInt8 = 0x04, be: UInt8 = 0x08, bs: UInt8 = 0x10, at: UInt8 = 0x40
    static let baseFlags: UInt8 = up | uv | be | bs
    /// CAP SECURITY's AAGUID (the same as the extension and the Android app)
    public static let aaguid = Data([0x34, 0xb8, 0x98, 0xb0, 0xae, 0x15, 0x49, 0x55, 0x9f, 0x26, 0x2a, 0x41, 0x32, 0xc4, 0x8a, 0xfb])

    /// A WebAuthn error name the page or iOS understands, and why.
    public struct Refused: Error, CustomStringConvertible {
        public let name: String
        public let description: String
        public init(_ name: String, _ why: String) { self.name = name; description = why }
    }

    public static func coseKey(_ key: P256.Signing.PublicKey) -> Data {
        let p = key.x963Representation
        return Cbor.map([(.int(1), .int(2)), (.int(3), .int(es256)), (.int(-1), .int(1)), (.int(-2), .bytes(p[1..<33])), (.int(-3), .bytes(p[33..<65]))]).encoded
    }

    public static func authData(rpId: String, flags: UInt8, credentialId: Data? = nil, cose: Data? = nil) -> Data {
        var d = Ctap.sha256(Data(rpId.utf8))
        d.append(flags)
        d.append(contentsOf: [0, 0, 0, 0])
        if let credentialId, let cose {
            d.append(aaguid)
            d.append(contentsOf: [UInt8(credentialId.count >> 8), UInt8(credentialId.count & 0xff)])
            d.append(credentialId)
            d.append(cose)
        }
        return d
    }

    public static func attestationObject(_ authData: Data) -> Data {
        Cbor.map([(.text("fmt"), .text("none")), (.text("attStmt"), .map([])), (.text("authData"), .bytes(authData))]).encoded
    }

    public struct Stored {
        public let credentialId: String
        public let rpId: String
        public let userHandle: String
        public let privateKey: String

        /// The vault item's StoredPasskey (JSON text or an object from the page).
        public init(_ body: Any) throws {
            let m: [String: Any]
            if let s = body as? String, let d = s.data(using: .utf8), let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any] { m = o }
            else if let o = body as? [String: Any] { m = o }
            else { throw Refused("NotAllowedError", "not a passkey") }
            guard let c = m["credentialId"] as? String, let r = m["rpId"] as? String, let k = m["privateKey"] as? String else { throw Refused("NotAllowedError", "not a passkey") }
            credentialId = c
            rpId = r
            userHandle = m["userHandle"] as? String ?? ""
            privateKey = k
        }
    }

    public struct Signed {
        public let credentialId: Data
        public let userHandle: Data
        public let authData: Data
        /// ASN.1 DER, as WebAuthn wants
        public let signature: Data
    }

    /// Signs iOS's request with the chosen passkey, refused unless it is for this rpId and one the site listed.
    public static func assertion(_ p: Stored, rpId: String, allow: [Data], clientDataHash: Data) throws -> Signed {
        guard p.rpId == rpId else { throw Refused("NotAllowedError", "this passkey belongs to another site") }
        guard let id = Ctap.unb64(p.credentialId), !id.isEmpty else { throw Refused("NotAllowedError", "not a passkey") }
        guard allow.isEmpty || allow.contains(id) else { throw Refused("NotAllowedError", "the site did not ask for this passkey") }
        guard let der = Ctap.unb64(p.privateKey), let key = try? P256.Signing.PrivateKey(derRepresentation: der) else {
            throw Refused("NotAllowedError", "this passkey's key cannot sign")
        }
        let ad = authData(rpId: rpId, flags: baseFlags)
        let sig = try key.signature(for: ad + clientDataHash).derRepresentation
        return Signed(credentialId: id, userHandle: Ctap.unb64(p.userHandle) ?? Data(), authData: ad, signature: sig)
    }

    public struct Made {
        public let credentialId: Data
        /// the StoredPasskey for the vault to save (the page writes the item)
        public let stored: [String: Any]
        public let attestationObject: Data
    }

    public typealias Signer = P256.Signing.PrivateKey

    /// A new ES256 passkey for rpId and the site's user. algs: what the site accepts (iOS's supportedAlgorithms).
    public static func make(rpId: String, userHandle: Data, userName: String, userDisplayName: String, algs: [Int], now: Int,
                            key: Signer = Signer(), credentialId: Data? = nil) throws -> Made {
        guard algs.isEmpty || algs.contains(es256) else { throw Refused("NotSupportedError", "the site does not accept ES256") }
        guard !rpId.isEmpty, !userHandle.isEmpty else { throw Refused("NotAllowedError", "no site or user") }
        let id = credentialId ?? random(32)
        let ad = authData(rpId: rpId, flags: baseFlags | at, credentialId: id, cose: coseKey(key.publicKey))
        let stored: [String: Any] = ["credentialId": Ctap.b64(id), "rpId": rpId, "userHandle": Ctap.b64(userHandle), "userName": userName,
                                     "userDisplayName": userDisplayName.isEmpty ? userName : userDisplayName,
                                     "privateKey": Ctap.b64(key.derRepresentation), "alg": es256, "created_at": now, "prfSecret": Ctap.b64(random(32))]
        return Made(credentialId: id, stored: stored, attestationObject: attestationObject(ad))
    }

    static func random(_ n: Int) -> Data { Data((0..<n).map { _ in UInt8.random(in: 0...255) }) }
}
