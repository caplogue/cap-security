// #1663: the parts of a WebAuthn client the iOS app does itself when a YubiKey opens the vault
// (App/Sources/YubiKeyBridge.swift). The same rules as the Android app's Ctap.java (#1659), so a key the owner
// registered in a browser on a computer opens the vault here with the same PRF output, nothing registered again:
//  - the PRF salt as the browser turns it into the hmac-secret salt: SHA-256("WebAuthn PRF" || 0x00 || salt)
//  - a clientDataJSON the server's check accepts: type, challenge, origin = the vault's origin, crossOrigin false
//
// Yubico's YubiKit for iOS has no hmac-secret extension in its FIDO2 session, so the app speaks CTAP2 itself
// (Ctap2Client below) over YubiKit's smart card interface (NFC, Lightning, USB-C). Everything here is plain
// Swift with no UIKit, so `swift test` checks it on Linux too (Tests/CapBundleTests/CtapTests.swift).
import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
#if canImport(CommonCrypto)
import CommonCrypto
#else
import _CryptoExtras
#endif

public enum Ctap {
    public struct Bad: Error, CustomStringConvertible {
        public let description: String
        public init(_ d: String) { description = d }
    }

    private static let prfLabel = Data("WebAuthn PRF".utf8)

    /// WebAuthn §10.1.4 prf: the salt the browser gives the authenticator's hmac-secret for the page's PRF input.
    public static func prfSalt(_ input: Data) -> Data {
        sha256(prfLabel + Data([0]) + input)
    }

    public static func sha256(_ d: Data) -> Data { Data(SHA256.hash(data: d)) }

    public static func hmac(key: Data, _ msg: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: msg, using: SymmetricKey(data: key)))
    }

    /**
     The CollectedClientData, serialized the way browsers do (WebAuthn §5.8.1.1: type, challenge, origin,
     crossOrigin in that order, nothing else). The challenge is the server's base64url text as it came.
     */
    public static func clientDataJson(type: String, challenge: String, origin: String) throws -> Data {
        guard type == "webauthn.get" || type == "webauthn.create" else { throw Bad("type") }
        guard challenge.count >= 16, challenge.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_" || $0 == "-") }) else { throw Bad("challenge") }
        guard origin.range(of: "^https?://[A-Za-z0-9.:\\[\\]-]+$", options: .regularExpression) != nil else { throw Bad("origin") }
        return Data("{\"type\":\"\(type)\",\"challenge\":\"\(challenge)\",\"origin\":\"\(origin)\",\"crossOrigin\":false}".utf8)
    }

    public static func b64(_ d: Data) -> String {
        d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    public static func unb64(_ s: String) -> Data? {
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/").replacingOccurrences(of: "=", with: "")
        while t.count % 4 != 0 { t += "=" }
        return Data(base64Encoded: t)
    }

    /// The PRF input for the credential the key answered with (the server's prf_salts, as evalByCredential).
    public static func saltFor(_ salts: [String: String], credentialId: Data) -> Data? {
        salts[b64(credentialId)].flatMap(unb64)
    }

    /// The assertion as the page's toJSON sends it (webauthn.ts): no extension results, PRF goes separately.
    public static func assertionJson(credentialId: Data, clientDataJson: Data, authData: Data, signature: Data, userHandle: Data?) -> [String: Any] {
        let id = b64(credentialId)
        var r: [String: Any] = ["clientDataJSON": b64(clientDataJson), "authenticatorData": b64(authData), "signature": b64(signature)]
        if let u = userHandle, !u.isEmpty { r["userHandle"] = b64(u) }
        return ["id": id, "rawId": id, "type": "public-key", "response": r, "authenticatorAttachment": "cross-platform", "clientExtensionResults": [String: Any]()]
    }

    /// The registration as the page's toJSON sends it. transports: how the key was reached ("nfc", "usb").
    public static func attestationJson(credentialId: Data, clientDataJson: Data, attestationObject: Data, transports: [String]) -> [String: Any] {
        let id = b64(credentialId)
        return ["id": id, "rawId": id, "type": "public-key",
                "response": ["clientDataJSON": b64(clientDataJson), "attestationObject": b64(attestationObject), "transports": transports] as [String: Any],
                "authenticatorAttachment": "cross-platform", "clientExtensionResults": [String: Any]()]
    }

    // ---------- authenticator data ----------

    public struct AuthData {
        public let raw: Data
        public let flags: UInt8
        public let credentialId: Data?
        public let extensions: Cbor?

        public init(_ raw: Data) throws {
            let b = [UInt8](raw)
            guard b.count >= 37 else { throw Bad("authenticator data too short") }
            self.raw = raw
            flags = b[32]
            var at = 37
            var cred: Data?
            if flags & 0x40 != 0 {
                guard b.count >= at + 18 else { throw Bad("attested credential data too short") }
                let n = Int(b[at + 16]) << 8 | Int(b[at + 17])
                at += 18
                guard b.count >= at + n else { throw Bad("credential id cut short") }
                cred = Data(b[at..<(at + n)])
                at += n
                let (_, used) = try Cbor.decodePrefix(Data(b[at...]))
                at += used
            }
            credentialId = cred
            if flags & 0x80 != 0 {
                let (e, used) = try Cbor.decodePrefix(Data(b[at...]))
                extensions = e
                at += used
            } else {
                extensions = nil
            }
            guard at == b.count else { throw Bad("authenticator data has bytes left over") }
        }
    }

    // ---------- AES-256-CBC without padding (the PIN protocols) ----------

    static func aesCbc(encrypt: Bool, key: Data, iv: Data, _ input: Data) throws -> Data {
        guard key.count == 32, iv.count == 16, input.count % 16 == 0 else { throw Bad("AES-CBC sizes") }
        #if canImport(CommonCrypto)
        var out = Data(count: input.count + 16)
        var moved = 0
        let outCount = out.count
        let s = out.withUnsafeMutableBytes { o in
            key.withUnsafeBytes { k in
                iv.withUnsafeBytes { v in
                    input.withUnsafeBytes { i in
                        CCCrypt(CCOperation(encrypt ? kCCEncrypt : kCCDecrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(0),
                                k.baseAddress, key.count, v.baseAddress, i.baseAddress, input.count, o.baseAddress, outCount, &moved)
                    }
                }
            }
        }
        guard s == kCCSuccess else { throw Bad("AES-CBC failed (\(s))") }
        return out.prefix(moved)
        #else
        let k = SymmetricKey(data: key)
        let v = try AES._CBC.IV(ivBytes: iv)
        return encrypt ? try AES._CBC.encrypt(input, using: k, iv: v, noPadding: true) : try AES._CBC.decrypt(input, using: k, iv: v, noPadding: true)
        #endif
    }
}

// ---------- CTAP2 PIN/UV auth protocols 1 and 2 (CTAP 2.1 §6.5.6, §6.5.7) ----------

public struct PinProtocol {
    public let version: Int
    public init(version: Int) { self.version = version }

    /// The platform's half of the key agreement and the shared secret with the authenticator's key.
    public func agree(with peer: Cbor) throws -> (platformKey: Cbor, shared: Data) {
        guard let x = peer[-2]?.data, let y = peer[-3]?.data, x.count == 32, y.count == 32 else { throw Ctap.Bad("the key's agreement key is not a P-256 COSE key") }
        let theirs = try P256.KeyAgreement.PublicKey(x963Representation: Data([4]) + x + y)
        let mine = P256.KeyAgreement.PrivateKey()
        let z = try mine.sharedSecretFromKeyAgreement(with: theirs).withUnsafeBytes { Data($0) }
        let pub = mine.publicKey.x963Representation
        let cose = Cbor.map([(.int(1), .int(2)), (.int(3), .int(-25)), (.int(-1), .int(1)), (.int(-2), .bytes(pub[1..<33])), (.int(-3), .bytes(pub[33..<65]))])
        return (cose, kdf(z))
    }

    public func kdf(_ z: Data) -> Data {
        if version == 1 { return Ctap.sha256(z) }
        let salt = Data(count: 32)
        func hkdf(_ info: String) -> Data {
            HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: z), salt: salt, info: Data(info.utf8), outputByteCount: 32).withUnsafeBytes { Data($0) }
        }
        return hkdf("CTAP2 HMAC key") + hkdf("CTAP2 AES key")
    }

    public func encrypt(_ key: Data, _ plain: Data, iv fixed: Data? = nil) throws -> Data {
        if version == 1 { return try Ctap.aesCbc(encrypt: true, key: key, iv: Data(count: 16), plain) }
        var iv = fixed ?? Data(count: 16)
        if fixed == nil { for i in 0..<16 { iv[i] = UInt8.random(in: 0...255) } }
        return iv + (try Ctap.aesCbc(encrypt: true, key: key.suffix(32), iv: iv, plain))
    }

    public func decrypt(_ key: Data, _ cipher: Data) throws -> Data {
        if version == 1 { return try Ctap.aesCbc(encrypt: false, key: key, iv: Data(count: 16), cipher) }
        guard cipher.count >= 32 else { throw Ctap.Bad("cipher text too short") }
        return try Ctap.aesCbc(encrypt: false, key: key.suffix(32), iv: Data(cipher.prefix(16)), Data(cipher.dropFirst(16)))
    }

    public func authenticate(_ key: Data, _ msg: Data) -> Data {
        version == 1 ? Ctap.hmac(key: key, msg).prefix(16) : Ctap.hmac(key: key.prefix(32), msg)
    }
}

// ---------- a CTAP2 client over any transport ----------

/// A CTAP2 error status from the key (CTAP 2.1 §8.2).
public struct CtapStatus: Error, CustomStringConvertible, Equatable {
    public let code: UInt8
    public init(_ code: UInt8) { self.code = code }
    public static let noCredentials = CtapStatus(0x2E)
    public static let pinInvalid = CtapStatus(0x31)
    public static let pinBlocked = CtapStatus(0x32)
    public static let pinAuthBlocked = CtapStatus(0x34)
    public static let pinNotSet = CtapStatus(0x35)
    public static let pinPolicyViolation = CtapStatus(0x37)
    public var description: String { String(format: "CTAP2 error 0x%02x", code) }
}

/**
 The CTAP2 commands the vault needs (getInfo, clientPIN, getAssertion and makeCredential with hmac-secret),
 sent through `transport`: a CTAP message (command byte + CBOR) in, the key's answer (status byte + CBOR) out.
 The app's transport frames it as NFCCTAP APDUs over YubiKit (YubiKeyBridge.swift); the tests use a fake key.
 Blocking: run it off the main thread.
 */
public final class Ctap2Client {
    public typealias Transport = (Data) throws -> Data
    private let transport: Transport
    public private(set) var info: Cbor = .map([])
    private var pin: PinProtocol = PinProtocol(version: 1)

    public init(transport: @escaping Transport) { self.transport = transport }

    @discardableResult
    func send(_ command: UInt8, _ body: Cbor?) throws -> Cbor? {
        var msg = Data([command])
        if let body { msg.append(body.encoded) }
        let r = try transport(msg)
        guard let status = r.first else { throw Ctap.Bad("empty answer from the key") }
        guard status == 0 else { throw CtapStatus(status) }
        return r.count > 1 ? try Cbor.decode(r.dropFirst()) : nil
    }

    /// authenticatorGetInfo; picks PIN protocol 2 when the key has it (YubiKey 5.7), else 1.
    public func start() throws {
        info = try send(0x04, nil) ?? .map([])
        let protocols = info[6]?.array?.compactMap(\.int) ?? [1]
        pin = PinProtocol(version: protocols.contains(2) ? 2 : 1)
    }

    public var hasHmacSecret: Bool { info[2]?.array?.contains(.text("hmac-secret")) ?? false }
    public var pinIsSet: Bool { info[4]?["clientPin"]?.bool ?? false }
    public var pinVersion: Int { pin.version }

    private func sharedSecret() throws -> (Cbor, Data) {
        guard let r = try send(0x06, .map([(.int(1), .int(pin.version)), (.int(2), .int(2))])), let k = r[1] else { throw Ctap.Bad("no key agreement key") }
        return try pin.agree(with: k)
    }

    /// How many PIN tries are left (clientPIN getPINRetries).
    public func pinRetries() throws -> Int {
        try send(0x06, .map([(.int(1), .int(pin.version)), (.int(2), .int(1))]))?[3]?.int ?? 0
    }

    /// A PIN/UV auth token for `permissions` (0x01 makeCredential, 0x02 getAssertion) on rpId.
    public func pinToken(_ pinText: String, permissions: Int, rpId: String) throws -> Data {
        guard !pinText.isEmpty else { throw CtapStatus.pinInvalid }
        let (platformKey, shared) = try sharedSecret()
        let hash = Ctap.sha256(Data(pinText.utf8)).prefix(16)
        let enc = try pin.encrypt(shared, Data(hash))
        let withPermissions = info[4]?["pinUvAuthToken"]?.bool ?? false
        var req: [(Cbor, Cbor)] = [(.int(1), .int(pin.version)), (.int(2), .int(withPermissions ? 9 : 5)), (.int(3), platformKey), (.int(6), .bytes(enc))]
        if withPermissions { req += [(.int(9), .int(permissions)), (.int(10), .text(rpId))] }
        guard let r = try send(0x06, .map(req)), let tokenEnc = r[2]?.data else { throw Ctap.Bad("no PIN token") }
        return try pin.decrypt(shared, tokenEnc)
    }

    public struct Assertion {
        public let credentialId: Data
        public let authData: Data
        public let signature: Data
        public let userHandle: Data?
        /// hmac-secret's first output (the browser's prf results.first), nil when no salt was given
        public let prf: Data?
    }

    /**
     getAssertion for one of `allow` (the vault always lists its credentials). The PRF salt depends on which
     credential the key holds (evalByCredential), so with more than one the key is first asked silently
     (up=false, CTAP 2.1 "pre-flight") which of them it has. `salts` maps credential id (base64url) to the
     page's PRF input; it is turned into the hmac-secret salt with Ctap.prfSalt.
     */
    public func getAssertion(rpId: String, clientDataHash: Data, allow: [Data], token: Data, salts: [String: String]) throws -> Assertion {
        guard !allow.isEmpty else { throw Ctap.Bad("no credentials to ask for") }
        var chosen = allow
        if allow.count > 1 {
            chosen = []
            for id in allow {
                let probe: Cbor = .map([(.int(1), .text(rpId)), (.int(2), .bytes(clientDataHash)),
                                        (.int(3), .array([Self.descriptor(id)])), (.int(5), .map([(.text("up"), .bool(false))]))])
                if (try? send(0x02, probe)) != nil { chosen = [id]; break }
            }
            if chosen.isEmpty { throw CtapStatus.noCredentials }
        }
        var ext: Cbor?
        var shared: Data?
        if hasHmacSecret, let salt = Ctap.saltFor(salts, credentialId: chosen[0]) {
            let (platformKey, s) = try sharedSecret()
            shared = s
            let saltEnc = try pin.encrypt(s, Ctap.prfSalt(salt))
            var hs: [(Cbor, Cbor)] = [(.int(1), platformKey), (.int(2), .bytes(saltEnc)), (.int(3), .bytes(pin.authenticate(s, saltEnc)))]
            if pin.version != 1 { hs.append((.int(4), .int(pin.version))) }
            ext = .map([(.text("hmac-secret"), .map(hs))])
        }
        var req: [(Cbor, Cbor)] = [(.int(1), .text(rpId)), (.int(2), .bytes(clientDataHash)), (.int(3), .array(chosen.map(Self.descriptor))),
                                   (.int(6), .bytes(pin.authenticate(token, clientDataHash))), (.int(7), .int(pin.version))]
        if let ext { req.append((.int(4), ext)) }
        guard let r = try send(0x02, .map(req)), let ad = r[2]?.data, let sig = r[3]?.data else { throw Ctap.Bad("no assertion") }
        let id = r[1]?["id"]?.data ?? chosen[0]
        let parsed = try Ctap.AuthData(ad)
        var prf: Data?
        if let shared, let out = parsed.extensions?["hmac-secret"]?.data {
            let plain = try pin.decrypt(shared, out)
            if plain.count == 32 || plain.count == 64 { prf = plain.prefix(32) }
        }
        return Assertion(credentialId: id, authData: ad, signature: sig, userHandle: r[4]?["id"]?.data, prf: prf)
    }

    public struct Registration {
        public let credentialId: Data
        /// fmt "none" (the vault asks for no attestation)
        public let attestationObject: Data
        /// whether the key turned hmac-secret on for this credential (the page's prf.enabled)
        public let prfEnabled: Bool
    }

    /// makeCredential with hmac-secret, from the server's registration options (the page's JSON).
    public func makeCredential(options o: [String: Any], clientDataHash: Data, token: Data) throws -> Registration {
        guard let rp = o["rp"] as? [String: Any], let rpId = rp["id"] as? String,
              let user = o["user"] as? [String: Any], let uid = (user["id"] as? String).flatMap(Ctap.unb64) else { throw Ctap.Bad("rp or user") }
        let algs = (o["pubKeyCredParams"] as? [[String: Any]] ?? []).compactMap { ($0["alg"] as? NSNumber)?.intValue ?? ($0["alg"] as? Int) }
        guard !algs.isEmpty else { throw Ctap.Bad("pubKeyCredParams") }
        let exclude = (o["excludeCredentials"] as? [[String: Any]] ?? []).compactMap { ($0["id"] as? String).flatMap(Ctap.unb64) }
        let sel = o["authenticatorSelection"] as? [String: Any] ?? [:]
        let wantsRk = (sel["residentKey"] as? String).map { $0 == "required" || $0 == "preferred" } ?? (sel["requireResidentKey"] as? Bool ?? false)
        let rk = wantsRk && (info[4]?["rk"]?.bool ?? false)
        var u: [(Cbor, Cbor)] = [(.text("id"), .bytes(uid))]
        if let n = user["name"] as? String { u.append((.text("name"), .text(n))) }
        if let n = user["displayName"] as? String { u.append((.text("displayName"), .text(n))) }
        var r: [(Cbor, Cbor)] = [(.text("id"), .text(rpId))]
        if let n = rp["name"] as? String { r.append((.text("name"), .text(n))) }
        var req: [(Cbor, Cbor)] = [(.int(1), .bytes(clientDataHash)), (.int(2), .map(r)), (.int(3), .map(u)),
                                   (.int(4), .array(algs.map { .map([(.text("alg"), .int($0)), (.text("type"), .text("public-key"))]) })),
                                   (.int(8), .bytes(pin.authenticate(token, clientDataHash))), (.int(9), .int(pin.version))]
        if !exclude.isEmpty { req.append((.int(5), .array(exclude.map(Self.descriptor)))) }
        if hasHmacSecret { req.append((.int(6), .map([(.text("hmac-secret"), .bool(true))]))) }
        if rk { req.append((.int(7), .map([(.text("rk"), .bool(true))]))) }
        guard let a = try send(0x01, .map(req)), let ad = a[2]?.data else { throw Ctap.Bad("no attestation") }
        let parsed = try Ctap.AuthData(ad)
        guard let id = parsed.credentialId else { throw Ctap.Bad("no credential in the attestation") }
        let att = Cbor.map([(.text("fmt"), .text("none")), (.text("attStmt"), .map([])), (.text("authData"), .bytes(ad))])
        return Registration(credentialId: id, attestationObject: att.encoded, prfEnabled: parsed.extensions?["hmac-secret"]?.bool ?? false)
    }

    static func descriptor(_ id: Data) -> Cbor { .map([(.text("id"), .bytes(id)), (.text("type"), .text("public-key"))]) }
}
