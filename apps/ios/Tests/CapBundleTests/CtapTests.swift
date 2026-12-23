// #1663: checks Ctap.swift, KeyRequest.swift and Passkey.swift without a phone or a YubiKey, with the same known
// values as the Android app's test (apps/android/test/CtapTest.java): the WebAuthn Level 3 spec's own PRF test
// vectors (§16.17.1, seed "WebAuthn PRF test vectors") and the clientDataJSON Chromium 158 itself made at
// https://vault.example.com. A fake key (FakeKey below) answers CTAP2 the way a YubiKey does, PIN protocols 1 and 2,
// so the whole sign-in (PIN token, pre-flight, hmac-secret, signature) is run end to end.
import XCTest
@testable import CapBundle
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

func hex(_ s: String) -> Data {
    var d = Data()
    var i = s.startIndex
    while i < s.endIndex {
        let j = s.index(i, offsetBy: 2)
        d.append(UInt8(s[i..<j], radix: 16)!)
        i = j
    }
    return d
}

func seed(_ last: UInt8) -> Data { Data("WebAuthn PRF test vectors".utf8) + Data([last]) }

final class CtapTests: XCTestCase {
    func testSpecPrfVectors() {
        XCTAssertEqual(seed(2), hex("576562417574686e20505246207465737420766563746f727302"))
        XCTAssertEqual(Ctap.prfSalt(seed(2)), hex("527413ebb48293772df30f031c5ac4650c7de14bf9498671ae163447b6a772b3"))
        XCTAssertEqual(Ctap.prfSalt(seed(3)), hex("d68ac03329a10ee5e0ec834492bb9a96a0e547baf563bf78ccbe8789b22e776b"))
        XCTAssertNotEqual(Ctap.prfSalt(seed(2)), Ctap.sha256(seed(2)))
        let credRandom = Ctap.sha256(seed(6))
        XCTAssertEqual(credRandom, hex("437e065e723a98b2f08f39d8baf7c53ecb3c363c5e5104bdaaf5d5ca2e028154"))
        XCTAssertEqual(Ctap.hmac(key: credRandom, Ctap.prfSalt(seed(2))), hex("3c33e07d202c3b029cc21f1722767021bf27d595933b3d2b6a1b9d5dddc77fae"))
        XCTAssertEqual(Ctap.hmac(key: credRandom, Ctap.prfSalt(seed(3))), hex("a62a8773b19cda90d7ed4ef72a80a804320dbd3997e2f663805ad1fd3293d50b"))
        let credId = Ctap.sha256(seed(0))
        XCTAssertEqual(Ctap.b64(credId), "e02eZ9lPp0UdkF4vGRO4-NxlhWBkL1FCmsmb1tTfRyE")
        let salts = ["e02eZ9lPp0UdkF4vGRO4-NxlhWBkL1FCmsmb1tTfRyE": Ctap.b64(Data([9, 10, 11, 12])), "AAAA": "AQID"]
        XCTAssertEqual(Ctap.saltFor(salts, credentialId: credId), Data([9, 10, 11, 12]))
        XCTAssertNil(Ctap.saltFor(salts, credentialId: Data([1, 2, 3])))
    }

    func testClientDataIsChromiums() throws {
        let get = try Ctap.clientDataJson(type: "webauthn.get", challenge: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", origin: "https://vault.example.com")
        XCTAssertEqual(String(data: get, encoding: .utf8), "{\"type\":\"webauthn.get\",\"challenge\":\"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\",\"origin\":\"https://vault.example.com\",\"crossOrigin\":false}")
        let create = try Ctap.clientDataJson(type: "webauthn.create", challenge: "q83vEjRWeJA_q83vEjRWeA", origin: "https://vault.example.com")
        XCTAssertEqual(String(data: create, encoding: .utf8), "{\"type\":\"webauthn.create\",\"challenge\":\"q83vEjRWeJA_q83vEjRWeA\",\"origin\":\"https://vault.example.com\",\"crossOrigin\":false}")
        XCTAssertThrowsError(try Ctap.clientDataJson(type: "webauthn.get", challenge: "abc\",\"origin\":\"https://evil.test", origin: "https://vault.example.com"))
        XCTAssertThrowsError(try Ctap.clientDataJson(type: "webauthn.get", challenge: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", origin: "https://vault.example.com/\"x"))
        XCTAssertThrowsError(try Ctap.clientDataJson(type: "payment.get", challenge: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", origin: "https://vault.example.com"))
    }

    func testCborRoundTripAndCanonicalOrder() throws {
        let m = Cbor.map([(.text("rk"), .bool(true)), (.int(-2), .bytes(Data([1, 2]))), (.int(10), .text("x")), (.int(1), .array([.int(-7), .null]))])
        let e = m.encoded
        // CTAP2 canonical: 1, 10, -2 (0x21), "rk"
        XCTAssertEqual(Array(e.prefix(2)), [0xa4, 0x01])
        let back = try Cbor.decode(e)
        XCTAssertEqual(back, m)
        XCTAssertEqual(back[1]?.array?.first?.int, -7)
        XCTAssertEqual(back["rk"]?.bool, true)
        XCTAssertThrowsError(try Cbor.decode(Data([0x5a, 0xff, 0xff, 0xff, 0xff]))) // a byte string longer than the data
    }

    func testPinProtocolsAgree() throws {
        for v in [1, 2] {
            let p = PinProtocol(version: v)
            let key = FakeKey.agreementKey()
            let (platform, shared) = try p.agree(with: FakeKey.cose(key.publicKey))
            let theirs = try FakeKey.sharedFrom(platform, key: key, version: v)
            XCTAssertEqual(shared, theirs, "protocol \(v)")
            let plain = Data((0..<32).map { UInt8($0) })
            XCTAssertEqual(try p.decrypt(shared, try p.encrypt(shared, plain)), plain)
            XCTAssertEqual(p.authenticate(shared, plain).count, v == 1 ? 16 : 32)
        }
    }

    func testSignInWithThePrfOfTheCredentialTheKeyHolds() throws {
        for v in [1, 2] {
            let key = FakeKey(pin: "123456", protocols: [v])
            let origin = "https://vault.example.com"
            _ = try key.register(rpId: "vault.example.com")
            let mine = key.credentials[0].id
            let other = Data(repeating: 7, count: 32)
            let client = Ctap2Client(transport: key.handle)
            try client.start()
            XCTAssertEqual(client.pinVersion, v)
            let req = try KeyRequest.parse([
                "id": "r1", "op": "get",
                "options": ["challenge": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", "rpId": "vault.example.com", "userVerification": "required",
                            "allowCredentials": [["id": Ctap.b64(other)], ["id": Ctap.b64(mine)]]],
                "salts": [Ctap.b64(other): Ctap.b64(Data([1])), Ctap.b64(mine): Ctap.b64(Data([9, 9]))],
            ] as [String: Any], origin: origin)
            let a = try req.run(client, pin: "123456", origin: origin, transport: "nfc")
            XCTAssertEqual(a["ok"] as? Bool, true)
            let cred = a["credential"] as! [String: Any]
            XCTAssertEqual(cred["id"] as? String, Ctap.b64(mine), "the key's own credential, found by the pre-flight")
            let r = cred["response"] as! [String: Any]
            let ad = Ctap.unb64(r["authenticatorData"] as! String)!
            let cd = Ctap.unb64(r["clientDataJSON"] as! String)!
            let sig = try P256.Signing.ECDSASignature(derRepresentation: Ctap.unb64(r["signature"] as! String)!)
            XCTAssertTrue(key.credentials[0].key.publicKey.isValidSignature(sig, for: ad + Ctap.sha256(cd)))
            XCTAssertEqual(ad[32] & 0x05, 0x05, "user present and verified")
            // the same output a browser's prf results.first gives for this credential and salt
            XCTAssertEqual(a["prf"] as? String, Ctap.b64(Ctap.hmac(key: key.credentials[0].credRandom, Ctap.prfSalt(Data([9, 9])))))
            XCTAssertNil(cred["prf"], "the PRF output never goes inside the credential")
            XCTAssertTrue((cred["clientExtensionResults"] as? [String: Any])?.isEmpty ?? false)
        }
    }

    func testWrongPinAndUnknownCredential() throws {
        let key = FakeKey(pin: "123456", protocols: [2])
        _ = try key.register(rpId: "vault.example.com")
        let client = Ctap2Client(transport: key.handle)
        try client.start()
        XCTAssertThrowsError(try client.pinToken("000000", permissions: 2, rpId: "vault.example.com")) { XCTAssertEqual($0 as? CtapStatus, .pinInvalid) }
        XCTAssertEqual(try client.pinRetries(), 7)
        let token = try client.pinToken("123456", permissions: 2, rpId: "vault.example.com")
        XCTAssertThrowsError(try client.getAssertion(rpId: "vault.example.com", clientDataHash: Data(count: 32), allow: [Data([1]), Data([2])], token: token, salts: [:])) {
            XCTAssertEqual($0 as? CtapStatus, .noCredentials)
        }
    }

    func testRegisterTurnsHmacSecretOn() throws {
        let key = FakeKey(pin: "1234", protocols: [1, 2])
        let client = Ctap2Client(transport: key.handle)
        try client.start()
        let origin = "https://vault.example.com"
        let req = try KeyRequest.parse("{\"id\":\"c\",\"op\":\"create\",\"options\":{\"challenge\":\"q83vEjRWeJA_q83vEjRWeA\",\"rp\":{\"id\":\"vault.example.com\",\"name\":\"CAP\"},\"user\":{\"id\":\"AQID\",\"name\":\"a@example.com\",\"displayName\":\"a\"},\"pubKeyCredParams\":[{\"type\":\"public-key\",\"alg\":-7}],\"authenticatorSelection\":{\"residentKey\":\"required\"}}}", origin: origin)
        let a = try req.run(client, pin: "1234", origin: origin, transport: "usb")
        XCTAssertEqual(a["enabled"] as? Bool, true)
        let cred = a["credential"] as! [String: Any]
        let att = try Cbor.decode(Ctap.unb64((cred["response"] as! [String: Any])["attestationObject"] as! String)!)
        XCTAssertEqual(att["fmt"]?.string, "none")
        let ad = try Ctap.AuthData(att["authData"]!.data!)
        XCTAssertEqual(ad.credentialId.map(Ctap.b64), cred["id"] as? String)
        XCTAssertEqual((cred["response"] as! [String: Any])["transports"] as? [String], ["usb"])
        XCTAssertTrue(key.credentials[0].rk)
    }

    func testRequestsAreChecked() {
        let o = "https://vault.example.com"
        XCTAssertThrowsError(try KeyRequest.parse(["id": "x", "op": "get", "options": ["challenge": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", "rpId": "evil.test"]] as [String: Any], origin: o))
        XCTAssertThrowsError(try KeyRequest.parse(["id": "x", "op": "get", "options": ["challenge": "short", "rpId": "vault.example.com"]] as [String: Any], origin: o))
        XCTAssertThrowsError(try KeyRequest.parse(["id": "x", "op": "sign"] as [String: Any], origin: o))
        XCTAssertEqual(try KeyRequest.parse(["op": "unlocked", "on": true, "minutes": 60] as [String: Any], origin: o).op, .unlocked(on: true, minutes: 60))
        XCTAssertEqual(try KeyRequest.parse(["op": "unlocked", "on": true, "minutes": 3] as [String: Any], origin: o).op, .unlocked(on: true, minutes: 15))
    }

    // ---------- the passkey provider ----------

    func testPasskeyMadeThenUsed() throws {
        let made = try Passkey.make(rpId: "example.com", userHandle: Data([1, 2, 3]), userName: "a@example.com", userDisplayName: "", algs: [-7, -257], now: 1_700_000_000_000)
        let att = try Cbor.decode(made.attestationObject)
        XCTAssertEqual(att["fmt"]?.string, "none")
        let ad = try Ctap.AuthData(att["authData"]!.data!)
        XCTAssertEqual(ad.flags, 0x5d, "UP UV BE BS AT")
        XCTAssertEqual(ad.credentialId, made.credentialId)
        XCTAssertEqual(made.stored["userDisplayName"] as? String, "a@example.com")
        XCTAssertEqual(Array(att["authData"]!.data![37..<53]), Array(Passkey.aaguid))
        // used later from the vault item: the JSON the page hands back
        let json = String(data: try JSONSerialization.data(withJSONObject: made.stored), encoding: .utf8)!
        let p = try Passkey.Stored(json)
        let cdh = Ctap.sha256(Data("client data".utf8))
        let s = try Passkey.assertion(p, rpId: "example.com", allow: [made.credentialId], clientDataHash: cdh)
        XCTAssertEqual(s.userHandle, Data([1, 2, 3]))
        XCTAssertEqual(s.authData.count, 37)
        XCTAssertEqual(s.authData[32], 0x1d)
        let pub = try P256.Signing.PrivateKey(derRepresentation: Ctap.unb64(p.privateKey)!).publicKey
        XCTAssertTrue(pub.isValidSignature(try P256.Signing.ECDSASignature(derRepresentation: s.signature), for: s.authData + cdh))
        XCTAssertThrowsError(try Passkey.assertion(p, rpId: "evil.test", allow: [], clientDataHash: cdh))
        XCTAssertThrowsError(try Passkey.assertion(p, rpId: "example.com", allow: [Data([9])], clientDataHash: cdh))
        XCTAssertThrowsError(try Passkey.make(rpId: "example.com", userHandle: Data([1]), userName: "", userDisplayName: "", algs: [-257], now: 0))
    }

    func testPasskeyFromTheBrowserExtension() throws {
        // a key as WebCrypto exports it (pkcs8 with the public key inside), the way the extension stores it
        let k = P256.Signing.PrivateKey()
        let p = try Passkey.Stored(["credentialId": "AQID", "rpId": "example.com", "userHandle": "BAUG", "privateKey": Ctap.b64(k.derRepresentation)] as [String: Any])
        let s = try Passkey.assertion(p, rpId: "example.com", allow: [], clientDataHash: Data(count: 32))
        XCTAssertTrue(k.publicKey.isValidSignature(try P256.Signing.ECDSASignature(derRepresentation: s.signature), for: s.authData + Data(count: 32)))
    }
}

// ---------- a fake YubiKey that answers CTAP2 ----------

final class FakeKey {
    struct Credential {
        let id: Data
        let rpId: String
        let key: P256.Signing.PrivateKey
        let credRandom: Data
        let rk: Bool
    }

    let pin: String
    let protocols: [Int]
    var credentials: [Credential] = []
    var retries = 8
    private var agreement = FakeKey.agreementKey()
    private var token = Data((0..<32).map { _ in UInt8.random(in: 0...255) })

    init(pin: String, protocols: [Int]) {
        self.pin = pin
        self.protocols = protocols
    }

    static func agreementKey() -> P256.KeyAgreement.PrivateKey { P256.KeyAgreement.PrivateKey() }

    static func cose(_ k: P256.KeyAgreement.PublicKey) -> Cbor {
        let p = k.x963Representation
        return .map([(.int(1), .int(2)), (.int(3), .int(-25)), (.int(-1), .int(1)), (.int(-2), .bytes(p[1..<33])), (.int(-3), .bytes(p[33..<65]))])
    }

    static func sharedFrom(_ platform: Cbor, key: P256.KeyAgreement.PrivateKey, version: Int) throws -> Data {
        let pub = try P256.KeyAgreement.PublicKey(x963Representation: Data([4]) + platform[-2]!.data! + platform[-3]!.data!)
        let z = try key.sharedSecretFromKeyAgreement(with: pub).withUnsafeBytes { Data($0) }
        return PinProtocol(version: version).kdf(z)
    }

    func register(rpId: String) throws -> Credential {
        let c = Credential(id: Data((0..<32).map { _ in UInt8.random(in: 0...255) }), rpId: rpId, key: P256.Signing.PrivateKey(),
                           credRandom: Data((0..<32).map { _ in UInt8.random(in: 0...255) }), rk: false)
        credentials.append(c)
        return c
    }

    func handle(_ msg: Data) throws -> Data {
        let cmd = msg[msg.startIndex]
        let body = msg.count > 1 ? try Cbor.decode(msg.dropFirst()) : Cbor.map([])
        do {
            let r = try answer(cmd, body)
            return Data([0]) + (r?.encoded ?? Data())
        } catch let s as CtapStatus {
            return Data([s.code])
        }
    }

    private func answer(_ cmd: UInt8, _ b: Cbor) throws -> Cbor? {
        switch cmd {
        case 0x04:
            return .map([(.int(1), .array([.text("FIDO_2_0"), .text("FIDO_2_1")])), (.int(2), .array([.text("hmac-secret")])),
                         (.int(4), .map([(.text("rk"), .bool(true)), (.text("clientPin"), .bool(true)), (.text("pinUvAuthToken"), .bool(protocols.contains(2)))])),
                         (.int(6), .array(protocols.map { .int($0) }))])
        case 0x06:
            let v = b[1]!.int!
            guard protocols.contains(v) else { throw CtapStatus(0x02) }
            switch b[2]!.int! {
            case 1: return .map([(.int(3), .int(retries))])
            case 2: return .map([(.int(1), Self.cose(agreement.publicKey))])
            case 5, 9:
                let shared = try Self.sharedFrom(b[3]!, key: agreement, version: v)
                let p = PinProtocol(version: v)
                let hash = try p.decrypt(shared, b[6]!.data!)
                guard hash == Ctap.sha256(Data(pin.utf8)).prefix(16) else { retries -= 1; agreement = Self.agreementKey(); throw CtapStatus.pinInvalid }
                retries = 8
                return .map([(.int(2), .bytes(try p.encrypt(shared, token)))])
            default: throw CtapStatus(0x02)
            }
        case 0x02:
            let rpId = b[1]!.string!, cdh = b[2]!.data!
            let allow = b[3]?.array?.compactMap { $0["id"]?.data } ?? []
            guard let c = credentials.first(where: { $0.rpId == rpId && allow.contains($0.id) }) else { throw CtapStatus.noCredentials }
            let silent = b[5]?["up"]?.bool == false
            var flags: UInt8 = silent ? 0 : 0x01
            if let v = b[7]?.int, let param = b[6]?.data {
                guard PinProtocol(version: v).authenticate(token, cdh) == param else { throw CtapStatus(0x33) }
                flags |= 0x04
            }
            var ext: Cbor?
            if let hs = b[4]?["hmac-secret"] {
                let v = hs[4]?.int ?? 1
                let p = PinProtocol(version: v)
                let shared = try Self.sharedFrom(hs[1]!, key: agreement, version: v)
                guard p.authenticate(shared, hs[2]!.data!) == hs[3]!.data! else { throw CtapStatus(0x33) }
                let salt = try p.decrypt(shared, hs[2]!.data!)
                ext = .map([(.text("hmac-secret"), .bytes(try p.encrypt(shared, Ctap.hmac(key: c.credRandom, salt))))])
                flags |= 0x80
            }
            var ad = Ctap.sha256(Data(rpId.utf8)) + Data([flags, 0, 0, 0, 1])
            if let ext { ad.append(ext.encoded) }
            let sig = try c.key.signature(for: ad + cdh).derRepresentation
            return .map([(.int(1), Ctap2Client.descriptor(c.id)), (.int(2), .bytes(ad)), (.int(3), .bytes(sig)), (.int(4), .map([(.text("id"), .bytes(Data([1, 2, 3])))]))])
        case 0x01:
            let cdh = b[1]!.data!, rpId = b[2]!["id"]!.string!
            guard let v = b[9]?.int, PinProtocol(version: v).authenticate(token, cdh) == b[8]?.data else { throw CtapStatus(0x33) }
            let c = Credential(id: Data((0..<16).map { _ in UInt8.random(in: 0...255) }), rpId: rpId, key: P256.Signing.PrivateKey(),
                               credRandom: Data(count: 32), rk: b[7]?["rk"]?.bool ?? false)
            credentials.append(c)
            let hs = b[6]?["hmac-secret"]?.bool == true
            var ad = Ctap.sha256(Data(rpId.utf8)) + Data([UInt8(0x45) | (hs ? UInt8(0x80) : UInt8(0)), 0, 0, 0, 0]) + Data(count: 16) + Data([0, UInt8(c.id.count)]) + c.id
            ad.append(Passkey.coseKey(c.key.publicKey))
            if hs { ad.append(Cbor.map([(.text("hmac-secret"), .bool(true))]).encoded) }
            return .map([(.int(1), .text("packed")), (.int(2), .bytes(ad)), (.int(3), .map([]))])
        default:
            throw CtapStatus(0x01)
        }
    }
}
