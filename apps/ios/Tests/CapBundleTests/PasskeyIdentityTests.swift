// #1673: the passkey names the provider hands to ASCredentialIdentityStore (CapBundle PasskeyIdentity.swift).
import Foundation
import XCTest
@testable import CapBundle

final class PasskeyIdentityTests: XCTestCase {
    func testOnlyNamesOfPasskeysPass() {
        let json = """
        [{"rpId":"webauthn.io","userName":"bob","credentialId":"AQID","userHandle":"BAU"},
         {"rpId":"example.com","userName":"amy","credentialId":"CQoL"},
         {"rpId":"example.com","userName":"dup","credentialId":"CQoL"},
         {"rpId":"https://evil.example","userName":"x","credentialId":"DA0"},
         {"rpId":"Example.COM","userName":"x","credentialId":"Dg8"},
         {"rpId":"example.com","userName":"x","credentialId":""},
         {"rpId":"example.com","userName":"leak","credentialId":"EBE","privateKey":"MIGH"},
         "not an object"]
        """
        let got = PasskeyIdentity.parse(json)
        XCTAssertEqual(got.map(\.rpId), ["example.com", "webauthn.io"])
        XCTAssertEqual(got.map(\.userName), ["amy", "bob"])
        XCTAssertEqual(got[0].credentialId, Data([9, 10, 11]))
        XCTAssertEqual(got[0].userHandle, Data())
        XCTAssertEqual(got[1].credentialId, Data([1, 2, 3]))
        XCTAssertEqual(got[1].userHandle, Data([4, 5]))
    }

    func testBrokenListIsEmpty() {
        XCTAssertEqual(PasskeyIdentity.parse("{}"), [])
        XCTAssertEqual(PasskeyIdentity.parse("nope"), [])
        XCTAssertEqual(PasskeyIdentity.parse("[]"), [])
    }

    func testLimit() {
        let many = (0..<(PasskeyIdentity.limit + 5)).map { i in
            "{\"rpId\":\"s\(i).example\",\"userName\":\"u\",\"credentialId\":\"\(Ctap.b64(Data([UInt8(i & 255), UInt8(i >> 8), 1])))\"}"
        }
        XCTAssertEqual(PasskeyIdentity.parse("[" + many.joined(separator: ",") + "]").count, PasskeyIdentity.limit)
    }

    // the stored passkey the page hands back for a name in the list signs as before (Passkey.swift, shared by iOS and macOS)
    func testListedPasskeySigns() throws {
        let made = try Passkey.make(rpId: "webauthn.io", userHandle: Data([4, 5]), userName: "bob", userDisplayName: "bob", algs: [Passkey.es256], now: 1)
        let ids = PasskeyIdentity.parse(String(data: try JSONSerialization.data(withJSONObject: [[
            "rpId": "webauthn.io", "userName": "bob", "credentialId": Ctap.b64(made.credentialId), "userHandle": "BAU",
        ]]), encoding: .utf8)!)
        XCTAssertEqual(ids.count, 1)
        let s = try Passkey.assertion(try Passkey.Stored(made.stored), rpId: ids[0].rpId, allow: [ids[0].credentialId], clientDataHash: Data(repeating: 7, count: 32))
        XCTAssertEqual(s.credentialId, made.credentialId)
        XCTAssertEqual(s.userHandle, ids[0].userHandle)
    }
}
