import XCTest
@testable import CapBundle

final class VaultStateTests: XCTestCase {
    func testThePageSaysOpenWithAndWithoutALockTime() {
        XCTAssertEqual(VaultState.parse(#"{"op":"state","open":true,"until":null}"#), VaultState(open: true, until: nil))
        XCTAssertEqual(VaultState.parse(#"{"op":"state","open":true,"until":1798675200000}"#), VaultState(open: true, until: 1798675200000))
        XCTAssertEqual(VaultState.parse(#"{"op":"state","open":false,"until":null}"#), .closed)
        XCTAssertEqual(VaultState.parse(#"{"op":"state","open":false,"until":5}"#), .closed, "a closed vault has no lock time")
    }

    func testAnythingElseFromThePageIsRefused() {
        XCTAssertNil(VaultState.parse(nil))
        XCTAssertNil(VaultState.parse(["op": "state", "open": true]), "only a string is read")
        XCTAssertNil(VaultState.parse(#"{"op":"other","open":true}"#))
        XCTAssertNil(VaultState.parse(#"{"op":"state"}"#))
        XCTAssertNil(VaultState.parse(#"{"op":"state","open":1}"#), "1 is not true")
        XCTAssertNil(VaultState.parse(#"{"op":"state","open":"true"}"#))
        XCTAssertNil(VaultState.parse(#"{"op":"state","open":true,"until":"soon"}"#))
        XCTAssertNil(VaultState.parse(#"{"op":"state","open":true,"until":true}"#))
        XCTAssertNil(VaultState.parse(#"{"op":"state","open":true,"until":-1}"#))
        XCTAssertNil(VaultState.parse("not json"))
        XCTAssertNil(VaultState.parse(#"{"op":"state","open":true,"pad":""# + String(repeating: "x", count: 300) + #""}"#), "too long")
    }

    func testWhatTheKeychainHoldsReadsBackTheSame() {
        for s in [VaultState(open: true, until: nil), VaultState(open: true, until: 1798675200000), VaultState.closed] {
            XCTAssertEqual(VaultState.read(s.data), s)
        }
        XCTAssertNil(VaultState.read(nil))
        XCTAssertNil(VaultState.read(Data()))
        XCTAssertNil(VaultState.read(Data("{}".utf8)))
        XCTAssertNil(VaultState.read(Data(#"{"open":1}"#.utf8)))
    }

    func testTheExtensionOpensOnlyWhileTheAppsVaultIsOpen() {
        let now = 1798675200000.0
        XCTAssertFalse(VaultState.staysOpen(nil, nowMs: now), "nothing written: the master password")
        XCTAssertFalse(VaultState.staysOpen(.closed, nowMs: now), "locked or signed out in the app")
        XCTAssertTrue(VaultState.staysOpen(VaultState(open: true, until: nil), nowMs: now), "no lock time")
        XCTAssertTrue(VaultState.staysOpen(VaultState(open: true, until: now + 1), nowMs: now))
        XCTAssertFalse(VaultState.staysOpen(VaultState(open: true, until: now), nowMs: now), "the lock time passed")
        XCTAssertFalse(VaultState.staysOpen(VaultState(open: true, until: now - 60_000), nowMs: now))
    }
}
