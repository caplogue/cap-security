import XCTest
@testable import CapBundle

final class AutoFillMatchTests: XCTestCase {
    func testHostsFromServiceIdentifiers() {
        XCTAssertEqual(AutoFillMatch.hosts(urls: ["https://Login.Example.com/signin?x=1", "https://login.example.com/other"], domains: ["shop.example.net."]),
                       ["login.example.com", "shop.example.net"])
        XCTAssertEqual(AutoFillMatch.hosts(urls: ["example.org"], domains: []), ["example.org"])
        XCTAssertEqual(AutoFillMatch.hosts(urls: ["", "https://"], domains: ["", "bad host"]), [])
    }

    func testOnlyTheExactHost() {
        let req = ["login.example.com"]
        XCTAssertTrue(AutoFillMatch.allows(savedURL: "https://login.example.com/", for: req))
        XCTAssertTrue(AutoFillMatch.allows(savedURL: "login.example.com", for: req))
        XCTAssertFalse(AutoFillMatch.allows(savedURL: "https://www.example.com/", for: req))
        XCTAssertFalse(AutoFillMatch.allows(savedURL: "https://example.com/", for: req))
        XCTAssertFalse(AutoFillMatch.allows(savedURL: "https://login.example.com.evil.test/", for: req))
        XCTAssertFalse(AutoFillMatch.allows(savedURL: "", for: req))
        XCTAssertFalse(AutoFillMatch.allows(savedURL: "https://login.example.com/", for: []))
    }

    // #2188: what a save request may be offered for
    func testSaveTarget() {
        XCTAssertEqual(AutoFillMatch.saveTarget(identifier: "https://Login.Example.com/signin", isURL: true, vaultHost: "vault.example.com")?.host, "login.example.com")
        XCTAssertEqual(AutoFillMatch.saveTarget(identifier: "https://login.example.com/", isURL: true, vaultHost: nil)?.scheme, "https")
        XCTAssertEqual(AutoFillMatch.saveTarget(identifier: "example.org", isURL: false, vaultHost: nil)?.scheme, "https")
        XCTAssertNil(AutoFillMatch.saveTarget(identifier: "http://login.example.com/", isURL: true, vaultHost: nil))
        XCTAssertEqual(AutoFillMatch.saveTarget(identifier: "http://localhost:8797/login", isURL: true, vaultHost: nil)?.scheme, "http")
        XCTAssertNil(AutoFillMatch.saveTarget(identifier: "https://vault.example.com/", isURL: true, vaultHost: "vault.example.com"))
        XCTAssertNil(AutoFillMatch.saveTarget(identifier: "ftp://login.example.com/", isURL: true, vaultHost: nil))
        XCTAssertNil(AutoFillMatch.saveTarget(identifier: "", isURL: true, vaultHost: nil))
    }
}
