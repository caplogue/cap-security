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
}
