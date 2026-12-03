import Foundation
import XCTest
@testable import CapBundle

final class VaultBundleTests: XCTestCase {
    /// A bundle as copy-web.mjs writes it.
    func files(origin: String = "https://vault.example.com") -> [String: Data] {
        var f: [String: Data] = [
            "vault.html": Data("<!doctype html><title>Vault</title>".utf8),
            "compare.html": Data("<!doctype html><title>Compare</title>".utf8),
            "csp.txt": Data("default-src 'none'; script-src 'sha256-abc'\n".utf8),
            "csp-compare.txt": Data("default-src 'none'; style-src 'sha256-def'\n".utf8),
            "icon-512.png": Data([0x89, 0x50, 0x4e, 0x47]),
        ]
        let manifest = "{\n" + f.keys.sorted().map { "  \"\($0)\": \"\(VaultBundle.sha256(f[$0]!))\"" }.joined(separator: ",\n") + "\n}\n"
        f["app.json"] = Data(manifest.utf8)
        f["origin.txt"] = Data((origin + "\n").utf8)
        return f
    }

    func load(_ f: [String: Data]) throws -> VaultBundle { try VaultBundle.load { f[$0] } }

    func broken(_ f: [String: Data], _ contains: String, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertThrowsError(try load(f), file: file, line: line) { e in
            XCTAssertTrue("\(e)".contains(contains), "\(e)", file: file, line: line)
        }
    }

    func testLoadsAndChecks() throws {
        let b = try load(files())
        XCTAssertEqual(b.origin, "https://vault.example.com")
        XCTAssertEqual(b.files.count, 5)
        XCTAssertEqual(b.build.count, 16)
    }

    func testRefusesAChangedFile() {
        var f = files()
        f["vault.html"] = Data("<script>steal()</script>".utf8)
        broken(f, "was changed: vault.html")
    }

    func testRefusesAMissingFile() {
        var f = files()
        f["icon-512.png"] = nil
        broken(f, "missing icon-512.png")
        var g = files()
        g["app.json"] = nil
        broken(g, "missing app.json")
    }

    func testNeedsThePageAndItsPolicy() {
        var f: [String: Data] = ["vault.html": Data("x".utf8)]
        f["app.json"] = Data("{\"vault.html\": \"\(VaultBundle.sha256(f["vault.html"]!))\"}".utf8)
        f["origin.txt"] = Data("https://vault.example.com".utf8)
        broken(f, "no csp.txt")
    }

    func testRefusesABadServer() {
        broken(files(origin: "http://vault.example.com"), "origin.txt")
        broken(files(origin: "https://vault.example.com/path"), "origin.txt")
        broken(files(origin: "javascript:alert(1)"), "origin.txt")
        var f = files()
        f["origin.txt"] = nil
        broken(f, "origin.txt")
        XCTAssertNoThrow(try load(files(origin: "http://localhost:8798")))
    }

    func testRefusesBadNames() {
        for name in ["../x", "a/b", ".hidden", "a\\b"] {
            var f = files()
            f["app.json"] = Data("{\"\(name)\": \"00\"}".utf8)
            XCTAssertThrowsError(try load(f), name)
        }
    }

    func testManifestIsStrict() {
        XCTAssertThrowsError(try VaultBundle.parseFlat("[]"))
        XCTAssertThrowsError(try VaultBundle.parseFlat("{}"))
        XCTAssertThrowsError(try VaultBundle.parseFlat("{\"a\": 1}"))
        XCTAssertThrowsError(try VaultBundle.parseFlat("{\"a\": \"1\",}"))
        XCTAssertThrowsError(try VaultBundle.parseFlat("{\"a\": \"1\" \"b\": \"2\"}"))
        XCTAssertThrowsError(try VaultBundle.parseFlat("{\"a\\\"\": \"1\"}"))
        XCTAssertThrowsError(try VaultBundle.parseFlat("{\"a\": \"1\", \"a\": \"2\"}")) { e in
            XCTAssertEqual(e as? VaultBundle.Broken, VaultBundle.Broken("app.json names a file twice: a"))
        }
        XCTAssertEqual(try VaultBundle.parseFlat(" {\"a\":\"1\" , \"b\" : \"2\"}\n").map { $0.0 }, ["a", "b"])
    }

    func testNavigation() throws {
        let b = try load(files())
        XCTAssertEqual(b.navigation("https://vault.example.com/"), .own("vault.html"))
        XCTAssertEqual(b.navigation("https://vault.example.com"), .own("vault.html"))
        XCTAssertEqual(b.navigation("https://VAULT.example.com/emergency#x"), .own("vault.html"))
        XCTAssertEqual(b.navigation("https://vault.example.com/compare.html"), .own("compare.html"))
        XCTAssertEqual(b.navigation("https://vault.example.com/verify-email?t=1"), .server)
        XCTAssertEqual(b.navigation("https://vault.example.com/api/health"), .server)
        XCTAssertEqual(b.navigation("https://vault.example.com/.well-known/security.txt"), .server)
        XCTAssertEqual(b.navigation("https://vault.example.com/apix"), .own("vault.html"))
        XCTAssertEqual(b.navigation("https://example.com/"), .outside)
        XCTAssertEqual(b.navigation("https://vault.example.com:8443/"), .outside)
        XCTAssertEqual(b.navigation("http://vault.example.com/"), .block)
        XCTAssertEqual(b.navigation("mailto:security@example.com"), .outside)
        XCTAssertEqual(b.navigation("javascript:alert(1)"), .block)
        XCTAssertEqual(b.navigation("file:///etc/passwd"), .block)
        XCTAssertEqual(b.navigation("about:blank"), .block)
        XCTAssertEqual(b.navigation("tel:123"), .block)
    }

    func testHeaders() throws {
        let b = try load(files())
        XCTAssertEqual(b.headers(for: "vault.html")["Content-Security-Policy"], "default-src 'none'; script-src 'sha256-abc'")
        XCTAssertEqual(b.headers(for: "compare.html")["Content-Security-Policy"], "default-src 'none'; style-src 'sha256-def'")
        XCTAssertEqual(b.headers(for: "vault.html")["X-Frame-Options"], "DENY")
        XCTAssertEqual(b.headers(for: "vault.html")["Content-Type"], "text/html; charset=utf-8")
    }

    func testOriginOf() {
        XCTAssertEqual(VaultBundle.originOf("HTTPS://Vault.Example.com:8443/a?b"), "https://vault.example.com:8443")
        XCTAssertNil(VaultBundle.originOf("not a url"))
        XCTAssertNil(VaultBundle.originOf("ftp://example.com/"))
    }
}

/// The files copy-web.mjs really wrote (App/web), when CAP_IOS_WEB names that folder (CI does).
final class RealBundleTests: XCTestCase {
    func testTheCopiedVaultLoads() throws {
        guard let dir = ProcessInfo.processInfo.environment["CAP_IOS_WEB"] else { throw XCTSkip("set CAP_IOS_WEB to App/web") }
        let base = URL(fileURLWithPath: dir)
        let b = try VaultBundle.load { try? Data(contentsOf: base.appendingPathComponent($0)) }
        XCTAssertTrue(b.origin.hasPrefix("https://") || b.origin.hasPrefix("http://localhost"))
        let page = String(decoding: b.files["vault.html"]!, as: UTF8.self)
        XCTAssertTrue(page.contains("<script type=\"module\">"))
        XCTAssertFalse(page.contains("src=\"/app.js\""))
        XCTAssertTrue(b.policy(for: "vault.html").contains("script-src 'sha256-"))
        XCTAssertEqual(b.navigation(b.origin + "/"), .own("vault.html"))
    }
}
