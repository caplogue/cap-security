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
        XCTAssertNoThrow(try VaultBundle.load(allowLocalhost: true) { self.files(origin: "http://localhost:8798")[$0] })
    }

    /// MASVS-NETWORK-1: a release build does not start against http://localhost.
    func testReleaseRefusesLocalhost() {
        for origin in ["http://localhost:8798", "http://localhost", "http://127.0.0.1:8798", "http://vault.example.com"] {
            let f = files(origin: origin)
            XCTAssertThrowsError(try VaultBundle.load(allowLocalhost: false) { f[$0] }, origin)
        }
        let f = files()
        XCTAssertNoThrow(try VaultBundle.load(allowLocalhost: false) { f[$0] })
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
        // MASVS-PLATFORM-2: the server's own pages open in Safari, never in the vault's origin in the app
        XCTAssertEqual(b.navigation("https://vault.example.com/verify-email?t=1"), .outside)
        XCTAssertEqual(b.navigation("https://vault.example.com/verify-destination"), .outside)
        XCTAssertEqual(b.navigation("https://vault.example.com/turnstile"), .outside)
        XCTAssertEqual(b.navigation("https://vault.example.com/mcp"), .outside)
        XCTAssertEqual(b.navigation("https://vault.example.com/terms/?app=ios"), .outside)   // #5470
        XCTAssertEqual(b.navigation("https://vault.example.com/legal/?app=ios"), .outside)
        XCTAssertEqual(b.navigation("https://vault.example.com/privacy"), .outside)
        XCTAssertEqual(b.navigation("https://vault.example.com/legal-assets/style.css"), .own("vault.html"))
        XCTAssertEqual(b.navigation("https://vault.example.com/api/health"), .server)
        XCTAssertEqual(b.navigation("https://vault.example.com/.well-known/security.txt"), .outside)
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

    /// MASVS-PLATFORM-2: frames are the Turnstile check on its own origin (and Cloudflare's widget in it) only.
    func testFrames() throws {
        var f = files()
        f["turnstile.txt"] = Data("https://check.example.com\n".utf8)
        let names = f.keys.filter { $0 != "app.json" && $0 != "origin.txt" }.sorted()
        f["app.json"] = Data(("{" + names.map { "\"\($0)\": \"\(VaultBundle.sha256(f[$0]!))\"" }.joined(separator: ",") + "}").utf8)
        let b = try load(f)
        XCTAssertEqual(b.turnstileOrigin, "https://check.example.com")
        XCTAssertTrue(b.frame("https://check.example.com/turnstile"))
        XCTAssertTrue(b.frame("https://challenges.cloudflare.com/cdn-cgi/challenge-platform/x"))
        XCTAssertFalse(b.frame("https://check.example.com/other"))
        XCTAssertFalse(b.frame("https://vault.example.com/turnstile"))
        XCTAssertFalse(b.frame("https://vault.example.com/verify-email"))
        XCTAssertFalse(b.frame("https://vault.example.com/"))
        XCTAssertFalse(b.frame("http://check.example.com/turnstile"))
        XCTAssertFalse(b.frame("https://evil.example.com/"))
        XCTAssertFalse(b.frame("about:blank"))
        // without turnstile.txt nothing is framed
        let none = try load(files())
        XCTAssertEqual(none.turnstileOrigin, "")
        XCTAssertFalse(none.frame("https://vault.example.com/turnstile"))
        XCTAssertFalse(none.frame("https://challenges.cloudflare.com/x"))
        // turnstile.txt must name an https origin apart from the vault
        for bad in ["https://vault.example.com", "http://check.example.com", "https://check.example.com/turnstile"] {
            var g = f
            g["turnstile.txt"] = Data(bad.utf8)
            let n = g.keys.filter { $0 != "app.json" && $0 != "origin.txt" }.sorted()
            g["app.json"] = Data(("{" + n.map { "\"\($0)\": \"\(VaultBundle.sha256(g[$0]!))\"" }.joined(separator: ",") + "}").utf8)
            broken(g, "turnstile.txt")
        }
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
        // The loading tag is gone; the script itself still names the selector script[src="/app.js"] (ui/version.ts).
        XCTAssertFalse(page.contains("<script type=\"module\" src=\"/app.js"))
        XCTAssertTrue(b.policy(for: "vault.html").contains("script-src 'sha256-"))
        XCTAssertEqual(b.navigation(b.origin + "/"), .own("vault.html"))
    }
}
