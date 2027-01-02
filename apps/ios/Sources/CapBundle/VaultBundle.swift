// The web vault inside the iOS app (v0.40). Plain Swift with no UIKit or WebKit, so it is tested
// with `swift test` on any computer (Tests/CapBundleTests). Same rules as the Android app
// (apps/android/.../Bundle.java) and the desktop app (apps/desktop/src/serve.mjs).
//
// The vault's files ship inside the app and every one is checked against app.json when the app
// starts: a missing or changed file stops the app. The page the app shows (vault.html) carries
// the vault's code written into it, so nothing that handles the master password comes from the
// network.

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public struct VaultBundle {
    /** Reads a file of the bundled vault, or returns nil when it is not there. */
    public typealias Source = (String) -> Data?

    /** Thrown when the bundled vault cannot be vouched for. */
    public struct Broken: Error, Equatable, CustomStringConvertible {
        public let message: String
        public init(_ message: String) { self.message = message }
        public var description: String { message }
    }

    /** Headers the app sends with its own pages (as the server does with the web vault). */
    public static let baseHeaders: [String: String] = [
        "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
        "Cache-Control": "no-store, no-transform",
    ]

    /** Pages that only the server has (they are not part of the web vault's build). */
    /// #5470: the operator's legal pages (/terms, /legal, /privacy) too: the plan screen links them, and the vault's page opened instead
    static let serverOnly = ["/verify-destination", "/verify-email", "/turnstile", "/.well-known/", "/security.txt", "/mcp", "/terms", "/legal", "/privacy"]

    public let files: [String: Data]
    public let origin: String
    public let build: String
    /// The Turnstile check's own origin (turnstile.txt, listed in app.json; the server's TURNSTILE_ORIGIN),
    /// the one origin the vault may frame; "" = no frame at all (MASVS-PLATFORM-2).
    public let turnstileOrigin: String

    /** The host that serves Cloudflare's widget inside the Turnstile check's page. */
    static let challengeOrigin = "https://challenges.cloudflare.com"

    /** Reads every file named in app.json, checks its SHA-256, and reads the server's origin. */
    public static func load(allowLocalhost: Bool = debugBuild, _ src: Source) throws -> VaultBundle {
        guard let raw = src("app.json") else { throw Broken("the web vault inside the app is missing app.json") }
        guard let text = String(data: raw, encoding: .utf8) else { throw Broken("app.json is not text") }
        let manifest = try parseFlat(text)
        var files: [String: Data] = [:]
        for (name, hash) in manifest {
            if name.isEmpty || name.contains("/") || name.contains("\\") || name.hasPrefix(".") { throw Broken("bad file name in app.json: \(name)") }
            guard let body = src(name) else { throw Broken("the web vault inside the app is missing \(name)") }
            if sha256(body) != hash { throw Broken("the web vault inside the app was changed: \(name)") }
            files[name] = body
        }
        for need in ["vault.html", "csp.txt"] where files[need] == nil {
            throw Broken("the web vault inside the app is incomplete: no \(need)")
        }
        // origin.txt is written at build time with the server; it is not in app.json, so check it on its own
        guard let o = src("origin.txt"), let line = String(data: o, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
              let origin = originOf(line), origin == line,
              origin.hasPrefix("https://") || (allowLocalhost && isLocalhost(origin))
        else { throw Broken("the app does not name a valid server (origin.txt)") }
        var turnstile = ""
        if let t = files["turnstile.txt"] {
            let line = String(decoding: t, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            guard let o = originOf(line), o == line, o.hasPrefix("https://"), o != origin
            else { throw Broken("turnstile.txt does not name an https origin apart from the vault") }
            turnstile = o
        }
        return VaultBundle(files: files, origin: origin, build: String(sha256(raw).prefix(16)), turnstileOrigin: turnstile)
    }

    /** A server on this computer over plain http is for Debug builds only (MASVS-NETWORK-1): a
        release build refuses it, as its Info.plist has no ATS exception for it either. */
    #if DEBUG
    public static let debugBuild = true
    #else
    public static let debugBuild = false
    #endif

    static func isLocalhost(_ origin: String) -> Bool {
        origin == "http://localhost" || origin.hasPrefix("http://localhost:")
    }

    /** "scheme://host[:port]" of a URL, lower-cased, or nil. */
    public static func originOf(_ url: String) -> String? {
        guard let u = URLComponents(string: url), let scheme = u.scheme?.lowercased(), let host = u.host?.lowercased(), !host.isEmpty else { return nil }
        if scheme != "https" && scheme != "http" { return nil }
        return "\(scheme)://\(host)" + (u.port.map { ":\($0)" } ?? "")
    }

    /** What the app does with a navigation of the main frame. */
    public enum Navigation: Equatable {
        /** Show one of the app's own pages (its file name). */
        case own(String)
        /** Let the web view load it from the server (the API of the vault's origin; its pages open outside). */
        case server
        /** Open it outside the app (in Safari, Mail…). */
        case outside
        /** Do nothing. */
        case block
    }

    /** Decides a navigation of the main frame. */
    public func navigation(_ url: String) -> Navigation {
        guard let u = URLComponents(string: url) else { return .block }
        let scheme = u.scheme?.lowercased() ?? ""
        if scheme == "about" { return .block }
        if scheme == "mailto" { return .outside }
        guard let o = VaultBundle.originOf(url) else { return .block }
        if o != origin { return scheme == "https" ? .outside : .block }
        let p = u.path.isEmpty ? "/" : u.path
        // MASVS-PLATFORM-2: a page only the server has (/verify-email, /turnstile…) never runs in the vault's
        // origin inside the app, where its scripts would reach the bridges and the vault's storage: Safari opens it
        if VaultBundle.isServerPath(p) { return VaultBundle.isApiPath(p) ? .server : (scheme == "https" ? .outside : .block) }
        if p == "/compare.html", files["compare.html"] != nil { return .own("compare.html") }
        // any other page of the vault (links like /emergency) opens the app's own page
        return .own("vault.html")
    }

    /**
     Whether a frame (not the main frame) may load url: the Turnstile check on its own origin, and
     Cloudflare's widget that the check frames. Never the vault's origin (MASVS-PLATFORM-2) and nothing
     when the app has no Turnstile origin. The pages' policies say the same (csp.txt frame-src).
     */
    public func frame(_ url: String) -> Bool {
        guard !turnstileOrigin.isEmpty, let o = VaultBundle.originOf(url), o.hasPrefix("https://") else { return false }
        if o == turnstileOrigin { return URLComponents(string: url)?.path == "/turnstile" }
        return o == VaultBundle.challengeOrigin
    }

    /** The Content-Security-Policy header for one of the app's own pages. */
    public func policy(for page: String) -> String {
        let name = page == "compare.html" ? "csp-compare.txt" : "csp.txt"
        let raw = files[name] ?? files["csp.txt"]!
        return String(decoding: raw, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /** All headers for one of the app's own pages. */
    public func headers(for page: String) -> [String: String] {
        var h = VaultBundle.baseHeaders
        h["Content-Type"] = "text/html; charset=utf-8"
        h["Content-Security-Policy"] = policy(for: page)
        return h
    }

    static func isApiPath(_ p: String) -> Bool { p == "/api" || p.hasPrefix("/api/") }

    static func isServerPath(_ p: String) -> Bool {
        if p == "/api" || p.hasPrefix("/api/") { return true }
        for s in serverOnly {
            if s.hasSuffix("/") ? p.hasPrefix(s) : (p == s || p.hasPrefix(s + "/")) { return true }
        }
        return false
    }

    static func sha256(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    /** app.json is one flat object of "name": "hex" strings; nothing else is accepted. */
    static func parseFlat(_ json: String) throws -> [(String, String)] {
        let malformed = Broken("app.json is malformed")
        let c = Array(json.trimmingCharacters(in: .whitespacesAndNewlines))
        guard c.first == "{", c.last == "}" else { throw Broken("app.json is not an object") }
        var i = 1
        let end = c.count - 1
        func skip() { while i < end, c[i].isWhitespace { i += 1 } }
        func string() throws -> String {
            guard i < end, c[i] == "\"" else { throw malformed }
            var j = i + 1
            while j < end, c[j] != "\"" {
                if c[j] == "\\" { throw malformed }
                j += 1
            }
            guard j < end else { throw malformed }
            let s = String(c[(i + 1)..<j])
            i = j + 1
            return s
        }
        var out: [(String, String)] = []
        var seen = Set<String>()
        skip()
        while i < end {
            let key = try string()
            skip()
            guard i < end, c[i] == ":" else { throw malformed }
            i += 1
            skip()
            let val = try string()
            guard seen.insert(key).inserted else { throw Broken("app.json names a file twice: \(key)") }
            out.append((key, val))
            skip()
            if i < end {
                guard c[i] == "," else { throw malformed }
                i += 1
                skip()
                if i >= end { throw malformed }
            }
        }
        if out.isEmpty { throw Broken("app.json is empty") }
        return out
    }
}
