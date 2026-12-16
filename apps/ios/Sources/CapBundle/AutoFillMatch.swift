// Which sites an AutoFill request is for, and whether the login the person picked in the vault
// may be handed back for it (audit T-38). The default is the host exactly: a login saved for
// login.example.com is not offered on www.example.com or example.com.evil.test.
import Foundation

public enum AutoFillMatch {
    /// The hosts of the service identifiers iOS passed (URL identifiers by their host, domain
    /// identifiers as they are), lowercased, without a trailing dot, each once.
    public static func hosts(urls: [String], domains: [String]) -> [String] {
        var out: [String] = []
        func add(_ h: String?) {
            guard var h = h?.trimmingCharacters(in: .whitespaces).lowercased(), !h.isEmpty else { return }
            if h.hasSuffix(".") { h.removeLast() }
            guard !h.isEmpty, h.unicodeScalars.allSatisfy({ CharacterSet.alphanumerics.contains($0) || $0 == "." || $0 == "-" }) else { return }
            if !out.contains(h) { out.append(h) }
        }
        for u in urls {
            let s = u.contains("://") ? u : "https://" + u
            add(URLComponents(string: s)?.host)
        }
        for d in domains { add(d) }
        return out
    }

    /// The host of a login's saved URL (what the vault page sends with the pick), or nil.
    public static func host(ofSaved url: String) -> String? {
        hosts(urls: [url], domains: []).first
    }

    /// true when the picked login's host is exactly one of the requested hosts.
    public static func allows(savedURL: String, for requested: [String]) -> Bool {
        guard let h = host(ofSaved: savedURL) else { return false }
        return requested.contains(h)
    }

    /// #2188: where a password iOS asks to save belongs, or nil when it may not be offered: a plain http page
    /// (other than this device itself), the vault's own host, or nothing usable. scheme is "http" only for a
    /// page on this device; a bare domain identifier is https.
    public static func saveTarget(identifier: String, isURL: Bool, vaultHost: String?) -> (host: String, scheme: String)? {
        let id = identifier.trimmingCharacters(in: .whitespaces)
        var scheme = "https"
        if isURL, id.contains("://") {
            guard let s = URLComponents(string: id)?.scheme?.lowercased(), s == "https" || s == "http" else { return nil }
            scheme = s
        }
        guard let host = isURL ? hosts(urls: [id], domains: []).first : hosts(urls: [], domains: [id]).first else { return nil }
        if scheme == "http" && !loopback(host) { return nil }
        if let v = vaultHost?.lowercased(), v == host { return nil }
        return (host, scheme)
    }

    static func loopback(_ host: String) -> Bool {
        host == "localhost" || host.hasPrefix("127.")
    }
}
