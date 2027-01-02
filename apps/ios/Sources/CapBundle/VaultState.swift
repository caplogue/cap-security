// #5218: whether the app's vault is kept open on this iPhone, for the Password AutoFill extension.
//
// The app keeps the open session in its web view (apps/web/src/ui/keeper.ts): the vault stays open until its
// lock time, a lock, or a sign-out. The extension is another process with a web view storage of its own, so it
// keeps a session of its own there (the master password once), and may open from it only while the app's
// vault is open. The app's page says so through window.webkit.messageHandlers.capVaultState
// ({"op":"state","open":true,"until":<ms since 1970>|null}), the app writes it to the keychain group both
// share (Shared/VaultStateBridge.swift), and the extension reads it before it loads its page:
//   - open and the lock time not passed: the page is loaded as it is (it opens from what it kept)
//   - anything else (closed, the time passed, nothing written, unreadable): the page is loaded with
//     ?caplock=1, so what the extension kept is locked first and the master password is asked
// The state holds no secret. The decisions are here, in plain Swift, so Tests/CapBundleTests runs them anywhere.
import Foundation

public struct VaultState: Equatable {
    public let open: Bool
    /// When the vault locks by itself, in milliseconds since 1970. nil: it has no lock time.
    public let until: Double?

    public init(open: Bool, until: Double?) {
        self.open = open
        self.until = open ? until : nil
    }

    public static let closed = VaultState(open: false, until: nil)

    /// JSONDecoder is strict on every platform: 1 is not true, "5" is not a number.
    private struct Wire: Codable {
        var op: String?
        var open: Bool
        var until: Double?
    }

    private static func from(_ d: Data, op: String?) -> VaultState? {
        guard d.count <= 256, let w = try? JSONDecoder().decode(Wire.self, from: d), w.op == op else { return nil }
        if let u = w.until, !(u.isFinite && u >= 0) { return nil }
        return VaultState(open: w.open, until: w.until)
    }

    /// What the page sent. Anything else is nil.
    public static func parse(_ body: Any?) -> VaultState? {
        guard let s = body as? String, let d = s.data(using: .utf8) else { return nil }
        return from(d, op: "state")
    }

    /// What the keychain holds.
    public var data: Data {
        (try? JSONEncoder().encode(Wire(op: nil, open: open, until: until))) ?? Data()
    }

    /// What the keychain held. Anything unreadable is nil.
    public static func read(_ data: Data?) -> VaultState? {
        guard let data else { return nil }
        return from(data, op: nil)
    }

    /// The extension: may its page open from what it kept, at `nowMs` (milliseconds since 1970)?
    public static func staysOpen(_ s: VaultState?, nowMs: Double) -> Bool {
        guard let s, s.open else { return false }
        if let u = s.until { return nowMs < u }
        return true
    }
}
