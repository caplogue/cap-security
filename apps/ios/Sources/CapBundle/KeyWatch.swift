// #665 iPad: pulling the security key out of the USB-C port locks the vault (the rule of the desktop app, #1658).
//
// An iPad has no NFC, so the page opens the vault with WebAuthn as a browser does and the app's own key bridge
// (YubiKeyBridge) is not there. The app can still see whether a key sits in the port: a YubiKey shows up as a
// smart card slot (CryptoTokenKit TKSmartCardSlotManager.slotNames, iPadOS 16+). The app only looks at the list
// of slots; it never opens a session with the key, so iOS's own passkey sheet keeps the key to itself.
//
// The decisions are here, in plain Swift, so Tests/CapBundleTests runs them on any computer:
// - the watch starts only when the page says the vault was opened with a removable key AND a key is in the port
//   at that moment. A key that iPadOS does not show as a slot (no CCID interface, a phone used over a QR code)
//   is "not watchable": nothing is armed and the vault is never locked by this watch.
// - once armed, the vault locks when no slot is left. It is a lock (the page reloads), not a sign-out.
import Foundation

public struct KeyWatch: Equatable {
    public enum Action: Equatable { case none, lock }

    public private(set) var armed = false

    public init() {}

    /// The page: the vault was opened (`on` = with a removable key and the owner's switch is on) or closed.
    /// `present` = a key is in the port now. Returns whether the watch runs.
    @discardableResult
    public mutating func unlocked(on: Bool, present: Bool) -> Bool {
        armed = on && present
        return armed
    }

    /// The list of slots changed (read again after the settle time).
    public mutating func changed(present: Bool) -> Action {
        guard armed, !present else { return .none }
        armed = false
        return .lock
    }

    public mutating func disarm() { armed = false }

    /// What the page sent: {"op":"unlocked","on":true}. Anything else is nil.
    public static func parse(_ body: Any?) -> Bool? {
        guard let s = body as? String, s.utf8.count <= 256, let d = s.data(using: .utf8),
              let m = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any],
              m["op"] as? String == "unlocked", let on = m["on"] as? Bool else { return nil }
        return on
    }

    /// The answer to the page.
    public static func answer(watching: Bool) -> String { watching ? #"{"watching":true}"# : #"{"watching":false}"# }
}
