// #5585: whether the black cover hides the vault, and the setting that lets a screen recording show it.
//
// The app covers the vault while it is not the active app (the app switcher's snapshot) and while the screen is
// recorded, mirrored or shared (UIScreen.isCaptured). To record the steps for Apple's review (#5046) the owner
// turns on "Allow screen recording" (apps/web/src/ui/capture.ts) on that device: then a recording shows the vault.
// The switcher's cover is never lifted by it. The setting starts off, is kept in this app's own defaults on this
// device (not in the web view's storage, so signing out or making the account again does not reset it, and not
// in the keychain group the AutoFill extension shares), and is read before anything is shown (the recording
// starts before sign-in). The decisions are here, in plain Swift, so Tests/CapBundleTests runs them anywhere.
import Foundation

public enum CaptureCover {
    /// The cover is shown when the app is not active, or when the screen is captured and recording is not allowed.
    public static func covered(active: Bool, captured: Bool, allowRecording: Bool) -> Bool {
        !active || (captured && !allowRecording)
    }
}

public struct CaptureSetting {
    public static let key = "cap.capture.allowRecording"
    private let defaults: UserDefaults

    public init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    /// Off unless it was turned on on this device (a missing or odd value is off).
    public var allowRecording: Bool {
        get { (defaults.object(forKey: Self.key) as? Bool) ?? false }
        nonmutating set { defaults.set(newValue, forKey: Self.key) }
    }

    /// What the page sent: {"op":"state"} or {"op":"set","on":true|false}. Anything else is nil.
    public enum Request: Equatable { case state, set(Bool) }
    public static func request(_ body: Any?) -> Request? {
        guard let m = body as? [String: Any], let op = m["op"] as? String else { return nil }
        switch op {
        case "state": return m.count == 1 ? .state : nil
        case "set":
            // a JavaScript true/false arrives as a Bool (NSNumber of a boolean on Apple platforms); 1 or "true" is not one
            guard m.count == 2, let v = m["on"], let on = Self.bool(v) else { return nil }
            return .set(on)
        default: return nil
        }
    }

    private static func bool(_ v: Any) -> Bool? {
        #if canImport(ObjectiveC)
        if let n = v as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() { return n.boolValue }
        return nil
        #else
        return v as? Bool
        #endif
    }
}
