// MASVS-RESILIENCE-1/4 (#1519): signs that this iPhone cannot be trusted (jailbroken, a debugger or a
// hooking tool attached). Same rules as the Android app (apps/android/.../Integrity.java).
//
// What the app does with them (仮決め ?ask): the vault still opens, but the gate says what was seen.
// The vault is end-to-end encrypted and its source is public (AGPL), so anyone with a jailbreak can
// bypass a check made inside the app; the warning is for the owner, who may not know.
// Plain Swift with a Probe so Tests/CapBundleTests runs it on any computer.

import Foundation

public enum Integrity {
    public enum Finding: String, Equatable, CaseIterable {
        case jailbreak, debugger, hook

        /** The line the gate shows. */
        public var message: String {
            switch self {
            case .jailbreak: return "This iPhone is jailbroken (Cydia, Sileo or a jailbreak's files were found)."
            case .debugger: return "A debugger is attached to the app."
            case .hook: return "A tool that changes how apps behave (Frida, Substrate or similar) is running inside the app."
            }
        }
    }

    public static let head = "Warning: this iPhone may not be safe. Someone could read your vault while it is open."

    /** What the phone looks like. VaultViewController reads the real one; the tests fake it. */
    public struct Probe {
        public var exists: (String) -> Bool
        /** sysctl's P_TRACED for this process */
        public var traced: () -> Bool
        /** Paths of the libraries loaded into this process (_dyld_get_image_name) */
        public var images: () -> [String]
        /** Could the app write outside its sandbox (only on a jailbroken phone) */
        public var writesOutsideSandbox: () -> Bool

        public init(exists: @escaping (String) -> Bool, traced: @escaping () -> Bool, images: @escaping () -> [String], writesOutsideSandbox: @escaping () -> Bool) {
            self.exists = exists
            self.traced = traced
            self.images = images
            self.writesOutsideSandbox = writesOutsideSandbox
        }
    }

    static let jailbreakPaths = [
        "/Applications/Cydia.app", "/Applications/Sileo.app", "/Applications/Zebra.app",
        "/Library/MobileSubstrate/MobileSubstrate.dylib", "/bin/bash", "/usr/sbin/sshd", "/etc/apt",
        "/private/var/lib/apt", "/usr/bin/ssh", "/var/jb", "/private/preboot/jb", "/usr/lib/libjailbreak.dylib",
    ]

    static let hooks = ["frida", "cynject", "substrate", "substitute", "libhooker", "ellekit", "tweakinject", "sslkillswitch"]

    /** What is wrong, in a fixed order (empty = nothing seen). */
    public static func check(_ p: Probe) -> [Finding] {
        var found: [Finding] = []
        if jailbreakPaths.contains(where: p.exists) || p.writesOutsideSandbox() { found.append(.jailbreak) }
        if p.traced() { found.append(.debugger) }
        let names = p.images().map { $0.lowercased() }
        if names.contains(where: { n in hooks.contains(where: { n.contains($0) }) }) { found.append(.hook) }
        return found
    }

    /** The gate's warning text, or nil when nothing was seen. */
    public static func warning(_ found: [Finding]) -> String? {
        if found.isEmpty { return nil }
        return ([head] + found.map { "・" + $0.message }).joined(separator: "\n")
    }
}
