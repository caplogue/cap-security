// #5218: the app's vault tells whether it is kept open; the Password AutoFill extension reads it.
// The rules are in Sources/CapBundle/VaultState.swift.
//
// One Keychain item (generic password, service cap.vaultstate) in the access group the app and the extension
// share (the first of keychain-access-groups in both entitlements, as the device key: DeviceKeyBridge.swift).
// It holds no secret ({"open":true,"until":...}), stays on this iPhone (ThisDeviceOnly: no backup, no other
// device) and is readable once the iPhone was unlocked after a restart (the app also writes it when it locks behind the screen lock). Only the app's page writes it (capVaultState, the
// vault's own main frame); the extension only reads.
import CapBundle
import Foundation
import Security
import WebKit
import os

enum VaultStateStore {
    private static let log = Logger(subsystem: "cap-security", category: "vaultstate")
    private static func item() -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "cap.vaultstate", kSecAttrAccount as String: "state"]
    }

    static func write(_ state: VaultState) {
        SecItemDelete(item() as CFDictionary)
        var q = item()
        q[kSecValueData as String] = state.data
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let s = SecItemAdd(q as CFDictionary, nil)
        if s != errSecSuccess { log.error("vault state not written: \(s, privacy: .public)") }
    }

    /// nil: nothing written, or not readable (the extension then asks for the master password).
    static func read() -> VaultState? {
        var q = item()
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess else { return nil }
        return VaultState.read(out as? Data)
    }
}

/// The app's side: window.webkit.messageHandlers.capVaultState.postMessage('{"op":"state",...}').
@MainActor
final class VaultStateBridge: NSObject, WKScriptMessageHandler {
    private static let log = Logger(subsystem: "cap-security", category: "vaultstate")
    private let origin: String

    init(origin: String) {
        self.origin = origin
        super.init()
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        let o = message.frameInfo.securityOrigin
        let from = VaultBundle.originOf("\(o.protocol)://\(o.host)\(o.port == 0 ? "" : ":\(o.port)")/")
        guard message.frameInfo.isMainFrame, from == origin, let state = VaultState.parse(message.body) else { return }
        Self.log.info("[cap-ios] vault state \(state.open ? "open" : "closed", privacy: .public)")
        VaultStateStore.write(state)
    }
}
