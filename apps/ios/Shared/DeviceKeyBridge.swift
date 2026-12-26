// Device keys (v0.22) for the vault page, kept by the app in the Keychain instead of the web
// view's storage (audit T-38).
//
// Each device key is a Keychain item (generic password, account = the email) readable only while
// the phone is unlocked, never backed up or moved to another phone (WhenUnlockedThisDeviceOnly),
// and only after Face ID / Touch ID or the phone's passcode (SecAccessControl .userPresence).
// The page calls window.webkit.messageHandlers.capKeys.postMessage({op, email, key?}) and gets a
// promise: get -> {ok, key} (key "" when this phone has none), set / remove -> {ok}, errors
// {ok: false, error}. Only the vault's own page (main frame, the vault's origin) is answered.
// The Face ID the app asked for when it opened (AppLock) is reused, so opening the vault does not
// ask a second time.
//
// #1770: the Password AutoFill extension compiles this same file (project.yml: Shared/ in both targets)
// and reads the app's items: both list the app's keychain access group first in keychain-access-groups
// (App.entitlements, AutoFill.entitlements), so the item the app wrote is the extension's default group
// too. The extension's bridge answers get only (allowed: [.get]): it never writes or removes a key.
import CapBundle
import LocalAuthentication
import Security
import WebKit
import os

/// The one LAContext the app evaluated when it was opened or brought back (VaultViewController).
@MainActor
final class AppLock {
    static let shared = AppLock()
    /// Set once Face ID / the passcode went through; dropped when the app goes to the background.
    var context: LAContext?
}

@MainActor
final class DeviceKeyBridge: NSObject, WKScriptMessageHandlerWithReply {
    static let service = "cap.devicekey"
    private static let log = Logger(subsystem: "cap-security", category: "devicekey")
    private let origin: String
    /// what this web view may ask: everything in the app, get only in the AutoFill extension (#1770)
    private let allowed: Set<DeviceKeyRequest.Op>

    init(origin: String, allowed: Set<DeviceKeyRequest.Op> = [.get, .set, .remove]) {
        self.origin = origin
        self.allowed = allowed
        super.init()
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) async -> (Any?, String?) {
        guard message.frameInfo.isMainFrame, Self.origin(of: message.frameInfo.securityOrigin) == origin else {
            return (Self.fail("not the vault"), nil)
        }
        guard let req = DeviceKeyRequest.parse(message.body) else { return (Self.fail("bad request"), nil) }
        guard allowed.contains(req.op) else { return (Self.fail("not allowed here"), nil) }
        let context = AppLock.shared.context
        // the Keychain may show the Face ID sheet and blocks until it is answered: never on the main thread
        let result: [String: Any] = await Task.detached(priority: .userInitiated) {
            Self.run(req, context: context)
        }.value
        if result["ok"] as? Bool != true {
            Self.log.error("device key \(req.op.rawValue, privacy: .public) failed: \(result["error"] as? String ?? "-", privacy: .public)")
        }
        return (result, nil)
    }

    nonisolated private static func base(_ account: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account]
    }

    nonisolated static func run(_ req: DeviceKeyRequest, context: LAContext?) -> [String: Any] {
        switch req.op {
        case .get:
            var q = base(req.account)
            q[kSecReturnData as String] = true
            q[kSecMatchLimit as String] = kSecMatchLimitOne
            if let context { q[kSecUseAuthenticationContext as String] = context }
            q[kSecUseOperationPrompt as String] = NSLocalizedString("Open your CAP SECURITY vault", comment: "")
            var out: CFTypeRef?
            let s = SecItemCopyMatching(q as CFDictionary, &out)
            if s == errSecItemNotFound { return ["ok": true, "key": ""] }
            guard s == errSecSuccess, let d = out as? Data, let k = String(data: d, encoding: .utf8) else { return fail(s) }
            return ["ok": true, "key": k]
        case .set:
            guard let key = req.key, let data = key.data(using: .utf8) else { return fail("bad request") }
            var err: Unmanaged<CFError>?
            guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .userPresence, &err) else {
                return fail("the Keychain refused the access control")
            }
            // one item per account: replace whatever was there
            SecItemDelete(base(req.account) as CFDictionary)
            var q = base(req.account)
            q[kSecValueData as String] = data
            q[kSecAttrAccessControl as String] = access
            if let context { q[kSecUseAuthenticationContext as String] = context }
            let s = SecItemAdd(q as CFDictionary, nil)
            return s == errSecSuccess ? ["ok": true] : fail(s)
        case .remove:
            let s = SecItemDelete(base(req.account) as CFDictionary)
            return s == errSecSuccess || s == errSecItemNotFound ? ["ok": true] : fail(s)
        }
    }

    nonisolated private static func fail(_ s: OSStatus) -> [String: Any] {
        if s == errSecUserCanceled || s == errSecAuthFailed { return fail("Face ID or the passcode was not given") }
        return fail((SecCopyErrorMessageString(s, nil) as String?) ?? "Keychain error \(s)")
    }

    nonisolated private static func fail(_ why: String) -> [String: Any] { ["ok": false, "error": why] }

    private static func origin(of o: WKSecurityOrigin) -> String? {
        let port = o.port == 0 ? "" : ":\(o.port)"
        return VaultBundle.originOf("\(o.protocol)://\(o.host)\(port)/")
    }
}
