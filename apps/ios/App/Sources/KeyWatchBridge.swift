// #665 iPad: pulling the security key out of the USB-C port locks the vault (CapBundle KeyWatch.swift has the rules).
//
// Only where the app's own key bridge is absent (YubiKeyBridge.available is false: an iPad, no NFC). There the
// page opens the vault with WebAuthn, as a browser does, and tells the app through window.CAPKeyWatch
// (webkit.messageHandlers.capKeyWatch, the vault's origin and main frame only) that it was opened with a
// removable key, and later that it was closed. This bridge is NOT window.CAPYubiKey: the page must keep using
// WebAuthn (apps/web/src/appkey.ts appKey() stays false).
//
// The app watches the smart card slots (TKSmartCardSlotManager.slotNames, Key-Value Observing; a YubiKey in the
// USB-C port is one slot on iPadOS 16+; needs the com.apple.security.smartcard entitlement). It never opens a
// session with the key (no makeSmartCard): iOS's passkey sheet and the key are left alone.
import CapBundle
import CryptoTokenKit
import WebKit
import os

private let log = Logger(subsystem: "cap-security", category: "keywatch")

@MainActor
final class KeyWatchBridge: NSObject, WKScriptMessageHandlerWithReply {
    /// window.CAPKeyWatch as apps/web/src/ui/keypull.ts expects it: postMessage(json) resolves to the app's answer.
    static let script = WKUserScript(source: """
        (() => {
          const h = window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.capKeyWatch;
          if (!h || window.CAPKeyWatch) return;
          Object.defineProperty(window, "CAPKeyWatch", { value: Object.freeze({
            postMessage(json) { return h.postMessage(String(json)); },
          }) });
        })();
        """, injectionTime: .atDocumentStart, forMainFrameOnly: true, in: .page)

    /// how long a key may take to show up after the passkey sheet let go of it, and to come back after a blip
    static let settle: TimeInterval = 1.5

    private let origin: String
    private let lock: (String) -> Void
    private let manager: TKSmartCardSlotManager
    private var observation: NSKeyValueObservation?
    private var watch = KeyWatch()
    private var check: Task<Void, Never>?

    /// nil when this device cannot watch (the entitlement is missing, or no smart card support)
    init?(origin: String, lock: @escaping (String) -> Void) {
        guard let manager = TKSmartCardSlotManager.default else {
            log.info("keywatch: no smart card slots on this device")
            return nil
        }
        self.origin = origin
        self.lock = lock
        self.manager = manager
        super.init()
        // the change arrives on any thread: only a hop to the main actor from there
        observation = manager.observe(\.slotNames, options: [.new]) { [weak self] _, _ in
            Task { @MainActor [weak self] in self?.slotsChanged() }
        }
    }

    private var present: Bool { !manager.slotNames.isEmpty }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) async -> (Any?, String?) {
        let o = message.frameInfo.securityOrigin
        let port = o.port == 0 ? "" : ":\(o.port)"
        guard message.frameInfo.isMainFrame, VaultBundle.originOf("\(o.protocol)://\(o.host)\(port)/") == origin else {
            return (KeyWatch.answer(watching: false), nil)
        }
        guard let on = KeyWatch.parse(message.body) else { return (KeyWatch.answer(watching: false), nil) }
        check?.cancel()
        if on, !present {
            // right after the passkey sheet the slot may not be back yet: look once more before giving up
            try? await Task.sleep(nanoseconds: UInt64(Self.settle * 1_000_000_000))
        }
        let watching = watch.unlocked(on: on, present: present)
        log.info("keywatch: unlocked on=\(on, privacy: .public) watching=\(watching, privacy: .public)")
        return (KeyWatch.answer(watching: watching), nil)
    }

    private func slotsChanged() {
        guard watch.armed else { return }
        check?.cancel()
        check = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(Self.settle * 1_000_000_000))
            guard !Task.isCancelled, let self else { return }
            if self.watch.changed(present: self.present) == .lock { self.lock("keywatch: the security key was pulled out") }
        }
    }

    /// every lock of the app
    func disarm() {
        check?.cancel()
        watch.disarm()
    }
}
