// Copying a secret from the vault (MASVS-STORAGE-2, #1512; apps/web/src/ui/clip.ts).
//
// The page calls window.webkit.messageHandlers.capClip.postMessage({copy}) and gets "ok".
// The text goes on the pasteboard local to this device (no Universal Clipboard to the user's other
// devices) and expires after 30 s by iOS itself, so the lock (a reload) and the background do not stop
// the clear. Only the vault's own page (main frame, the vault's origin) is answered.
import CapBundle
import UIKit
import UniformTypeIdentifiers
import WebKit

@MainActor
final class ClipBridge: NSObject, WKScriptMessageHandlerWithReply {
    /** apps/web/src/config.ts CLIPBOARD_CLEAR_MS */
    static let clearAfter: TimeInterval = 30
    private let origin: String

    init(origin: String) {
        self.origin = origin
        super.init()
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) async -> (Any?, String?) {
        let o = message.frameInfo.securityOrigin
        let port = o.port == 0 ? "" : ":\(o.port)"
        guard message.frameInfo.isMainFrame, VaultBundle.originOf("\(o.protocol)://\(o.host)\(port)/") == origin else {
            return ("failed", nil)
        }
        guard let m = message.body as? [String: Any], let text = m["copy"] as? String, !text.isEmpty else { return ("failed", nil) }
        UIPasteboard.general.setItems(
            [[UTType.plainText.identifier: text]],
            options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(Self.clearAfter)]
        )
        return ("ok", nil)
    }
}
