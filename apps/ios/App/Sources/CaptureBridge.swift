// #5585: the page's "Allow screen recording" switch (apps/web/src/ui/capture.ts).
//
// The page calls window.webkit.messageHandlers.capCapture.postMessage(m) and gets a promise:
//   {op: "state"}            -> {ok: true, on}
//   {op: "set", on: Bool}    -> {ok: true, on}   (saved on this device; the cover is decided again at once)
// The setting is kept in the app's own defaults (CapBundle/CaptureCover.swift), not in the web view's storage,
// so it outlives a sign-out or a new account. Only the vault's own page (main frame, the vault's origin) is answered.
import CapBundle
import WebKit

@MainActor
final class CaptureBridge: NSObject, WKScriptMessageHandlerWithReply {
    private let origin: String
    private let setting = CaptureSetting()
    private let changed: () -> Void

    init(origin: String, changed: @escaping () -> Void) {
        self.origin = origin
        self.changed = changed
        super.init()
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) async -> (Any?, String?) {
        let o = message.frameInfo.securityOrigin
        let port = o.port == 0 ? "" : ":\(o.port)"
        guard message.frameInfo.isMainFrame, VaultBundle.originOf("\(o.protocol)://\(o.host)\(port)/") == origin else {
            return (["ok": false, "error": "not the vault"], nil)
        }
        switch CaptureSetting.request(message.body) {
        case .state:
            return (["ok": true, "on": setting.allowRecording], nil)
        case .set(let on):
            setting.allowRecording = on
            changed()
            return (["ok": true, "on": setting.allowRecording], nil)
        case nil:
            return (["ok": false, "error": "bad request"], nil)
        }
    }
}
