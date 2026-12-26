// #1663: a YubiKey (NFC; Lightning once registered, see `lightning`) opens the vault inside the iOS app, the same key the owner
// registered on a computer: the iOS twin of the Android app's YubiKeyBridge.java (#1659).
//
// Inside WKWebView the page cannot get the PRF output from a security key, so the page asks the app through
// window.CAPYubiKey (the same bridge the Android app gives, apps/web/src/appkey.ts; here a small script over
// webkit.messageHandlers.capYubiKey, the vault's origin and main frame only) and the app talks to the key itself:
// CTAP2 with hmac-secret (CapBundle Ctap2Client) over YubiKit's smart card interface, framed as NFCCTAP APDUs.
// What the page sends and gets back, and the PRF salt rule, are in CapBundle KeyRequest.swift / Ctap.swift.
//
// The app asks for the key's PIN on its own alert (a YubiKey has no fingerprint), then the owner holds the key to
// the top of the iPhone (iOS's NFC sheet) or plugs it in (Lightning only: over USB-C YubiKit has no FIDO2, README 4.7.0). When the vault was opened with a
// plugged-in key, pulling it out locks the vault; over NFC there is nothing to pull, so it locks `minutes` after
// opening (5, 15 or 60 from the vault's settings, 15 by default). Leaving the app still locks it (VaultViewController).
import CapBundle
import UIKit
import WebKit
import YubiKit
import os

private let log = Logger(subsystem: "cap-security", category: "yubikey")

@MainActor
final class YubiKeyBridge: NSObject, WKScriptMessageHandlerWithReply, YKFManagerDelegate {
    /// window.CAPYubiKey as appkey.ts expects it (postMessage + "message" events), over the message handler.
    static let script = WKUserScript(source: """
        (() => {
          const h = window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.capYubiKey;
          if (!h || window.CAPYubiKey) return;
          const t = new EventTarget();
          Object.defineProperty(window, "CAPYubiKey", { value: Object.freeze({
            postMessage(json) { h.postMessage(String(json)).then((a) => { if (typeof a === "string") t.dispatchEvent(new MessageEvent("message", { data: a })); }, () => {}); },
            addEventListener(type, f) { t.addEventListener(type, f); },
          }) });
        })();
        """, injectionTime: .atDocumentStart, forMainFrameOnly: true, in: .page)

    private let origin: String
    private weak var presenter: UIViewController?
    private let lock: (String) -> Void
    private let worker = DispatchQueue(label: "cap-yubikey")

    private struct Pending {
        let request: KeyRequest
        let answer: CheckedContinuation<[String: Any], Never>
        var pin = ""
        var busy = false
    }

    private var pending: Pending?
    /// the key plugged in now (Lightning = accessory)
    private var wired: YKFConnectionProtocol?
    private var wiredDiscovery = false
    /// Lightning (YubiKey 5Ci) only when Info.plist declares its accessory protocol: that needs Yubico's MFi registration
    private static let lightning = (Bundle.main.object(forInfoDictionaryKey: "UISupportedExternalAccessoryProtocols") as? [String] ?? []).contains("com.yubico.ylp")
    /// Whether this device can reach a key at all. An iPad has no NFC: the page then gets no bridge and uses WebAuthn as a browser does.
    static var available: Bool { YubiKitDeviceCapabilities.supportsISO7816NFCTags || lightning }
    private var nfcOpen = false
    /// how the last key that opened the vault was reached, and whether pulling it out locks now
    private var lastTransport: String?
    private var armed = false
    private var timer: Timer?

    init(origin: String, presenter: UIViewController, lock: @escaping (String) -> Void) {
        self.origin = origin
        self.presenter = presenter
        self.lock = lock
        super.init()
    }

    // ---------- the page ----------

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) async -> (Any?, String?) {
        guard message.frameInfo.isMainFrame, Self.origin(of: message.frameInfo.securityOrigin) == origin else {
            log.info("yubikey: dropped a message that is not the vault's")
            return (nil, nil)
        }
        let req: KeyRequest
        do {
            req = try KeyRequest.parse(message.body, origin: origin)
        } catch {
            log.error("yubikey: bad request \(String(describing: error), privacy: .public)")
            return (KeyRequest.json(KeyRequest.failure(Self.idOf(message.body), "bad request")), nil)
        }
        if case .unlocked(let on, let minutes) = req.op {
            unlocked(on: on, minutes: minutes)
            return (nil, nil)
        }
        guard pending == nil else { return (KeyRequest.json(KeyRequest.failure(req.id, "The security key is already being used.")), nil) }
        let a = await withCheckedContinuation { (c: CheckedContinuation<[String: Any], Never>) in
            pending = Pending(request: req, answer: c)
            askPin(nil)
        }
        return (KeyRequest.json(a), nil)
    }

    // ---------- the PIN, then the key ----------

    private func askPin(_ why: String?) {
        guard let presenter else { return finish(KeyRequest.failure(pending?.request.id ?? "", "No security key was used.")) }
        let a = UIAlertController(title: NSLocalizedString("Security key", comment: ""),
                                  message: why ?? NSLocalizedString("Enter your security key's PIN, then hold the key to the top of the iPhone.", comment: ""),
                                  preferredStyle: .alert)
        a.addTextField { f in
            f.isSecureTextEntry = true
            f.placeholder = NSLocalizedString("PIN", comment: "")
            f.textContentType = .oneTimeCode
            f.accessibilityIdentifier = "cap-key-pin"
        }
        a.addAction(UIAlertAction(title: NSLocalizedString("Cancel", comment: ""), style: .cancel) { [weak self] _ in
            self?.finish(KeyRequest.failure(self?.pending?.request.id ?? "", "No security key was used."))
        })
        // iCloud Keychain passkeys work in the web view itself (webcredentials): the page goes on with WebAuthn
        // unless a security key is being added (the server's hint)
        let hints = pending?.request.options["hints"] as? [String] ?? []
        if why == nil, !hints.contains("security-key") {
            a.addAction(UIAlertAction(title: NSLocalizedString("Use a passkey on this iPhone", comment: ""), style: .default) { [weak self] _ in
                guard let self, let p = self.pending else { return }
                self.finish(["id": p.request.id, "ok": false, "fallback": true])
            })
        }
        a.addAction(UIAlertAction(title: NSLocalizedString("Use", comment: ""), style: .default) { [weak self, weak a] _ in
            guard let self, var p = self.pending else { return }
            p.pin = a?.textFields?.first?.text ?? ""
            a?.textFields?.first?.text = ""
            self.pending = p
            if p.pin.isEmpty { return self.askPin(NSLocalizedString("Enter the PIN first.", comment: "")) }
            self.findKey()
        })
        var top = presenter
        while let shown = top.presentedViewController { top = shown }
        top.present(a, animated: true)
        startWired()
    }

    private func findKey() {
        if let wired { return talk(wired, transport: "usb") }
        guard YubiKitDeviceCapabilities.supportsISO7816NFCTags else {
            return askPin(NSLocalizedString("NFC could not be used. Try again.", comment: ""))
        }
        nfcOpen = true
        YubiKitManager.shared.delegate = self
        YubiKitManager.shared.startNFCConnection()
    }

    private func startWired() {
        guard Self.lightning, !wiredDiscovery else { return }
        wiredDiscovery = true
        YubiKitManager.shared.delegate = self
        YubiKitManager.shared.startAccessoryConnection()
    }

    private func stopWired() {
        guard wiredDiscovery else { return }
        wiredDiscovery = false
        wired = nil
        YubiKitManager.shared.stopAccessoryConnection()
    }

    private func talk(_ connection: YKFConnectionProtocol, transport: String) {
        guard var p = pending, !p.busy else { return }
        p.busy = true
        pending = p
        let pin = p.pin, req = p.request, origin = self.origin
        worker.async {
            let result: Result<[String: Any], Error> = Result {
                guard let card = connection.smartCardInterface else { throw Ctap.Bad("this key has no smart card interface") }
                try Self.select(card)
                let client = Ctap2Client { try Self.ctap(card, $0) }
                try client.start()
                return try req.run(client, pin: pin, origin: origin, transport: transport)
            }
            var retries: Int?
            if case .failure(let e) = result, (e as? CtapStatus) == .pinInvalid, let card = connection.smartCardInterface {
                let c = Ctap2Client { try Self.ctap(card, $0) }
                retries = (try? c.start()).flatMap { try? c.pinRetries() }
            }
            DispatchQueue.main.async { self.done(result, transport: transport, retries: retries) }
        }
    }

    private func done(_ result: Result<[String: Any], Error>, transport: String, retries: Int?) {
        guard var p = pending else { return }
        switch result {
        case .success(let a):
            if nfcOpen { YubiKitManager.shared.stopNFCConnection(withMessage: NSLocalizedString("Done", comment: "")) }
            nfcOpen = false
            if p.request.op == .get { lastTransport = transport }
            log.info("yubikey: \(p.request.op == .create ? "registered" : "signed in", privacy: .public) over \(transport, privacy: .public)\(a["prf"] != nil ? " with PRF" : "", privacy: .public)")
            finish(a)
        case .failure(let e):
            let why: String
            switch e as? CtapStatus {
            case .pinInvalid?: why = String(format: NSLocalizedString("Wrong PIN. %d tries left.", comment: ""), retries ?? 0)
            case .pinBlocked?, .pinAuthBlocked?: why = NSLocalizedString("The key's PIN is blocked. Move the key away and try again, or reset its PIN.", comment: "")
            case .pinNotSet?: why = NSLocalizedString("Set a PIN on this security key first.", comment: "")
            case .noCredentials?: why = NSLocalizedString("This security key is not registered for this vault.", comment: "")
            default: why = NSLocalizedString("The security key could not be used. Try again.", comment: "")
            }
            log.error("yubikey: \(String(describing: e), privacy: .public)")
            if nfcOpen { YubiKitManager.shared.stopNFCConnection(withErrorMessage: why) }
            nfcOpen = false
            p.busy = false
            p.pin = ""
            pending = p
            askPin(why)
        }
    }

    private func finish(_ answer: [String: Any]) {
        guard let p = pending else { return }
        pending = nil
        if nfcOpen { YubiKitManager.shared.stopNFCConnection() }
        nfcOpen = false
        if !armed { stopWired() }
        p.answer.resume(returning: answer)
    }

    // ---------- CTAP2 over the smart card interface (NFCCTAP, CTAP 2.1 §11.3) ----------

    nonisolated private static func select(_ card: YKFSmartCardInterface) throws {
        let s = DispatchSemaphore(value: 0)
        var err: Error?
        card.selectApplication(YKFSelectApplicationAPDU(applicationName: .FIDO2)) { _, e in
            err = e
            s.signal()
        }
        s.wait()
        if let err { throw err }
    }

    nonisolated private static func send(_ card: YKFSmartCardInterface, ins: UInt8, p1: UInt8, _ data: Data) throws -> Data {
        guard let apdu = YKFAPDU(cla: 0x80, ins: ins, p1: p1, p2: 0x00, data: data, type: .extended) else { throw Ctap.Bad("APDU") }
        let s = DispatchSemaphore(value: 0)
        var out: Data?
        var err: Error?
        card.executeCommand(apdu, timeout: 30) { d, e in
            out = d
            err = e
            s.signal()
        }
        s.wait()
        if let err { throw err }
        return out ?? Data()
    }

    /// One CTAP message; while the key waits for a touch it answers 0x9100 and is asked again (NFCCTAP_GETRESPONSE).
    nonisolated private static func ctap(_ card: YKFSmartCardInterface, _ msg: Data) throws -> Data {
        var tries = 0
        do {
            return try send(card, ins: 0x10, p1: 0x80, msg)
        } catch let e as NSError where e.code == 0x9100 {
            while true {
                tries += 1
                if tries > 300 { throw Ctap.Bad("the key was not touched") }
                Thread.sleep(forTimeInterval: 0.1)
                do {
                    return try send(card, ins: 0x11, p1: 0x00, Data())
                } catch let e as NSError where e.code == 0x9100 {
                    continue
                }
            }
        }
    }

    // ---------- YubiKit ----------

    nonisolated func didConnectNFC(_ connection: YKFNFCConnection) {
        Task { @MainActor in
            guard self.pending != nil else { return YubiKitManager.shared.stopNFCConnection() }
            self.talk(connection, transport: "nfc")
        }
    }

    nonisolated func didDisconnectNFC(_ connection: YKFNFCConnection, error: Error?) {
        Task { @MainActor in
            guard self.nfcOpen else { return }
            // the sheet was closed (cancel, time out) before the key answered
            self.nfcOpen = false
            if var p = self.pending, !p.busy {
                p.pin = ""
                self.pending = p
                self.askPin(NSLocalizedString("No key was held to the iPhone. Try again.", comment: ""))
            }
        }
    }

    nonisolated func didFailConnectingNFC(_ error: Error) {
        Task { @MainActor in
            self.nfcOpen = false
            if self.pending != nil, self.pending?.busy == false { self.askPin(NSLocalizedString("NFC could not be used. Try again.", comment: "")) }
        }
    }

    nonisolated func didConnectAccessory(_ connection: YKFAccessoryConnection) { Task { @MainActor in self.plugged(connection) } }
    nonisolated func didDisconnectAccessory(_ connection: YKFAccessoryConnection, error: Error?) { Task { @MainActor in self.unplugged() } }
    nonisolated func didConnectSmartCard(_ connection: YKFSmartCardConnection) { Task { @MainActor in self.plugged(connection) } }
    nonisolated func didDisconnectSmartCard(_ connection: YKFSmartCardConnection, error: Error?) { Task { @MainActor in self.unplugged() } }

    private func plugged(_ c: YKFConnectionProtocol) {
        wired = c
        // plugged in after the PIN was given: go on now (the alert is already closed)
        if let p = pending, !p.busy, !p.pin.isEmpty { talk(c, transport: "usb") }
    }

    private func unplugged() {
        wired = nil
        if armed { fire("security key pulled out") }
    }

    // ---------- locking when the key goes ----------

    /// From the page: the vault was opened with the key (on), or locked / opened another way (off).
    func unlocked(on: Bool, minutes: Int) {
        timer?.invalidate()
        timer = nil
        armed = false
        guard on, let t = lastTransport else {
            if pending == nil { stopWired() }
            return
        }
        if t == "usb" {
            guard wired != nil else { return fire("security key already out") }
            armed = true
            log.info("yubikey: locks when the key is pulled out")
        } else {
            timer = Timer.scheduledTimer(withTimeInterval: TimeInterval(minutes * 60), repeats: false) { [weak self] _ in
                Task { @MainActor in self?.fire("security key time limit") }
            }
            log.info("yubikey: locks in \(minutes, privacy: .public) min (NFC)")
        }
    }

    private func fire(_ why: String) {
        disarm()
        lock(why)
    }

    /// Every lock (VaultViewController.lock): nothing armed afterwards.
    func disarm() {
        timer?.invalidate()
        timer = nil
        armed = false
        lastTransport = nil
        if pending == nil { stopWired() }
    }

    nonisolated private static func idOf(_ body: Any) -> String {
        guard let s = body as? String, let d = s.data(using: .utf8), let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any] else { return "" }
        return o["id"] as? String ?? ""
    }

    private static func origin(of o: WKSecurityOrigin) -> String? {
        let port = o.port == 0 ? "" : ":\(o.port)"
        return VaultBundle.originOf("\(o.protocol)://\(o.host)\(port)/")
    }
}
