// The iOS app's one screen (v0.40): the web vault in a WKWebView, from the files inside the app.
//
// WKWebView cannot answer https requests itself, so the app shows its own page with
// loadSimulatedRequest under the server's origin: the page (vault.html, with the vault's code
// written into it, see scripts/copy-web.mjs) and its headers come from the app, everything the
// page asks of the server (the API) goes to the network. Every navigation of the main frame goes
// through VaultBundle.navigation: the vault's own pages always come from the app, other sites
// open in Safari, anything else is blocked. Going to the background or locking the phone puts
// the vault behind the gate; the page is shown again from the start (which forgets the keys) only
// when it does not keep the session on this iPhone (osLock; a key-only account never keeps it).
// Audit T-38: the vault shows only after Face ID (or the phone's passcode) when the app opens and
// each time it comes back from the background; the device key lives in the Keychain
// (DeviceKeyBridge); logs go through os.Logger with URLs and origins private.
import CapBundle
import LocalAuthentication
import MachO
import UIKit
import WebKit
import os

private let log = Logger(subsystem: "cap-security", category: "app")

final class VaultViewController: UIViewController, WKNavigationDelegate, WKUIDelegate {
    private var bundle: VaultBundle?
    private var problem: String?
    private var webView: WKWebView!
    /// The own page the app is loading right now (its navigation is let through once).
    private var loadingOwn: URL?
    /// Covers the vault in the app switcher and while the screen is recorded.
    private let cover = UIView()
    private var store: StoreBridge?
    private var keys: DeviceKeyBridge?
    private var clip: ClipBridge?
    private var vaultState: VaultStateBridge?
    private var capture: CaptureBridge?
    /// #1663: a YubiKey opens the vault (NFC); its time limit locks it
    private var yubikey: YubiKeyBridge?
    private var keyWatch: KeyWatchBridge?
    /// Shown instead of the vault until Face ID or the passcode goes through.
    private let gate = UIView()
    private let gateMessage = UILabel()
    /// MASVS-RESILIENCE (#1519): a jailbreak, a debugger or a hooking tool; shown on the gate, the vault still opens.
    private let gateWarning = UILabel()
    private var asking = false
    /// Face ID is to be asked the next time the app is active (at launch and after the background).
    private var needsOwner = true

    private static var version: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0"
    }

    override var preferredStatusBarStyle: UIStatusBarStyle { .lightContent }

    override func viewDidLoad() {
        super.viewDidLoad()
        // the vault's page is always dark: the bands under the status bar and the home indicator match it
        view.backgroundColor = .black
        do {
            guard let dir = Bundle.main.url(forResource: "web", withExtension: nil) else { throw VaultBundle.Broken("the web vault inside the app is missing") }
            bundle = try VaultBundle.load { try? Data(contentsOf: dir.appendingPathComponent($0)) }
        } catch {
            problem = "\(error)"
        }
        guard let bundle else { return showBroken(problem ?? "") }
        log.info("[cap-ios] ready \(bundle.origin, privacy: .private) build \(bundle.build, privacy: .public)")

        // the web view's storage (localStorage with the offline copy, IndexedDB, cookies) is not backed up
        // to iCloud or a computer: marked before the web view first writes there (MASVS-STORAGE-2, #1513)
        if let library = FileManager.default.urls(for: .libraryDirectory, in: .userDomainMask).first {
            let marked = WebDataBackup.exclude(library: library)
            log.info("[cap-ios] web data kept out of backups (\(marked.count, privacy: .public) folders)")
        }
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .default()
        config.applicationNameForUserAgent = "CAPSecurityiOS/\(Self.version)"
        config.limitsNavigationsToAppBoundDomains = false
        config.preferences.javaScriptCanOpenWindowsAutomatically = false
        config.defaultWebpagePreferences.allowsContentJavaScript = true
        // the vault has no use for the camera, the microphone, files offered by drag, or link previews
        config.dataDetectorTypes = []
        // plans are bought through the App Store inside the app (its rules); the page asks through this bridge
        let store = StoreBridge(origin: bundle.origin)
        self.store = store
        config.userContentController.addScriptMessageHandler(store, contentWorld: .page, name: "capStore")
        // the device key: in the Keychain behind Face ID, never in the web view's storage (audit T-38)
        let keys = DeviceKeyBridge(origin: bundle.origin)
        self.keys = keys
        config.userContentController.addScriptMessageHandler(keys, contentWorld: .page, name: "capKeys")
        // copies of secrets: this device only (no Universal Clipboard) and gone after 30 s (MASVS-STORAGE-2, #1512)
        let clip = ClipBridge(origin: bundle.origin)
        self.clip = clip
        config.userContentController.addScriptMessageHandler(clip, contentWorld: .page, name: "capClip")
        // #5218: the page says whether the vault is kept open; the AutoFill extension reads it (Shared/VaultStateBridge.swift)
        let vaultState = VaultStateBridge(origin: bundle.origin)
        self.vaultState = vaultState
        config.userContentController.add(vaultState, contentWorld: .page, name: "capVaultState")
        // #5585: the page's "Allow screen recording" switch (apps/web/src/ui/capture.ts); kept on this device
        let capture = CaptureBridge(origin: bundle.origin) { [weak self] in self?.captureChanged() }
        self.capture = capture
        config.userContentController.addScriptMessageHandler(capture, contentWorld: .page, name: "capCapture")
        // #1663: the security key bridge (window.CAPYubiKey, the same as the Android app's): CTAP2 with hmac-secret
        let yubikey = YubiKeyBridge(origin: bundle.origin, presenter: self) { [weak self] why in
            self?.keyLock(why)
        }
        self.yubikey = yubikey
        config.userContentController.addScriptMessageHandler(yubikey, contentWorld: .page, name: "capYubiKey")
        if YubiKeyBridge.available {
            config.userContentController.addUserScript(YubiKeyBridge.script)
        } else if let keyWatch = KeyWatchBridge(origin: bundle.origin, lock: { [weak self] why in
            self?.keyLock(why)
        }) {
            // #665 an iPad (no NFC): the page uses WebAuthn itself; the app only watches whether the key is still in the USB-C port
            self.keyWatch = keyWatch
            config.userContentController.addScriptMessageHandler(keyWatch, contentWorld: .page, name: "capKeyWatch")
            config.userContentController.addUserScript(KeyWatchBridge.script)
        }
        webView = WKWebView(frame: view.bounds, configuration: config)
        // The page lays itself out for the whole web view: the web view sits between the status
        // bar and the home indicator (the safe area), and its scroll view adds no insets of its own.
        // (v0.40 filled view.bounds with the automatic insets: the simulator showed a wide empty
        // band above the page and cut the unlock card off at the bottom.)
        webView.translatesAutoresizingMaskIntoConstraints = false
        webView.scrollView.contentInsetAdjustmentBehavior = .never
        webView.scrollView.contentInset = .zero
        webView.isOpaque = false
        webView.backgroundColor = .black
        webView.navigationDelegate = self
        webView.uiDelegate = self
        webView.allowsLinkPreview = false
        webView.allowsBackForwardNavigationGestures = false
        #if DEBUG
        // debug builds only: Safari's Web Inspector (the release build cannot be inspected)
        if #available(iOS 16.4, *) { webView.isInspectable = true }
        #endif
        view.addSubview(webView)
        let safe = view.safeAreaLayoutGuide
        NSLayoutConstraint.activate([
            webView.topAnchor.constraint(equalTo: safe.topAnchor),
            webView.bottomAnchor.constraint(equalTo: safe.bottomAnchor),
            webView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            webView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
        ])

        cover.backgroundColor = .black
        cover.frame = view.bounds
        cover.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        cover.isHidden = true
        view.addSubview(cover)
        buildGate()

        let nc = NotificationCenter.default
        nc.addObserver(self, selector: #selector(osLock), name: UIApplication.didEnterBackgroundNotification, object: nil)
        nc.addObserver(self, selector: #selector(osLock), name: UIApplication.protectedDataWillBecomeUnavailableNotification, object: nil)
        nc.addObserver(self, selector: #selector(hide), name: UIApplication.willResignActiveNotification, object: nil)
        nc.addObserver(self, selector: #selector(showAgain), name: UIApplication.didBecomeActiveNotification, object: nil)
        nc.addObserver(self, selector: #selector(captureChanged), name: UIScreen.capturedDidChangeNotification, object: nil)
        // Face ID is asked once the app is active (asked earlier, its sheet cannot show: "UI activation
        // timed out"). The sheet itself makes the app resign and become active again, so it is asked only
        // when needsOwner is set: at launch and after the background, not after each sheet.
        nc.addObserver(self, selector: #selector(activeAgain), name: UIApplication.didBecomeActiveNotification, object: nil)
        nc.addObserver(self, selector: #selector(wentAway), name: UIApplication.didEnterBackgroundNotification, object: nil)

        load(page: "vault.html", url: URL(string: bundle.origin + "/")!)
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        if UIApplication.shared.applicationState == .active { activeAgain() }
    }

    @objc private func activeAgain() {
        guard needsOwner, bundle != nil, AppLock.shared.context == nil, !asking else { return }
        needsOwner = false
        askOwner()
    }

    @objc private func wentAway() { needsOwner = true }

    // ---------- Face ID / passcode before the vault shows (audit T-38) ----------

    private func buildGate() {
        gate.backgroundColor = .black
        gate.translatesAutoresizingMaskIntoConstraints = false
        gateMessage.numberOfLines = 0
        gateMessage.textAlignment = .center
        gateMessage.textColor = .white
        gateMessage.font = .preferredFont(forTextStyle: .body)
        gateMessage.text = NSLocalizedString("CAP SECURITY is locked.", comment: "")
        let again = UIButton(type: .system)
        again.setTitle(NSLocalizedString("Unlock with Face ID", comment: ""), for: .normal)
        again.titleLabel?.font = .preferredFont(forTextStyle: .headline)
        again.addTarget(self, action: #selector(askOwner), for: .touchUpInside)
        gateWarning.numberOfLines = 0
        gateWarning.textAlignment = .center
        gateWarning.textColor = .systemRed
        gateWarning.font = .preferredFont(forTextStyle: .callout)
        gateWarning.accessibilityIdentifier = "cap-integrity"
        gateWarning.isHidden = true
        let stack = UIStackView(arrangedSubviews: [gateMessage, gateWarning, again])
        stack.axis = .vertical
        stack.spacing = 16
        stack.translatesAutoresizingMaskIntoConstraints = false
        gate.addSubview(stack)
        view.addSubview(gate)
        NSLayoutConstraint.activate([
            gate.topAnchor.constraint(equalTo: view.topAnchor),
            gate.bottomAnchor.constraint(equalTo: view.bottomAnchor),
            gate.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            gate.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            stack.leadingAnchor.constraint(equalTo: gate.layoutMarginsGuide.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: gate.layoutMarginsGuide.trailingAnchor),
            stack.centerYAnchor.constraint(equalTo: gate.centerYAnchor),
        ])
        closeGate()
    }

    /// The vault is out of sight (and out of reach of touches) until the owner is checked.
    private func closeGate() {
        AppLock.shared.context = nil
        webView?.isHidden = true
        gate.isHidden = false
        view.bringSubviewToFront(gate)
    }

    @objc private func askOwner() {
        guard bundle != nil, !asking, AppLock.shared.context == nil else { return }
        let ctx = LAContext()
        ctx.localizedCancelTitle = NSLocalizedString("Cancel", comment: "")
        // the Keychain reuses this check for the device key for a short while (no second Face ID)
        ctx.touchIDAuthenticationAllowableReuseDuration = 10
        var why: NSError?
        // Face ID / Touch ID, or the phone's passcode when there is none or it fails
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &why) else {
            log.error("[cap-ios] gate unavailable: \(why?.localizedDescription ?? "-", privacy: .public)")
            gateMessage.text = NSLocalizedString("Set a passcode for this iPhone (Settings > Face ID & Passcode) to open CAP SECURITY.", comment: "")
            return
        }
        showIntegrity()
        asking = true
        ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: NSLocalizedString("Open your CAP SECURITY vault", comment: "")) { ok, err in
            DispatchQueue.main.async {
                self.asking = false
                if ok {
                    log.info("[cap-ios] gate passed")
                    AppLock.shared.context = ctx
                    self.gate.isHidden = true
                    self.webView?.isHidden = false
                } else {
                    log.info("[cap-ios] gate refused: \((err as? LAError)?.code.rawValue ?? -1, privacy: .public)")
                    self.gateMessage.text = NSLocalizedString("CAP SECURITY is locked.", comment: "")
                    self.closeGate()
                }
            }
        }
    }

    /// Looked at again each time the gate asks (a debugger or a hook can be attached later). 仮決め: warn, do not block.
    private func showIntegrity() {
        let found = Integrity.check(Integrity.Probe(
            exists: { FileManager.default.fileExists(atPath: $0) },
            traced: {
                var info = kinfo_proc()
                var size = MemoryLayout<kinfo_proc>.stride
                var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
                guard sysctl(&mib, UInt32(mib.count), &info, &size, nil, 0) == 0 else { return false }
                return (info.kp_proc.p_flag & P_TRACED) != 0
            },
            images: { (0 ..< _dyld_image_count()).compactMap { _dyld_get_image_name($0).map { String(cString: $0) } } },
            writesOutsideSandbox: {
                let path = "/private/cap-security-\(UUID().uuidString)"
                guard (try? "x".write(toFile: path, atomically: false, encoding: .utf8)) != nil else { return false }
                try? FileManager.default.removeItem(atPath: path)
                return true
            }
        ))
        if !found.isEmpty { log.error("[cap-ios] integrity: \(found.map(\.rawValue).joined(separator: ","), privacy: .public)") }
        // the lines are CapBundle's English ones, shown in the phone's language (Localizable.strings)
        gateWarning.text = found.isEmpty ? nil : ([NSLocalizedString(Integrity.head, comment: "")]
            + found.map { "・" + NSLocalizedString($0.message, comment: "") }).joined(separator: "\n")
        gateWarning.isHidden = found.isEmpty
    }

    // ---------- the app's own pages ----------

    private func load(page: String, url: URL) {
        guard let bundle, let body = bundle.files[page] else { return }
        guard let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: bundle.headers(for: page)) else { return }
        loadingOwn = url
        webView.loadSimulatedRequest(URLRequest(url: url), response: response, responseData: body)
    }

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard let bundle, let url = action.request.url else { return decisionHandler(.cancel) }
        let isMain = action.targetFrame?.isMainFrame ?? true
        if !isMain {
            // MASVS-PLATFORM-2: the Turnstile check on its own origin (and the widget it frames) only. A frame of
            // the vault's origin would run code the app did not ship next to the vault's storage: never allowed
            if !bundle.frame(url.absoluteString) { log.info("[cap-ios] refused a frame \(url.absoluteString, privacy: .private)") }
            return decisionHandler(bundle.frame(url.absoluteString) ? .allow : .cancel)
        }
        if let own = loadingOwn, own == url {
            loadingOwn = nil
            return decisionHandler(.allow)
        }
        switch bundle.navigation(url.absoluteString) {
        case .own(let page):
            decisionHandler(.cancel)
            load(page: page, url: url)
        case .server:
            decisionHandler(.allow)
        case .outside:
            decisionHandler(.cancel)
            log.info("[cap-ios] external \(url.absoluteString, privacy: .private)")
            UIApplication.shared.open(url)
        case .block:
            decisionHandler(.cancel)
        }
    }

    // window.open and target=_blank never make a second web view: other sites open in Safari
    func webView(_ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration, for action: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? {
        if let bundle, let url = action.request.url, case .outside = bundle.navigation(url.absoluteString) {
            UIApplication.shared.open(url)
        }
        return nil
    }

    // the page's confirm() and alert() (deleting an item asks first)
    func webView(_ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (Bool) -> Void) {
        let a = UIAlertController(title: nil, message: message, preferredStyle: .alert)
        a.addAction(UIAlertAction(title: NSLocalizedString("Cancel", comment: ""), style: .cancel) { _ in completionHandler(false) })
        a.addAction(UIAlertAction(title: NSLocalizedString("OK", comment: ""), style: .default) { _ in completionHandler(true) })
        present(a, animated: true)
    }

    func webView(_ webView: WKWebView, runJavaScriptAlertPanelWithMessage message: String, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping () -> Void) {
        let a = UIAlertController(title: nil, message: message, preferredStyle: .alert)
        a.addAction(UIAlertAction(title: NSLocalizedString("OK", comment: ""), style: .default) { _ in completionHandler() })
        present(a, animated: true)
    }

    // one line in the log after each page: where the web view sits and what the page sees
    // (the CI screenshot check reads it to tell a layout fault from a page fault)
    // (debug builds only: the release build logs no layout)
    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        #if DEBUG
        let sv = webView.scrollView
        webView.evaluateJavaScript("[innerWidth, innerHeight, scrollY, document.documentElement.scrollHeight].join(' ')") { r, _ in
            let line = "view \(NSCoder.string(for: self.view.bounds)) web \(NSCoder.string(for: webView.frame)) safe \(NSCoder.string(for: self.view.safeAreaInsets)) inset \(NSCoder.string(for: sv.adjustedContentInset)) offset \(NSCoder.string(for: sv.contentOffset)) page \((r as? String) ?? "-")"
            log.info("[cap-ios] layout \(line, privacy: .public)")
        }
        #endif
    }

    // the page died (memory pressure): show the vault again from the start
    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        lock()
    }

    // ---------- locking and covering ----------

    /// Loads the vault page again: everything it held in memory is gone. forced: it must not open again from
    /// what it kept on this iPhone (?caplock=1, read by apps/web/src/ui/quick.ts).
    @objc private func lock() { reload(forced: false) }

    private func reload(forced: Bool) {
        guard let bundle, webView != nil else { return }
        log.info("[cap-ios] lock\(forced ? " (forced)" : "", privacy: .public)")
        yubikey?.disarm()
        keyWatch?.disarm()
        closeGate()
        // #5218: a forced lock: the extension must not open from what it kept either (the page says "open" again after an unlock)
        if forced { VaultStateStore.write(.closed) }
        load(page: "vault.html", url: URL(string: bundle.origin + (forced ? "/?caplock=1" : "/"))!)
    }

    /// The app went to the background or the iPhone was locked. The vault goes behind the gate at once (Face ID
    /// on the way back, as before). The page decides the rest (capKeepOpen): while it keeps the session on this
    /// iPhone (no lock time, or a time that has not passed: the page's own timer closes it then, also on the way
    /// back) it is not loaded again. A key-only account keeps nothing and is locked as before.
    @objc private func osLock() {
        guard bundle != nil, let webView else { return }
        closeGate()
        webView.evaluateJavaScript("globalThis.capKeepOpen===true") { [weak self] r, _ in
            if (r as? Bool) == true {
                log.info("[cap-ios] lock (the vault stays open)")
            } else {
                self?.lock()
            }
        }
    }

    /// The security key was taken away, or its time limit passed: the page locks itself (capLock, the same as its
    /// Lock button: four digits open it again when a passcode is set). A page that has nothing to lock or does
    /// not answer is loaded again with ?caplock=1.
    private func keyLock(_ why: String) {
        log.info("[cap-ios] \(why, privacy: .public)")
        guard bundle != nil, let webView else { return }
        webView.evaluateJavaScript("typeof globalThis.capLock==='function'&&globalThis.capLock()===true") { [weak self] r, _ in
            guard let self else { return }
            if (r as? Bool) == true {
                log.info("[cap-ios] lock (by the page)")
                self.yubikey?.disarm()
                self.keyWatch?.disarm()
            } else {
                self.reload(forced: true)
            }
        }
    }

    @objc private func hide() { cover.isHidden = false }

    private var captured: Bool { view.window?.windowScene?.screen.isCaptured ?? false }

    /// #5585: a recording shows the vault only on a device where "Allow screen recording" is on (CapBundle/CaptureCover.swift)
    private let captureSetting = CaptureSetting()

    @objc private func showAgain() { cover.isHidden = !CaptureCover.covered(active: true, captured: captured, allowRecording: captureSetting.allowRecording) }

    @objc private func captureChanged() {
        // not active (the app switcher): stays covered, whatever the setting
        let active = UIApplication.shared.applicationState == .active
        cover.isHidden = !CaptureCover.covered(active: active, captured: captured, allowRecording: captureSetting.allowRecording)
    }

    // ---------- the vault inside the app cannot be vouched for ----------

    private func showBroken(_ why: String) {
        log.error("[cap-ios] broken \(why, privacy: .public)")
        let label = UILabel()
        label.numberOfLines = 0
        label.textAlignment = .center
        label.font = .preferredFont(forTextStyle: .body)
        label.textColor = .white
        label.text = NSLocalizedString("The vault inside this app could not be checked, so it will not open. Install the app again from the App Store.", comment: "") + "\n\n" + why
        label.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(label)
        NSLayoutConstraint.activate([
            label.leadingAnchor.constraint(equalTo: view.layoutMarginsGuide.leadingAnchor),
            label.trailingAnchor.constraint(equalTo: view.layoutMarginsGuide.trailingAnchor),
            label.centerYAnchor.constraint(equalTo: view.centerYAnchor),
        ])
    }
}
