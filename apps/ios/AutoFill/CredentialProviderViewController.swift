// The Password AutoFill extension (audit T-38). When a site or app asks iOS for a password and the
// person picks CAP SECURITY, iOS starts this extension with the sites it is for. The extension opens
// the vault page that ships inside it (the same checked web/ as the app, see VaultBundle) in its own
// WKWebView; the person unlocks the vault there with the master password and picks one login. The
// page hands back that one login's username and password through capAutoFill, and the extension
// gives iOS exactly that one ASPasswordCredential.
//
// Nothing decrypted is written anywhere: no App Group, no shared file, no Keychain list of logins.
// The vault lives only in this web view's memory and ends with the extension.
//
// The page calls window.webkit.messageHandlers.capAutoFill.postMessage({op, ...}) and gets a promise:
//   context                         -> {ok, hosts: ["login.example.com"], match: "host"}
//   pick {url, username, password}  -> {ok} and the extension closes; refused unless url's host is
//                                      exactly one of the hosts iOS asked for
//   cancel                          -> {ok} and the extension closes without a password
// Only the vault's own page (main frame, the vault's origin) is answered.
//
// #2188, iOS 26.2+ (Info.plist SupportsSavePasswordCredentials): after a password was used on a site, iOS
// can ask the chosen password manager to save it. Without a tap nothing is saved
// (performWithoutUserInteractionIfPossible always answers userInteractionRequired); prepareInterface(for:)
// opens the same vault page, and "context" answers {ok, mode: "save", hosts: [host], scheme, username,
// password, title}. The page asks "Save this login?" / "Update the saved password?" and writes the item
// itself after the person unlocked the vault and tapped; then "saved" -> completeSavePasswordRequest.
// Plain http pages (other than this device) and the vault's own host are refused. The values stay in
// this controller's memory only and are dropped when it closes.
//
// #1663, iOS 17+ (Info.plist ProvidesPasskeys): CAP SECURITY as the iPhone's passkey provider, like the Android app
// (#1660). When a site or an app asks iOS for a passkey and the person picks CAP SECURITY, the same vault page opens
// at /passkey (apps/web/src/ui/apppasskey.ts) with window.CAPPasskey, the bridge the Android and Windows apps give:
//   request            -> {ok, mode: "get"|"create", origin: https://<rpId>, rpId, app: "", rpName, userName,
//                          userDisplayName, allow: [credential ids], exclude: []}. iOS checked the site or the app's
//                          associated domains and built the client data itself: only the rpId and its hash come here
//   use {passkey}      -> the chosen StoredPasskey; signed here (CapBundle Passkey.swift) only when it is for this
//                         rpId and one the site listed, then iOS gets ASPasskeyAssertionCredential and the extension closes
//   make               -> {ok, stored}: a new ES256 key made here, for the page to save in the vault
//   saved {credentialId} the page saved it: iOS gets ASPasskeyRegistrationCredential and the extension closes
//   cancel {error?}    -> closes without a passkey
// The private key leaves the page only as the one chosen passkey and stays in this controller's memory.
//
// #1673, macOS 14+: the same source is the Mac's credential provider extension (project.yml CAPSecurityMacAutoFill,
// embedded in the small Mac app CAPSecurityMac): Safari's and the Mac apps' passkey sheet lists CAP SECURITY, and the
// same vault page opens inside the sheet. Only the view (AppKit, no safe area) and the user agent's name
// (CAPSecurityMac/) differ; the save-a-password request (#2188) is iOS only.
// Both: the page also sends the names of the vault's passkeys (op "identities", CapBundle PasskeyIdentity.swift:
// rpId, user name, credential id, user handle, never a key) each time the vault is open here, and they replace the
// system's list (ASCredentialIdentityStore), so the sheet shows CAP SECURITY's passkeys before the vault is open.
import AuthenticationServices
import CapBundle
#if canImport(UIKit)
import UIKit
#else
import AppKit
#endif
import WebKit
import os

private let log = Logger(subsystem: "cap-security", category: "autofill")

final class CredentialProviderViewController: ASCredentialProviderViewController, WKNavigationDelegate, WKScriptMessageHandlerWithReply {
    private var bundle: VaultBundle?
    private var webView: WKWebView?
    /// the read-only device key bridge for the page (#1770)
    private var keys: DeviceKeyBridge?
    private var loadingOwn: URL?
    /// The hosts iOS asked for (exact match).
    private var hosts: [String] = []
    private var done = false
    /// #2188: the sign-in iOS asks to save (nil for a fill)
    private var pendingSave: (scheme: String, username: String, password: String, title: String)?
    /// #1663: the passkey iOS asks for (nil for passwords)
    private var passkey: PasskeyAsk?
    private var passkeyBridge: PasskeyBridge?

    #if os(macOS)
    // an extension's view controller without a nib: AppKit needs the view made here (the sheet's size)
    override func loadView() {
        view = NSView(frame: NSRect(x: 0, y: 0, width: 440, height: 640))
        preferredContentSize = view.frame.size
    }
    #endif

    #if os(iOS)
    private static let appName = "CAPSecurityiOS"
    #else
    private static let appName = "CAPSecurityMac"
    #endif

    struct PasskeyAsk {
        let create: Bool
        let rpId: String
        let clientDataHash: Data
        var allow: [Data] = []
        var userName = ""
        var userHandle = Data()
        var algs: [Int] = []
        var made: Passkey.Made?
    }

    // ---------- what iOS asks ----------

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        hosts = AutoFillMatch.hosts(
            urls: serviceIdentifiers.filter { $0.type == .URL }.map(\.identifier),
            domains: serviceIdentifiers.filter { $0.type == .domain }.map(\.identifier))
        log.info("autofill asked for \(self.hosts.count, privacy: .public) site(s)")
        openVault()
    }

    // a login picked from the QuickType bar would need the vault already open: it never is here
    override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userInteractionRequired.rawValue))
    }

    override func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
        hosts = AutoFillMatch.hosts(urls: [credentialIdentity.serviceIdentifier.identifier], domains: [])
        openVault()
    }

    // ---------- #1663: passkeys (iOS 17+) ----------

    // the list iOS shows for a site that asked for a passkey (or a password) and CAP SECURITY was picked
    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier], requestParameters: ASPasskeyCredentialRequestParameters) {
        passkey = PasskeyAsk(create: false, rpId: requestParameters.relyingPartyIdentifier, clientDataHash: requestParameters.clientDataHash, allow: requestParameters.allowedCredentials)
        log.info("autofill: a passkey was asked for")
        openVault(path: "/passkey")
    }

    // nothing is signed without the person: the vault is closed here
    override func provideCredentialWithoutUserInteraction(for credentialRequest: ASCredentialRequest) {
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userInteractionRequired.rawValue))
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: ASCredentialRequest) {
        if let r = credentialRequest as? ASPasskeyCredentialRequest, let id = r.credentialIdentity as? ASPasskeyCredentialIdentity {
            passkey = PasskeyAsk(create: false, rpId: id.relyingPartyIdentifier, clientDataHash: r.clientDataHash, allow: [id.credentialID])
            return openVault(path: "/passkey")
        }
        hosts = AutoFillMatch.hosts(urls: [credentialRequest.credentialIdentity.serviceIdentifier.identifier], domains: [])
        openVault()
    }

    // a site or an app makes a new passkey and the person picked CAP SECURITY to keep it
    override func prepareInterface(forPasskeyRegistration registrationRequest: ASCredentialRequest) {
        guard let r = registrationRequest as? ASPasskeyCredentialRequest, let id = r.credentialIdentity as? ASPasskeyCredentialIdentity else {
            return finish(error: .failed)
        }
        passkey = PasskeyAsk(create: true, rpId: id.relyingPartyIdentifier, clientDataHash: r.clientDataHash, userName: id.userName,
                             userHandle: id.userHandle, algs: r.supportedAlgorithms.map { $0.rawValue })
        log.info("autofill: asked to make a passkey")
        openVault(path: "/passkey")
    }

    /// The page's passkey requests (window.CAPPasskey). Answers are what the page reads from its message event.
    fileprivate func passkeyAnswer(_ op: String, _ m: [String: Any]) -> [String: Any] {
        guard var p = passkey else { return ["ok": false, "error": "no passkey was asked for"] }
        switch op {
        case "request":
            return ["ok": true, "mode": p.create ? "create" : "get", "origin": "https://" + p.rpId, "rpId": p.rpId, "app": "",
                    "rpName": "", "userName": p.userName, "userDisplayName": p.userName, "allow": p.create ? [] : p.allow.map(Ctap.b64), "exclude": [String](),
                    // #1673: this provider keeps the system's list of passkey names (op "identities")
                    "identities": true]
        case "identities":
            guard let list = m["list"] as? String else { return ["ok": false, "error": "bad request"] }
            let ids = PasskeyIdentity.parse(list)
            Self.register(ids)
            return ["ok": true, "count": ids.count]
        case "use":
            guard !p.create, let body = m["passkey"] else { return ["ok": false, "error": "bad request"] }
            do {
                let s = try Passkey.assertion(try Passkey.Stored(body), rpId: p.rpId, allow: p.allow, clientDataHash: p.clientDataHash)
                completePasskey(ASPasskeyAssertionCredential(userHandle: s.userHandle, relyingParty: p.rpId, signature: s.signature,
                                                             clientDataHash: p.clientDataHash, authenticatorData: s.authData, credentialID: s.credentialId))
                return ["ok": true]
            } catch {
                return ["ok": false, "error": String(describing: error)]
            }
        case "make":
            guard p.create else { return ["ok": false, "error": "bad request"] }
            do {
                let made = try Passkey.make(rpId: p.rpId, userHandle: p.userHandle, userName: p.userName, userDisplayName: p.userName,
                                            algs: p.algs, now: Int(Date().timeIntervalSince1970 * 1000))
                p.made = made
                passkey = p
                return ["ok": true, "stored": made.stored]
            } catch {
                return ["ok": false, "error": String(describing: error)]
            }
        case "saved":
            guard let made = p.made, m["credentialId"] as? String == Ctap.b64(made.credentialId) else { return ["ok": false, "error": "not this passkey"] }
            completePasskey(ASPasskeyRegistrationCredential(relyingParty: p.rpId, clientDataHash: p.clientDataHash,
                                                            credentialID: made.credentialId, attestationObject: made.attestationObject))
            return ["ok": true]
        case "cancel":
            finish(error: .userCanceled)
            return ["ok": true]
        default:
            return ["ok": false, "error": "unknown operation"]
        }
    }

    /// #1673: the system's list of CAP SECURITY's passkeys (names only), replaced as a whole while the provider is on.
    private static func register(_ ids: [PasskeyIdentity]) {
        let list: [ASCredentialIdentity] = ids.map {
            ASPasskeyCredentialIdentity(relyingPartyIdentifier: $0.rpId, userName: $0.userName, credentialID: $0.credentialId,
                                        userHandle: $0.userHandle, recordIdentifier: nil)
        }
        let store = ASCredentialIdentityStore.shared
        store.getState { state in
            guard state.isEnabled else { return log.info("autofill: provider is off, passkey list not kept") }
            store.replaceCredentialIdentities(list) { ok, error in
                if ok { log.info("autofill: passkey list kept (\(list.count, privacy: .public))") }
                else { log.error("autofill: passkey list not kept: \(String(describing: error), privacy: .public)") }
            }
        }
    }

    private func completePasskey(_ c: ASPasskeyAssertionCredential) {
        guard !done else { return }
        done = true
        log.info("autofill: one passkey sign-in handed to iOS")
        tearDown()
        extensionContext.completeAssertionRequest(using: c, completionHandler: nil)
    }

    private func completePasskey(_ c: ASPasskeyRegistrationCredential) {
        guard !done else { return }
        done = true
        log.info("autofill: a new passkey handed to iOS")
        tearDown()
        extensionContext.completeRegistrationRequest(using: c, completionHandler: nil)
    }

    override func prepareInterfaceForExtensionConfiguration() {
        // turning CAP SECURITY on in Settings > Passwords > AutoFill: nothing to set up here
        extensionContext.completeExtensionConfigurationRequest()
    }

    // ---------- #2188: saving a password iOS just saw used (iOS 26.2+) ----------
    #if os(iOS)

    // never saved without the person: the vault is closed here, and the rule is "only on a tap"
    @available(iOS 26.2, *)
    override func performWithoutUserInteractionIfPossible(savePasswordRequest: ASSavePasswordRequest) {
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userInteractionRequired.rawValue))
    }

    @available(iOS 26.2, *)
    override func prepareInterface(for savePasswordRequest: ASSavePasswordRequest) {
        let id = savePasswordRequest.serviceIdentifier
        let vaultHost = Bundle.main.url(forResource: "web", withExtension: nil)
            .flatMap { dir in try? VaultBundle.load { try? Data(contentsOf: dir.appendingPathComponent($0)) } }
            .flatMap { URLComponents(string: $0.origin)?.host }
        let c = savePasswordRequest.credential
        guard let target = AutoFillMatch.saveTarget(identifier: id.identifier, isURL: id.type == .URL, vaultHost: vaultHost), !c.password.isEmpty else {
            log.info("autofill: save not offered (not https, the vault itself, or no password)")
            return finish(error: .failed)
        }
        hosts = [target.host]
        pendingSave = (target.scheme, c.user, c.password, savePasswordRequest.title ?? "")
        log.info("autofill: asked to save a password")
        openVault()
    }
    #endif

    // ---------- the vault page inside the extension ----------

    private func openVault(path: String = "/") {
        #if os(iOS)
        view.backgroundColor = .black
        #else
        view.wantsLayer = true
        view.layer?.backgroundColor = NSColor.black.cgColor
        #endif
        do {
            guard let dir = Bundle.main.url(forResource: "web", withExtension: nil) else { throw VaultBundle.Broken("the web vault inside the extension is missing") }
            bundle = try VaultBundle.load { try? Data(contentsOf: dir.appendingPathComponent($0)) }
        } catch {
            log.error("autofill broken: \(String(describing: error), privacy: .public)")
            return finish(error: .failed)
        }
        guard let bundle else { return finish(error: .failed) }
        let config = WKWebViewConfiguration()
        // nothing of this web view is kept after the extension ends
        config.websiteDataStore = .nonPersistent()
        config.applicationNameForUserAgent = "\(Self.appName)/\(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0") CAPSecurityAutoFill"
        config.preferences.javaScriptCanOpenWindowsAutomatically = false
        #if os(iOS)
        config.dataDetectorTypes = []
        #endif
        config.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "capAutoFill")
        // #1770: the device key the app keeps in the shared keychain group, read only (Shared/DeviceKeyBridge.swift)
        let keys = DeviceKeyBridge(origin: bundle.origin, allowed: [.get])
        config.userContentController.addScriptMessageHandler(keys, contentWorld: .page, name: "capKeys")
        self.keys = keys
        // #1663: window.CAPPasskey for /passkey (only while iOS asked for a passkey)
        if passkey != nil {
            let pk = PasskeyBridge(origin: bundle.origin, owner: self)
            config.userContentController.addScriptMessageHandler(pk, contentWorld: .page, name: "capPasskey")
            config.userContentController.addUserScript(PasskeyBridge.script)
            passkeyBridge = pk
        }
        let wv = WKWebView(frame: view.bounds, configuration: config)
        wv.translatesAutoresizingMaskIntoConstraints = false
        #if os(iOS)
        wv.isOpaque = false
        wv.backgroundColor = .black
        #else
        wv.underPageBackgroundColor = .black
        #endif
        wv.navigationDelegate = self
        wv.allowsLinkPreview = false
        view.addSubview(wv)
        #if os(iOS)
        let top = view.safeAreaLayoutGuide.topAnchor, bottom = view.safeAreaLayoutGuide.bottomAnchor
        #else
        let top = view.topAnchor, bottom = view.bottomAnchor
        #endif
        NSLayoutConstraint.activate([
            wv.topAnchor.constraint(equalTo: top),
            wv.bottomAnchor.constraint(equalTo: bottom),
            wv.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            wv.trailingAnchor.constraint(equalTo: view.trailingAnchor),
        ])
        webView = wv
        load(page: "vault.html", url: URL(string: bundle.origin + path)!)
    }

    private func load(page: String, url: URL) {
        guard let bundle, let webView, let body = bundle.files[page],
              let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: bundle.headers(for: page)) else { return }
        loadingOwn = url
        webView.loadSimulatedRequest(URLRequest(url: url), response: response, responseData: body)
    }

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard let bundle, let url = action.request.url else { return decisionHandler(.cancel) }
        if !(action.targetFrame?.isMainFrame ?? true) {
            return decisionHandler(VaultBundle.originOf(url.absoluteString) == bundle.origin ? .allow : .cancel)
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
        case .outside, .block:
            // an extension cannot open Safari; nothing leaves the vault's origin
            decisionHandler(.cancel)
        }
    }

    // ---------- the page's answers ----------

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) async -> (Any?, String?) {
        guard let bundle, message.frameInfo.isMainFrame, Self.origin(of: message.frameInfo.securityOrigin) == bundle.origin else {
            return (["ok": false, "error": "not the vault"], nil)
        }
        guard let m = message.body as? [String: Any], let op = m["op"] as? String else { return (["ok": false, "error": "bad request"], nil) }
        switch op {
        case "context":
            if let p = pendingSave {
                return (["ok": true, "mode": "save", "hosts": hosts, "scheme": p.scheme, "username": p.username, "password": p.password, "title": p.title], nil)
            }
            return (["ok": true, "hosts": hosts, "match": "host"], nil)
        case "saved":
            guard pendingSave != nil else { return (["ok": false, "error": "nothing to save"], nil) }
            completeSave()
            return (["ok": true], nil)
        case "pick":
            guard pendingSave == nil else { return (["ok": false, "error": "bad request"], nil) }
            guard let url = m["url"] as? String, let user = m["username"] as? String, let pw = m["password"] as? String, !pw.isEmpty else {
                return (["ok": false, "error": "bad request"], nil)
            }
            guard AutoFillMatch.allows(savedURL: url, for: hosts) else {
                return (["ok": false, "error": "this login is not for this site"], nil)
            }
            complete(ASPasswordCredential(user: user, password: pw))
            return (["ok": true], nil)
        case "cancel":
            finish(error: .userCanceled)
            return (["ok": true], nil)
        default:
            return (["ok": false, "error": "unknown operation"], nil)
        }
    }

    private func complete(_ c: ASPasswordCredential) {
        guard !done else { return }
        done = true
        log.info("autofill: one login handed to iOS")
        tearDown()
        extensionContext.completeRequest(withSelectedCredential: c, completionHandler: nil)
    }

    /// #2188: the page saved the login in the vault; tell iOS and close.
    private func completeSave() {
        guard !done else { return }
        done = true
        log.info("autofill: password saved in the vault")
        tearDown()
        #if os(iOS)
        if #available(iOS 26.2, *) {
            extensionContext.completeSavePasswordRequest(completionHandler: nil)
            return
        }
        #endif
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.failed.rawValue))
    }

    private func finish(error code: ASExtensionError.Code) {
        guard !done else { return }
        done = true
        tearDown()
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
    }

    /// The decrypted vault lives only in the web view: drop it with the page.
    private func tearDown() {
        pendingSave = nil
        passkey = nil
        passkeyBridge = nil
        webView?.configuration.userContentController.removeAllScriptMessageHandlers()
        webView?.stopLoading()
        webView?.removeFromSuperview()
        webView = nil
    }

    private static func origin(of o: WKSecurityOrigin) -> String? {
        let port = o.port == 0 ? "" : ":\(o.port)"
        return VaultBundle.originOf("\(o.protocol)://\(o.host)\(port)/")
    }
}

/// #1663: window.CAPPasskey as apppasskey.ts expects it (postMessage of JSON text + "message" events with JSON text).
@MainActor
final class PasskeyBridge: NSObject, WKScriptMessageHandlerWithReply {
    static let script = WKUserScript(source: """
        (() => {
          const h = window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.capPasskey;
          if (!h || window.CAPPasskey) return;
          const t = new EventTarget();
          Object.defineProperty(window, "CAPPasskey", { value: Object.freeze({
            postMessage(json) { h.postMessage(String(json)).then((a) => { if (typeof a === "string") t.dispatchEvent(new MessageEvent("message", { data: a })); }, () => {}); },
            addEventListener(type, f) { t.addEventListener(type, f); },
          }) });
        })();
        """, injectionTime: .atDocumentStart, forMainFrameOnly: true, in: .page)

    private let origin: String
    private weak var owner: CredentialProviderViewController?

    init(origin: String, owner: CredentialProviderViewController) {
        self.origin = origin
        self.owner = owner
        super.init()
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) async -> (Any?, String?) {
        let port = message.frameInfo.securityOrigin.port == 0 ? "" : ":\(message.frameInfo.securityOrigin.port)"
        let o = message.frameInfo.securityOrigin
        guard message.frameInfo.isMainFrame, VaultBundle.originOf("\(o.protocol)://\(o.host)\(port)/") == origin,
              let text = message.body as? String, let d = text.data(using: .utf8),
              let m = try? JSONSerialization.jsonObject(with: d) as? [String: Any], let op = m["op"] as? String else {
            return (nil, nil)
        }
        var a = owner?.passkeyAnswer(op, m) ?? ["ok": false, "error": "closed"]
        a["id"] = m["id"] as? String ?? ""
        return (KeyRequest.json(a), nil)
    }
}
