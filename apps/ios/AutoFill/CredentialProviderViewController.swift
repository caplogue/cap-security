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
import AuthenticationServices
import CapBundle
import UIKit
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

    override func prepareInterfaceForExtensionConfiguration() {
        // turning CAP SECURITY on in Settings > Passwords > AutoFill: nothing to set up here
        extensionContext.completeExtensionConfigurationRequest()
    }

    // ---------- #2188: saving a password iOS just saw used (iOS 26.2+) ----------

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

    // ---------- the vault page inside the extension ----------

    private func openVault() {
        view.backgroundColor = .black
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
        config.applicationNameForUserAgent = "CAPSecurityiOS/\(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0") CAPSecurityAutoFill"
        config.preferences.javaScriptCanOpenWindowsAutomatically = false
        config.dataDetectorTypes = []
        config.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "capAutoFill")
        // #1770: the device key the app keeps in the shared keychain group, read only (Shared/DeviceKeyBridge.swift)
        let keys = DeviceKeyBridge(origin: bundle.origin, allowed: [.get])
        config.userContentController.addScriptMessageHandler(keys, contentWorld: .page, name: "capKeys")
        self.keys = keys
        let wv = WKWebView(frame: view.bounds, configuration: config)
        wv.translatesAutoresizingMaskIntoConstraints = false
        wv.isOpaque = false
        wv.backgroundColor = .black
        wv.navigationDelegate = self
        wv.allowsLinkPreview = false
        view.addSubview(wv)
        let safe = view.safeAreaLayoutGuide
        NSLayoutConstraint.activate([
            wv.topAnchor.constraint(equalTo: safe.topAnchor),
            wv.bottomAnchor.constraint(equalTo: safe.bottomAnchor),
            wv.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            wv.trailingAnchor.constraint(equalTo: view.trailingAnchor),
        ])
        webView = wv
        load(page: "vault.html", url: URL(string: bundle.origin + "/")!)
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
        if #available(iOS 26.2, *) {
            extensionContext.completeSavePasswordRequest(completionHandler: nil)
        } else {
            extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.failed.rawValue))
        }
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
