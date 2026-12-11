// The iOS app's one screen (v0.40): the web vault in a WKWebView, from the files inside the app.
//
// WKWebView cannot answer https requests itself, so the app shows its own page with
// loadSimulatedRequest under the server's origin: the page (vault.html, with the vault's code
// written into it, see scripts/copy-web.mjs) and its headers come from the app, everything the
// page asks of the server (the API) goes to the network. Every navigation of the main frame goes
// through VaultBundle.navigation: the vault's own pages always come from the app, other sites
// open in Safari, anything else is blocked. Going to the background or locking the phone locks
// the vault (the page is shown again from the start, which forgets the keys).
import CapBundle
import UIKit
import WebKit

final class VaultViewController: UIViewController, WKNavigationDelegate, WKUIDelegate {
    private var bundle: VaultBundle?
    private var problem: String?
    private var webView: WKWebView!
    /// The own page the app is loading right now (its navigation is let through once).
    private var loadingOwn: URL?
    /// Covers the vault in the app switcher and while the screen is recorded.
    private let cover = UIView()
    private var store: StoreBridge?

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
        NSLog("[cap-ios] ready %@ build %@", bundle.origin, bundle.build)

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

        let nc = NotificationCenter.default
        nc.addObserver(self, selector: #selector(lock), name: UIApplication.didEnterBackgroundNotification, object: nil)
        nc.addObserver(self, selector: #selector(lock), name: UIApplication.protectedDataWillBecomeUnavailableNotification, object: nil)
        nc.addObserver(self, selector: #selector(hide), name: UIApplication.willResignActiveNotification, object: nil)
        nc.addObserver(self, selector: #selector(showAgain), name: UIApplication.didBecomeActiveNotification, object: nil)
        nc.addObserver(self, selector: #selector(captureChanged), name: UIScreen.capturedDidChangeNotification, object: nil)

        load(page: "vault.html", url: URL(string: bundle.origin + "/")!)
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
            // frames of the vault's own origin only (the server's pages it embeds); nothing else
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
        case .outside:
            decisionHandler(.cancel)
            NSLog("[cap-ios] external %@", url.absoluteString)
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
    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        let sv = webView.scrollView
        webView.evaluateJavaScript("[innerWidth, innerHeight, scrollY, document.documentElement.scrollHeight].join(' ')") { r, _ in
            NSLog("[cap-ios] layout view %@ web %@ safe %@ inset %@ offset %@ page %@",
                  NSCoder.string(for: self.view.bounds), NSCoder.string(for: webView.frame),
                  NSCoder.string(for: self.view.safeAreaInsets), NSCoder.string(for: sv.adjustedContentInset),
                  NSCoder.string(for: sv.contentOffset), (r as? String) ?? "-")
        }
    }

    // the page died (memory pressure): show the vault again from the start
    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        lock()
    }

    // ---------- locking and covering ----------

    @objc private func lock() {
        guard let bundle, webView != nil else { return }
        NSLog("[cap-ios] lock")
        load(page: "vault.html", url: URL(string: bundle.origin + "/")!)
    }

    @objc private func hide() { cover.isHidden = false }

    private var captured: Bool { view.window?.windowScene?.screen.isCaptured ?? false }

    @objc private func showAgain() { cover.isHidden = !captured }

    @objc private func captureChanged() { cover.isHidden = !captured }

    // ---------- the vault inside the app cannot be vouched for ----------

    private func showBroken(_ why: String) {
        NSLog("[cap-ios] broken %@", why)
        let label = UILabel()
        label.numberOfLines = 0
        label.textAlignment = .center
        label.font = .preferredFont(forTextStyle: .body)
        label.textColor = .white
        label.text = "The vault inside this app could not be checked, so it will not open. Install the app again from the App Store.\n\n" + why
        label.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(label)
        NSLayoutConstraint.activate([
            label.leadingAnchor.constraint(equalTo: view.layoutMarginsGuide.leadingAnchor),
            label.trailingAnchor.constraint(equalTo: view.layoutMarginsGuide.trailingAnchor),
            label.centerYAnchor.constraint(equalTo: view.centerYAnchor),
        ])
    }
}
