// #1673: the Mac app that carries CAP SECURITY's credential provider extension (CAPSecurityMacAutoFill, the same
// AutoFill/CredentialProviderViewController.swift as iOS). macOS 14+ lists a provider only while the app that holds
// it is installed; the vault itself opens inside the extension, in the passkey sheet of Safari and the Mac's apps.
// This window only says how to turn CAP SECURITY on, and opens that place in System Settings.
import AppKit
import AuthenticationServices
import os

private let log = Logger(subsystem: "cap-security", category: "mac")

@main
final class MacApp: NSObject, NSApplicationDelegate {
    private static var delegate: MacApp?
    private var window: NSWindow?
    private let state = NSTextField(labelWithString: "")

    static func main() {
        let app = NSApplication.shared
        let d = MacApp()
        delegate = d
        app.delegate = d
        app.setActivationPolicy(.regular)
        app.run()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 460, height: 260), styleMask: [.titled, .closable, .miniaturizable], backing: .buffered, defer: false)
        w.title = "CAP SECURITY"
        let title = NSTextField(labelWithString: NSLocalizedString("CAP SECURITY for passkeys on this Mac", comment: "Mac window title"))
        title.font = .boldSystemFont(ofSize: 16)
        let how = NSTextField(wrappingLabelWithString: NSLocalizedString(
            "Turn on CAP SECURITY in System Settings › General › AutoFill & Passwords. Safari and the Mac's apps then offer the passkeys of your vault, and save new ones in it. The vault opens in that window; nothing is kept on this Mac.",
            comment: "Mac: how to turn the provider on"))
        let open = NSButton(title: NSLocalizedString("Open System Settings", comment: "Mac button"), target: self, action: #selector(openSettings))
        open.bezelStyle = .rounded
        open.keyEquivalent = "\r"
        state.textColor = .secondaryLabelColor
        let stack = NSStackView(views: [title, how, state, open])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 12
        stack.edgeInsets = NSEdgeInsets(top: 20, left: 20, bottom: 20, right: 20)
        stack.translatesAutoresizingMaskIntoConstraints = false
        w.contentView = NSView()
        w.contentView!.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: w.contentView!.topAnchor),
            stack.leadingAnchor.constraint(equalTo: w.contentView!.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: w.contentView!.trailingAnchor),
            how.widthAnchor.constraint(equalToConstant: 420),
        ])
        w.center()
        w.makeKeyAndOrderFront(nil)
        window = w
        NSApp.activate(ignoringOtherApps: true)
        refresh()
        log.info("[cap-mac] window shown")
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    func applicationDidBecomeActive(_ notification: Notification) { refresh() }

    /// whether CAP SECURITY is the Mac's provider now (System Settings can change it while this window is open)
    private func refresh() {
        ASCredentialIdentityStore.shared.getState { [weak self] s in
            DispatchQueue.main.async {
                self?.state.stringValue = s.isEnabled
                    ? NSLocalizedString("CAP SECURITY is on.", comment: "Mac: provider state")
                    : NSLocalizedString("CAP SECURITY is not on yet.", comment: "Mac: provider state")
                log.info("[cap-mac] provider \(s.isEnabled ? "on" : "off", privacy: .public)")
            }
        }
    }

    @objc private func openSettings() {
        if #available(macOS 15.0, *) {
            Task { @MainActor in
                do { try await ASSettingsHelper.openCredentialProviderAppSettings() }
                catch { Self.openPasswordsPane() }
            }
        } else {
            Self.openPasswordsPane()
        }
    }

    private static func openPasswordsPane() {
        if let u = URL(string: "x-apple.systempreferences:com.apple.Passwords-Settings.extension") { NSWorkspace.shared.open(u) }
    }
}
