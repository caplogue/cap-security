// #5218: the app and its Password AutoFill extension in the iOS Simulator, driven as a person would.
//
// What is checked here is the native side (the page's own logic is checked in test/webkit.mjs):
//   1. no lock time chosen: the home button, the screen lock and a restart of the app leave the vault open
//   2. after a lock four digits open it, also after a restart; five wrong tries leave the master password only
//   3. Safari's sign-in form is filled by the extension; the second time without the master password
//
// Around it (the "ios-ui" job of the workflow): test/simhost.mjs runs the server on this Mac with one account
// and a sign-in form for Safari, and a loop on the Mac gives the Simulator a matching face every 2 s
// (the app's gate and the extension ask for Face ID).
import XCTest

final class VaultFlowTests: XCTestCase {
    // the same in test/simhost.mjs
    private let email = "ios-ui@example.test"
    private let master = "ios app walnut ferry harbor 2026"
    private let formURL = URL(string: "http://localhost:8799/")!

    private let app = XCUIApplication()
    private let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
    private let safari = XCUIApplication(bundleIdentifier: "com.apple.mobilesafari")
    private let settings = XCUIApplication(bundleIdentifier: "com.apple.Preferences")

    override func setUp() {
        continueAfterFailure = false
    }

    // ---------- helpers ----------

    private var web: XCUIElement { app.webViews.firstMatch }

    private func note(_ s: String) { print("[cap-ui] \(s)") }

    private func shot(_ name: String) {
        let a = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        a.name = name
        a.lifetime = .keepAlways
        add(a)
    }

    /// The whole accessibility tree of an app, into the log (the only eyes on a failed run).
    private func dump(_ what: String, _ a: XCUIApplication) {
        print("[cap-ui] ---- tree: \(what) ----\n\(a.debugDescription)\n[cap-ui] ---- end: \(what) ----")
    }

    private func fail(_ msg: String, _ apps: XCUIApplication..., file: StaticString = #filePath, line: UInt = #line) -> Never {
        shot("failed")
        for a in apps.isEmpty ? [app] : apps { dump("at the failure", a) }
        XCTFail(msg, file: file, line: line)
        fatalError(msg)
    }

    /// Anything in `root` whose label is, or contains, the text.
    private func labelled(_ text: String, in root: XCUIElement, exact: Bool = true) -> XCUIElement {
        let p = exact ? NSPredicate(format: "label == %@", text) : NSPredicate(format: "label CONTAINS %@", text)
        return root.descendants(matching: .any).matching(p).firstMatch
    }

    private func item(_ title: String) -> XCUIElement { labelled(title, in: web, exact: false) }

    private func type(_ text: String, into field: XCUIElement) {
        field.tap()
        usleep(600_000)
        field.typeText(text)
    }

    /// Small things a new device is shown above the list; all optional.
    private func dismissHints() {
        for name in ["Skip", "Not now"] {
            let b = web.buttons[name]
            if b.exists && b.isHittable { b.tap() }
        }
    }

    private func waitForList(_ why: String, timeout: TimeInterval = 120) {
        let bank = item("iPhone Bank")
        let end = Date().addingTimeInterval(timeout)
        while Date() < end {
            if bank.exists { return }
            dismissHints()
            sleep(1)
        }
        fail("the items are not on the screen: \(why)")
    }

    /// The page asks for the master password (first sign-in, or after five wrong passcodes).
    private func signIn() {
        let pw = web.secureTextFields.firstMatch
        XCTAssertTrue(pw.waitForExistence(timeout: 90), "the sign-in screen")
        let mail = web.textFields.firstMatch
        if mail.exists && mail.isHittable && ((mail.value as? String) ?? "").contains("@") == false {
            type(email, into: mail)
        }
        type(master, into: pw)
        let go = web.buttons.matching(NSPredicate(format: "label IN {'Sign in','Unlock'}")).firstMatch
        if go.exists { go.tap() } else { pw.typeText("\n") }
    }

    private func openMenu(_ entry: String) {
        // The side menu slides in and "Security" unfolds with a delay, so each step waits for
        // what it expects and the whole thing is tried a few times.
        let target = labelled(entry, in: web)
        let sec = web.buttons["Security"].firstMatch
        for _ in 0..<4 {
            if target.exists && target.isHittable { break }
            if !(sec.exists && sec.isHittable) {
                web.buttons["Open or close the menu"].tap()
                _ = sec.waitForExistence(timeout: 4)
                usleep(600_000)
            }
            if target.exists && target.isHittable { break }
            if sec.exists && sec.isHittable {
                sec.tap()
                _ = target.waitForExistence(timeout: 4)
                usleep(600_000)
            }
        }
        guard target.exists && target.isHittable else { fail("the menu has no \(entry)") }
        target.tap()
    }

    private func lockByButton() {
        let lock = web.buttons["Lock"]
        guard lock.waitForExistence(timeout: 20) else { fail("no Lock button") }
        lock.tap()
        // four digits are asked for: one password box, no items
        guard web.secureTextFields.firstMatch.waitForExistence(timeout: 30) else { fail("no lock screen after Lock") }
        XCTAssertFalse(item("iPhone Bank").exists, "locked: the items are gone")
    }

    private func typePasscode(_ digits: String) {
        let box = web.secureTextFields.firstMatch
        guard box.waitForExistence(timeout: 30) else { fail("no passcode box") }
        type(digits, into: box)
    }

    private func comeBack() {
        app.activate()
        _ = app.wait(for: .runningForeground, timeout: 20)
    }

    // ---------- the flow ----------

    func testVaultStaysOpenPasscodeAndAutoFill() {
        // ---- sign in once with the master password ----
        app.launch()
        note("launched")
        guard web.waitForExistence(timeout: 60) else { fail("no web view (the Face ID gate did not open)", app, springboard) }
        signIn()
        waitForList("after the first sign-in")
        shot("01-open")
        dump("the open vault", app)
        note("PASS signed in with the master password, the items are listed")

        // ---- 1a. the home button, then back ----
        XCUIDevice.shared.press(.home)
        sleep(5)
        comeBack()
        waitForList("back from the home screen", timeout: 40)
        XCTAssertEqual(web.secureTextFields.count, 0, "back from the home screen: nothing is asked")
        note("PASS home and back: the vault is open, nothing asked")

        // ---- 1b. the screen lock ----
        let lockSel = NSSelectorFromString("pressLockButton")
        if XCUIDevice.shared.responds(to: lockSel) {
            XCUIDevice.shared.perform(lockSel)
            sleep(5)
            XCUIDevice.shared.press(.home)
            sleep(2)
            // no passcode on this Simulator: the lock screen goes away with a swipe up from its bottom edge
            let from = springboard.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.99))
            let to = springboard.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.3))
            from.press(forDuration: 0.1, thenDragTo: to)
            sleep(2)
            comeBack()
            waitForList("after the screen lock", timeout: 60)
            XCTAssertEqual(web.secureTextFields.count, 0, "after the screen lock: nothing is asked")
            note("PASS screen off and on: the vault is open, nothing asked")
        } else {
            note("SKIP the screen lock (this Xcode has no pressLockButton)")
        }

        // ---- 1c. the app closed and started again ----
        app.terminate()
        app.launch()
        waitForList("after the app was started again", timeout: 90)
        XCTAssertEqual(web.secureTextFields.count, 0, "started again: nothing is asked")
        shot("02-restarted-open")
        note("PASS the app closed and started again: the vault is open, nothing asked")

        // ---- 2. the passcode ----
        openMenu("Lock and passcode")
        let boxes = web.secureTextFields
        guard boxes.element(boundBy: 1).waitForExistence(timeout: 30) else { fail("Lock and passcode: no two passcode boxes") }
        type("2580", into: boxes.element(boundBy: 0))
        type("2580", into: boxes.element(boundBy: 1))
        let set = web.buttons["Set passcode"]
        guard set.exists else { fail("no Set passcode button") }
        set.tap()
        guard labelled("The passcode is set.", in: web, exact: false).waitForExistence(timeout: 60) else { fail("the passcode was not set") }
        note("PASS a passcode is set (Security > Lock and passcode)")
        openMenu("Items")
        waitForList("back on the list", timeout: 40)

        lockByButton()
        XCTAssertEqual(web.textFields.count, 0, "locked with a passcode: no email box")
        shot("03-locked-passcode")
        note("PASS Lock: the app asks for the passcode")
        app.terminate()
        app.launch()
        guard web.secureTextFields.firstMatch.waitForExistence(timeout: 90) else { fail("started again while locked: no lock screen") }
        sleep(2)
        XCTAssertFalse(item("iPhone Bank").exists, "started again while locked: still locked")
        typePasscode("2580")
        waitForList("the four digits", timeout: 90)
        note("PASS started again while locked: the four digits open the vault")

        lockByButton()
        for n in 1...5 {
            typePasscode("1111")
            if n < 5 {
                guard labelled("Wrong passcode.", in: web, exact: false).waitForExistence(timeout: 30) else { fail("wrong passcode \(n): no message") }
                sleep(2)
            }
        }
        // only the master password is left: the four digits no longer open anything
        sleep(4)
        guard web.secureTextFields.firstMatch.waitForExistence(timeout: 30) else { fail("after five wrong passcodes: no screen") }
        XCTAssertFalse(labelled("Use the passcode instead", in: web).exists, "after five wrong passcodes the passcode is not offered")
        shot("04-master-only")
        dump("after five wrong passcodes", app)
        signIn()
        waitForList("the master password after five wrong passcodes")
        note("PASS five wrong passcodes: the master password alone opens the vault")

        // ---- 3. Password AutoFill in Safari ----
        turnOnProvider()
        // the app's vault is open (it just was unlocked); the extension has kept nothing yet: the master password once
        let first = fillInSafari(expectMaster: true)
        XCTAssertTrue(first, "the first fill")
        note("PASS the extension filled Safari's form (the master password once, nothing was kept there yet)")
        let second = fillInSafari(expectMaster: false)
        XCTAssertTrue(second, "the second fill")
        note("PASS the extension filled Safari's form again without the master password")
    }

    // ---------- Settings: CAP SECURITY as a password provider ----------

    private func turnOnProvider() {
        settings.launch()
        func tapRow(_ names: [String]) -> Bool {
            for _ in 0..<8 {
                for n in names {
                    let e = labelled(n, in: settings)
                    if e.exists && e.isHittable { e.tap(); return true }
                }
                settings.swipeUp()
            }
            return false
        }
        if !tapRow(["General"]) { fail("Settings has no General", settings) }
        if !tapRow(["AutoFill & Passwords"]) { fail("Settings > General has no AutoFill & Passwords", settings) }
        sleep(2)
        dump("AutoFill & Passwords", settings)
        let sw = settings.switches.matching(NSPredicate(format: "label CONTAINS[c] 'CAP SECURITY' OR label CONTAINS[c] 'CAPSecurity'")).firstMatch
        guard sw.waitForExistence(timeout: 15) else { fail("AutoFill & Passwords does not list CAP SECURITY", settings) }
        // the row is a switch that holds the real switch at its right end: a tap in the middle of the row does nothing
        if (sw.value as? String) != "1" {
            let inner = sw.switches.firstMatch
            if inner.exists { inner.tap() } else { sw.coordinate(withNormalizedOffset: CGVector(dx: 0.92, dy: 0.5)).tap() }
        }
        sleep(3)
        dump("just after the tap on the provider's switch", settings)
        shot("05-provider-tapped")
        // iOS may ask to confirm
        for name in ["Turn On", "Continue", "OK", "Done"] {
            for a in [settings, springboard] {
                let b = a.buttons[name]
                if b.exists && b.isHittable { b.tap(); sleep(2) }
            }
        }
        shot("05-provider-on")
        dump("after the provider was turned on", settings)
        XCTAssertEqual(sw.value as? String, "1", "CAP SECURITY is on as a password provider")
        settings.terminate()
    }

    // ---------- Safari ----------

    /// Everything the extension shows may live in Safari's tree or in a system process: looked for in each.
    private func anywhere(_ find: (XCUIApplication) -> XCUIElement, timeout: TimeInterval, among: [XCUIApplication]? = nil) -> XCUIElement? {
        let end = Date().addingTimeInterval(timeout)
        repeat {
            for a in among ?? [safari, springboard, app] {
                let e = find(a)
                if e.exists { return e }
            }
            usleep(700_000)
        } while Date() < end
        return nil
    }

    private func fillInSafari(expectMaster: Bool) -> Bool {
        safari.terminate()
        XCUIDevice.shared.system.open(formURL)
        guard safari.wait(for: .runningForeground, timeout: 30) else { fail("Safari did not open", safari, springboard) }
        let page = safari.webViews.firstMatch
        let pw = page.secureTextFields.firstMatch
        guard pw.waitForExistence(timeout: 40) else { fail("Safari: the sign-in form is not there", safari) }
        pw.tap()
        sleep(3)
        shot(expectMaster ? "06-safari-keyboard" : "09-safari-keyboard-again")
        dump("Safari with the keyboard", safari)
        // the bar above the keyboard: "Passwords" (the key), or CAP SECURITY itself
        // (Safari and the system only: the app's own gate behind Safari says "CAP SECURITY is locked.")
        let key = NSPredicate(format: "(label CONTAINS[c] 'CAP SECURITY' AND NOT (label CONTAINS[c] 'locked')) OR label == 'Passwords' OR label == 'AutoFill Password' OR label CONTAINS[c] 'Password Options'")
        var bar: XCUIElement? = nil
        for _ in 0..<3 {
            bar = anywhere({ a in a.descendants(matching: .any).matching(key).firstMatch }, timeout: 8, among: [safari, springboard])
            if bar != nil { break }
            // the keyboard did not come: leave the field and tap it again
            page.textFields.firstMatch.tap(); sleep(1); pw.tap(); sleep(3)
        }
        guard let bar else { fail("Safari's keyboard offers no passwords", safari, springboard) }
        note("tapping \(bar.label)")
        bar.tap()
        sleep(3)
        dump("after the passwords key", safari)
        // a list of providers may come first
        // (not the app itself: its own gate says "CAP SECURITY is locked." behind Safari, and a tap
        // on that label would bring the app forward instead of the extension)
        let provider = NSPredicate(format: "label CONTAINS[c] 'CAP SECURITY' AND NOT (label CONTAINS[c] 'locked')")
        if let pick = anywhere({ a in
            a.descendants(matching: .any).matching(provider).firstMatch
        }, timeout: 6, among: [safari, springboard]), pick.isHittable {
            note("tapping \(pick.label)")
            pick.tap()
            sleep(3)
        }
        shot(expectMaster ? "07-extension" : "10-extension-again")
        if expectMaster {
            // the extension's own page asks for the master password
            let isMaster = NSPredicate(format: "label CONTAINS[c] 'Master password'")
            guard let mp = anywhere({ $0.webViews.secureTextFields.matching(isMaster).firstMatch }, timeout: 60) else { fail("the extension's page did not come", safari, springboard) }
            let host = [safari, springboard, app].first { $0.webViews.secureTextFields.matching(isMaster).firstMatch.exists } ?? safari
            dump("the extension asks", host)
            let mail = host.webViews.textFields.matching(NSPredicate(format: "label CONTAINS[c] 'Email'")).firstMatch
            if mail.exists && mail.isHittable {
                mail.tap(); usleep(600_000); mail.typeText(email)
            }
            mp.tap(); usleep(600_000); mp.typeText(master)
            let go = host.webViews.buttons.matching(NSPredicate(format: "label IN {'Sign in','Unlock'}")).firstMatch
            if go.exists { go.tap() } else { mp.typeText("\n") }
        }
        // the picker: the login for localhost
        guard let login = anywhere({ a in
            a.webViews.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS 'Local Login'")).firstMatch
        }, timeout: expectMaster ? 120 : 60) else { fail("the extension's picker does not list Local Login", safari, springboard) }
        if !expectMaster {
            // no master password was asked on the way: no box for it is on the screen
            let asked = anywhere({ $0.webViews.secureTextFields.matching(NSPredicate(format: "label CONTAINS[c] 'Master password'")).firstMatch }, timeout: 1)
            XCTAssertNil(asked, "the second time: the master password is not asked")
        }
        shot(expectMaster ? "08-picker" : "11-picker-again")
        login.tap()
        // back in Safari: the form has the login
        let got = safari.webViews.staticTexts.matching(NSPredicate(format: "label CONTAINS 'filled localuser / local-secret-pass-1'")).firstMatch
        let ok = got.waitForExistence(timeout: 30)
        shot(expectMaster ? "08-filled" : "12-filled-again")
        if !ok { dump("Safari after the pick", safari) }
        return ok
    }
}
