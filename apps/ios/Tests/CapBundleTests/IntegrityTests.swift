import XCTest
@testable import CapBundle

final class IntegrityTests: XCTestCase {
    private func probe(files: Set<String> = [], traced: Bool = false, images: [String] = ["/usr/lib/libSystem.B.dylib", "/private/var/containers/Bundle/Application/X/App.app/App"], writes: Bool = false) -> Integrity.Probe {
        Integrity.Probe(exists: { files.contains($0) }, traced: { traced }, images: { images }, writesOutsideSandbox: { writes })
    }

    func testCleanPhoneShowsNothing() {
        XCTAssertEqual(Integrity.check(probe()), [])
        XCTAssertNil(Integrity.warning([]))
    }

    func testJailbreak() {
        XCTAssertEqual(Integrity.check(probe(files: ["/var/jb"])), [.jailbreak])
        XCTAssertEqual(Integrity.check(probe(files: ["/Applications/Sileo.app"])), [.jailbreak])
        XCTAssertEqual(Integrity.check(probe(writes: true)), [.jailbreak])
    }

    func testDebuggerAndHook() {
        XCTAssertEqual(Integrity.check(probe(traced: true)), [.debugger])
        XCTAssertEqual(Integrity.check(probe(images: ["/usr/lib/FridaGadget.dylib"])), [.hook])
        XCTAssertEqual(Integrity.check(probe(images: ["/var/jb/usr/lib/libellekit.dylib"])), [.hook])
    }

    func testAllThreeInOrder() {
        let found = Integrity.check(probe(files: ["/etc/apt"], traced: true, images: ["/usr/lib/substitute-loader.dylib"]))
        XCTAssertEqual(found, [.jailbreak, .debugger, .hook])
        XCTAssertEqual(Integrity.warning(found)?.components(separatedBy: "\n").count, 4)
    }
}
