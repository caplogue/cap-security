import XCTest
@testable import CapBundle

final class KeyWatchTests: XCTestCase {
    func testArmsOnlyWithAKeyInThePort() {
        var w = KeyWatch()
        XCTAssertFalse(w.unlocked(on: true, present: false), "a key iPadOS does not show is not watchable")
        XCTAssertEqual(w.changed(present: false), .none, "never locks when it was not armed")
        XCTAssertTrue(w.unlocked(on: true, present: true))
        XCTAssertTrue(w.armed)
    }

    func testPullingTheKeyOutLocksOnce() {
        var w = KeyWatch()
        w.unlocked(on: true, present: true)
        XCTAssertEqual(w.changed(present: true), .none, "the key is still there")
        XCTAssertEqual(w.changed(present: false), .lock)
        XCTAssertEqual(w.changed(present: false), .none, "one lock for one unlock")
    }

    func testOffAndDisarmStopTheWatch() {
        var w = KeyWatch()
        w.unlocked(on: true, present: true)
        XCTAssertFalse(w.unlocked(on: false, present: true), "opened with the master password, or the switch is off")
        XCTAssertEqual(w.changed(present: false), .none)
        w.unlocked(on: true, present: true)
        w.disarm()
        XCTAssertEqual(w.changed(present: false), .none)
    }

    func testParse() {
        XCTAssertEqual(KeyWatch.parse(#"{"op":"unlocked","on":true}"#), true)
        XCTAssertEqual(KeyWatch.parse(#"{"op":"unlocked","on":false,"minutes":15}"#), false)
        XCTAssertNil(KeyWatch.parse(#"{"op":"get","on":true}"#))
        XCTAssertNil(KeyWatch.parse(#"{"op":"unlocked","on":"yes"}"#))
        XCTAssertNil(KeyWatch.parse(["op": "unlocked", "on": true]))
        XCTAssertNil(KeyWatch.parse("not json"))
        XCTAssertEqual(KeyWatch.answer(watching: true), #"{"watching":true}"#)
        XCTAssertEqual(KeyWatch.answer(watching: false), #"{"watching":false}"#)
    }
}
