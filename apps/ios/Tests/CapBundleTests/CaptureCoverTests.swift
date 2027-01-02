// #5585: the cover while the screen is recorded, and the setting that allows it (Sources/CapBundle/CaptureCover.swift)
import CapBundle
import Foundation
import XCTest

final class CaptureCoverTests: XCTestCase {
    private func fresh() -> (UserDefaults, String) {
        let name = "cap.test.capture.\(UUID().uuidString)"
        let d = UserDefaults(suiteName: name)!
        d.removePersistentDomain(forName: name)
        return (d, name)
    }

    func testOffByDefaultCoversARecording() {
        let (d, name) = fresh()
        defer { d.removePersistentDomain(forName: name) }
        let s = CaptureSetting(defaults: d)
        XCTAssertFalse(s.allowRecording)
        XCTAssertTrue(CaptureCover.covered(active: true, captured: true, allowRecording: s.allowRecording))
        XCTAssertFalse(CaptureCover.covered(active: true, captured: false, allowRecording: s.allowRecording))
    }

    func testOnShowsTheVaultWhileRecorded() {
        let (d, name) = fresh()
        defer { d.removePersistentDomain(forName: name) }
        let s = CaptureSetting(defaults: d)
        s.allowRecording = true
        XCTAssertFalse(CaptureCover.covered(active: true, captured: true, allowRecording: s.allowRecording))
        // turned off again: covered again
        s.allowRecording = false
        XCTAssertTrue(CaptureCover.covered(active: true, captured: true, allowRecording: s.allowRecording))
    }

    func testTheSwitcherIsCoveredEitherWay() {
        for captured in [false, true] {
            for allow in [false, true] {
                XCTAssertTrue(CaptureCover.covered(active: false, captured: captured, allowRecording: allow), "inactive \(captured) \(allow)")
            }
        }
    }

    func testKeptOnTheDeviceAcrossInstancesAndOddValuesAreOff() {
        let (d, name) = fresh()
        defer { d.removePersistentDomain(forName: name) }
        CaptureSetting(defaults: d).allowRecording = true
        // a new instance (the app started again, the account made again: the web view's storage is not this)
        XCTAssertTrue(CaptureSetting(defaults: d).allowRecording)
        d.set("true", forKey: CaptureSetting.key)
        XCTAssertFalse(CaptureSetting(defaults: d).allowRecording)
    }

    func testRequests() {
        XCTAssertEqual(CaptureSetting.request(["op": "state"]), .state)
        XCTAssertEqual(CaptureSetting.request(["op": "set", "on": true]), .set(true))
        XCTAssertEqual(CaptureSetting.request(["op": "set", "on": false]), .set(false))
        XCTAssertNil(CaptureSetting.request(["op": "set", "on": "true"]))
        XCTAssertNil(CaptureSetting.request(["op": "set"]))
        XCTAssertNil(CaptureSetting.request(["op": "set", "on": true, "x": 1]))
        XCTAssertNil(CaptureSetting.request(["op": "state", "on": true]))
        XCTAssertNil(CaptureSetting.request(["op": "other"]))
        XCTAssertNil(CaptureSetting.request("state"))
        XCTAssertNil(CaptureSetting.request(nil))
    }
}
