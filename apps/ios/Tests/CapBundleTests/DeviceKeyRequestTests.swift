import XCTest
@testable import CapBundle

final class DeviceKeyRequestTests: XCTestCase {
    func testTheThreeShapes() {
        XCTAssertEqual(DeviceKeyRequest.parse(["op": "get", "email": " Me@Example.com "]), DeviceKeyRequest(op: .get, account: "me@example.com", key: nil))
        XCTAssertEqual(DeviceKeyRequest.parse(["op": "remove", "email": "me@example.com"])?.op, .remove)
        let k = "dk_" + String(repeating: "Q", count: 43)
        XCTAssertEqual(DeviceKeyRequest.parse(["op": "set", "email": "me@example.com", "key": k]), DeviceKeyRequest(op: .set, account: "me@example.com", key: k))
    }

    func testAnythingElseIsRefused() {
        XCTAssertNil(DeviceKeyRequest.parse(nil))
        XCTAssertNil(DeviceKeyRequest.parse("get"))
        XCTAssertNil(DeviceKeyRequest.parse(["op": "list", "email": "me@example.com"]))
        XCTAssertNil(DeviceKeyRequest.parse(["op": "get"]))
        XCTAssertNil(DeviceKeyRequest.parse(["op": "get", "email": "not-an-email"]))
        XCTAssertNil(DeviceKeyRequest.parse(["op": "get", "email": "me @example.com"]))
        XCTAssertNil(DeviceKeyRequest.parse(["op": "get", "email": "me@example.com", "key": "x"]))
        XCTAssertNil(DeviceKeyRequest.parse(["op": "set", "email": "me@example.com"]))
        XCTAssertNil(DeviceKeyRequest.parse(["op": "set", "email": "me@example.com", "key": ""]))
        XCTAssertNil(DeviceKeyRequest.parse(["op": "set", "email": "me@example.com", "key": "has space"]))
        XCTAssertNil(DeviceKeyRequest.parse(["op": "set", "email": "me@example.com", "key": String(repeating: "a", count: 513)]))
        XCTAssertNil(DeviceKeyRequest.parse(["op": "set", "email": "me@example.com", "key": "abc", "origin": "https://evil.example"]))
        XCTAssertNil(DeviceKeyRequest.parse(["op": "get", "email": String(repeating: "a", count: 250) + "@x.io"]))
    }
}
