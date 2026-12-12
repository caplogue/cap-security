import XCTest
@testable import CapBundle

final class WebDataBackupTests: XCTestCase {
    func testMarksWebKitFoldersExcludedFromBackup() throws {
        let lib = FileManager.default.temporaryDirectory.appendingPathComponent("lib-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: lib) }
        // an older install already has WebKit data
        let old = lib.appendingPathComponent("WebKit/WebsiteData/LocalStorage", isDirectory: true)
        try FileManager.default.createDirectory(at: old, withIntermediateDirectories: true)

        let marked = WebDataBackup.exclude(library: lib)
        XCTAssertEqual(marked.map(\.lastPathComponent), WebDataBackup.folders)
        for dir in WebDataBackup.directories(library: lib) {
            var isDir: ObjCBool = false
            XCTAssertTrue(FileManager.default.fileExists(atPath: dir.path, isDirectory: &isDir) && isDir.boolValue, dir.path)
            #if canImport(Darwin)
            XCTAssertTrue(WebDataBackup.isExcluded(dir), dir.path)
            #endif
        }
        // what was there stays
        XCTAssertTrue(FileManager.default.fileExists(atPath: old.path))
        // running again (every launch) is harmless
        XCTAssertEqual(WebDataBackup.exclude(library: lib).count, WebDataBackup.folders.count)
    }
}
