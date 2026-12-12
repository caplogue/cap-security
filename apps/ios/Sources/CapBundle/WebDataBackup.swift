// The web view's own storage stays on this phone (MASVS-STORAGE-2, #1513).
// WKWebView keeps localStorage (the vault's device key before the Keychain bridge, and the offline copy),
// IndexedDB, cookies and its caches under Library/. Library/ is backed up to iCloud and to a computer
// (Library/Caches is not); these folders are marked "do not back up", as Android's no_backup.xml does.
// The mark on a folder covers what is inside it, also what the web view writes there later.
import Foundation

public enum WebDataBackup {
    /// The folders under Library/ that WebKit writes to.
    public static let folders = ["WebKit", "Cookies", "HTTPStorages"]

    public static func directories(library: URL) -> [URL] {
        folders.map { library.appendingPathComponent($0, isDirectory: true) }
    }

    /// Creates the folders when missing and marks them excluded from backup. Returns the ones it marked.
    @discardableResult
    public static func exclude(library: URL, fileManager: FileManager = .default) -> [URL] {
        var marked: [URL] = []
        for var dir in directories(library: library) {
            do {
                try fileManager.createDirectory(at: dir, withIntermediateDirectories: true)
                #if canImport(Darwin)
                var v = URLResourceValues()
                v.isExcludedFromBackup = true
                try dir.setResourceValues(v)
                #endif
                marked.append(dir)
            } catch {
                continue
            }
        }
        return marked
    }

    /// Whether a folder carries the mark (always false where the platform has no such mark).
    public static func isExcluded(_ dir: URL) -> Bool {
        #if canImport(Darwin)
        return (try? dir.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup) == true
        #else
        return false
        #endif
    }
}
