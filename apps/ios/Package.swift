// swift-tools-version:5.9
// The part of the iOS app that decides what to trust (CapBundle), as a package so that it is
// tested with `swift test` on macOS and on Linux. The app itself is App/ (project.yml).
import PackageDescription

let package = Package(
    name: "CapBundle",
    platforms: [.iOS("18.0"), .macOS(.v13)],
    products: [.library(name: "CapBundle", targets: ["CapBundle"])],
    dependencies: [
        // CryptoKit's SHA-256 on Linux, where Apple's CryptoKit does not exist
        .package(url: "https://github.com/apple/swift-crypto.git", "3.0.0"..<"5.0.0"),
    ],
    targets: [
        .target(name: "CapBundle", dependencies: [
            .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux])),
            // AES-CBC for the CTAP2 PIN protocols on Linux (#1663); Apple platforms use CommonCrypto
            .product(name: "_CryptoExtras", package: "swift-crypto", condition: .when(platforms: [.linux])),
        ]),
        .testTarget(name: "CapBundleTests", dependencies: [
            "CapBundle",
            .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux])),
        ]),
    ]
)
