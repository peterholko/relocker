// swift-tools-version:5.9
import PackageDescription

// The Apple clients' shared code. RelockerCore is platform-neutral (Foundation,
// CryptoKit, CommonCrypto) and must reproduce packages/crypto/test-vectors.
// RelockerApple adds the Keychain, the encrypted cache, AutoFill identities and
// device linking, and RelockerUI the screens. AuthenticatorCore is the separate
// Relocker OTP app's logic: it shares RelockerCore's TOTP and crypto,
// and nothing that talks to the server. `swift run relocker-checks` runs every check with only the
// Command Line Tools.
//
// There's no XCTest target, on purpose. To find tests, XCTest lists every class in its process
// (`objc_copyClassList`). With AuthenticationServices linked, that sets up ContactsUI's classes,
// which opens the Contacts database and makes macOS ask whoever ran the tests for Contacts access.
let package = Package(
    name: "RelockerKit",
    platforms: [.iOS("17.4"), .macOS("14.4")],
    products: [
        .library(name: "RelockerCore", targets: ["RelockerCore"]),
        .library(name: "RelockerApple", targets: ["RelockerApple"]),
        .library(name: "RelockerUI", targets: ["RelockerUI"]),
        .library(name: "AuthenticatorCore", targets: ["AuthenticatorCore"]),
        // Optional: leases approved on the iPhone for the Mac service. RelockerLeases is the
        // format and the approval flow, which the Mac service builds from too. RelockerLeasesUI is
        // the iPhone's key and screens. Only the Relocker iPhone app links it, and adds it to its
        // settings from outside: RelockerUI, the AutoFill extensions, the Mac app and Relocker OTP
        // use neither.
        .library(name: "RelockerLeases", targets: ["RelockerLeases"]),
        .library(name: "RelockerLeasesUI", targets: ["RelockerLeasesUI"])
    ],
    targets: [
        .target(name: "RelockerCore", resources: [
            .copy("Resources/public_suffix_list.dat"),
            .copy("Resources/known_shared_suffixes.txt")
        ]),
        .target(name: "RelockerApple", dependencies: ["RelockerCore"]),
        // SwiftUI screens and the AutoFill provider, shared by the iPhone and Mac targets in
        // project.yml. `swift build` type-checks the Mac side; the iOS side needs Xcode.
        .target(name: "RelockerUI", dependencies: ["RelockerApple"]),
        .target(name: "RelockerLeases", dependencies: ["RelockerCore"]),
        // The keys and the screens are iPhone only. What is left on the Mac is the model behind them,
        // for the checks.
        .target(name: "RelockerLeasesUI", dependencies: ["RelockerCore", "RelockerLeases"]),
        .target(name: "AuthenticatorCore", dependencies: ["RelockerCore"]),
        // The checks reach RelockerUI's app model too; on the Mac, `swift build` builds it.
        .target(name: "RelockerChecks", dependencies: ["RelockerCore", "RelockerApple", "RelockerUI", "AuthenticatorCore", "RelockerLeases", "RelockerLeasesUI"]),
        .executableTarget(name: "relocker-checks", dependencies: ["RelockerChecks"])
    ]
)
