// swift-tools-version:5.9
import PackageDescription

// The Mac service from docs/ssh-and-agent-credentials.md. ServiceKit holds the parts the service keeps:
// the SSH wire format, the SSH agent protocol, Secure Enclave keys and peer identification. The
// `relocker` tool is assembled into Relocker.app by scripts/assemble.sh, because a bare binary
// can't carry the provisioning profile that the keychain rules need.
//
// Status is in README.md, and in that document's section "Not built yet".
let package = Package(
    name: "RelockerService",
    // macOS 26 is the first whose Secure Enclave makes the post-quantum keys the service uses
    // for its unlock key (ML-KEM-1024) and its approval keys (ML-DSA-87).
    platforms: [.macOS("26.0")],
    products: [
        .executable(name: "relocker", targets: ["relocker"])
    ],
    dependencies: [
        // RelockerCore is the crypto core shared with the Apple apps. RelockerLeases is the lease
        // request and approval format the iPhone signs.
        .package(path: "../apple/RelockerKit")
    ],
    targets: [
        .target(name: "ServiceKit", dependencies: [
            .product(name: "RelockerCore", package: "RelockerKit"), .product(name: "RelockerLeases", package: "RelockerKit")
        ]),
        // The `relocker` command's code. A library, so that the harness below can be one program
        // with the demo service it checks.
        .target(name: "RelockerCommands", dependencies: ["ServiceKit"]),
        .executableTarget(name: "relocker", dependencies: ["RelockerCommands"]),
        // Developer spike. Never bundled into Relocker.app.
        .executableTarget(name: "relocker-spike", dependencies: ["ServiceKit"]),
        // scripts/check-service.sh's demo service and commands in one program. Never bundled.
        .executableTarget(name: "relocker-harness", dependencies: ["RelockerCommands", "ServiceKit"]),
        // A check that links the service to a real Relocker server. It is never put in Relocker.app.
        .executableTarget(name: "relocker-link-check", dependencies: [
            "ServiceKit", .product(name: "RelockerCore", package: "RelockerKit"), .product(name: "RelockerLeases", package: "RelockerKit")
        ]),
        .testTarget(name: "ServiceKitTests", dependencies: ["ServiceKit", "RelockerCommands"])
    ]
)
