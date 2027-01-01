// swift-tools-version: 6.0
// kagami-scope: exempt
import PackageDescription

let package = Package(
    name: "shi-secrets",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "ShiSecretsKit", targets: ["ShiSecretsKit"]),
        .library(name: "ShiSecretsDrivers", targets: ["ShiSecretsDrivers"]),
        .library(name: "ShiSecretsClient", targets: ["ShiSecretsClient"]),
        .library(name: "ShiSecretsCLI", targets: ["ShiSecretsCLI"]),
        .library(name: "ShiSecrets", targets: ["ShiSecrets"]),
        .executable(name: "shi-secrets", targets: ["ShiSecretsExec"]),
        .executable(name: "shi-secrets-brokerd", targets: ["ShiSecretsBrokerd"]),
        .executable(name: "shi-admin-key-ceremony", targets: ["AdminKeyCeremony"]),
        .executable(name: "hanko", targets: ["HankoCLI"]),
        .executable(name: "hanko-mcp", targets: ["HankoMCP"]),
        .executable(name: "hankod", targets: ["HankoDaemonExec"]),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-crypto.git", from: "4.5.2"),
        .package(url: "https://github.com/FJ-Studios/shikki-plugin-api.git", from: "0.28.0"),
        // TEST-ONLY: HTTP server for FakeVaultwardenServer in ShiSecretsE2ETests.
        // Never linked into the broker binary or any library product.
        .package(url: "https://github.com/vapor/vapor.git", from: "4.99.0"),
        .package(url: "https://github.com/shikki-io/ShellKit.git", from: "0.21.0"),
        .package(url: "https://github.com/obyw-one/CoreKit.git", from: "0.27.0"),
        .package(url: "https://github.com/obyw-one/SwiftMCP.git", from: "0.20.0"),
        .package(url: "https://github.com/apple/swift-log.git", from: "1.5.0"),
    ],
    targets: [
        // MARK: - Core library
        .target(
            name: "ShiSecretsKit",
            dependencies: [
                .product(name: "CoreKit", package: "CoreKit"),
                .product(name: "CoreKitSecurity", package: "CoreKit"),
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "ShellKit", package: "ShellKit"),
            ],
            exclude: [
                "WIRE_FORMAT.md",
            ],
            resources: [
                .copy("Migrations"),
            ]
        ),
        .target(
            name: "ShiSecretsDrivers",
            dependencies: [
                "ShiSecretsKit",
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "CryptoExtras", package: "swift-crypto"),
            ]
        ),
        .target(
            name: "ShiSecretsClient",
            dependencies: [
                "ShiSecretsKit",
                .product(name: "CoreKit", package: "CoreKit"),
            ]
        ),
        // MARK: - Legacy CLI surface (phases 1-5)
        .target(
            name: "ShiSecretsCLI",
            dependencies: [
                "ShiSecretsKit",
                "ShiSecretsClient",
            ]
        ),
        // MARK: - W3+W4 plugin CLI surface (9 new verbs + PluginCLISurface conformance)
        .target(
            name: "ShiSecrets",
            dependencies: [
                "ShiSecretsKit",
                "ShiSecretsClient",
                .product(name: "ShikkiPluginAPI", package: "shikki-plugin-api"),
                .product(name: "CoreKit", package: "CoreKit"),
                .product(name: "ShellKit", package: "ShellKit"),
            ]
        ),
        // MARK: - shi-hanko shell: CLI, MCP server, daemon name
        .executableTarget(name: "HankoCLI", dependencies: ["ShiSecrets"]),
        .target(
            name: "HankoMCPKit",
            dependencies: [
                "ShiSecretsClient",
                "ShiSecretsKit",
                .product(name: "SwiftMCPCore", package: "SwiftMCP"),
                .product(name: "SwiftMCPServer", package: "SwiftMCP"),
                .product(name: "CoreKit", package: "CoreKit"),
            ]
        ),
        .executableTarget(
            name: "HankoMCP",
            dependencies: [
                "HankoMCPKit",
                "ShiSecretsClient",
                "ShiSecretsKit",
                .product(name: "Logging", package: "swift-log"),
            ]
        ),
        .executableTarget(name: "HankoDaemonExec", dependencies: ["ShiSecretsClient"]),
        // MARK: - Daemon
        .executableTarget(
            name: "ShiSecretsBrokerd",
            dependencies: [
                "ShiSecretsKit",
                "ShiSecretsDrivers",
                .product(name: "CoreKit", package: "CoreKit"),
                .product(name: "Crypto", package: "swift-crypto"),
            ],
            exclude: [
                "ShiSecretsBrokerd.entitlements",
                "Info.plist",
            ],
            linkerSettings: [
                .unsafeFlags([
                    "-Xlinker", "-sectcreate",
                    "-Xlinker", "__TEXT",
                    "-Xlinker", "__info_plist",
                    "-Xlinker", "Sources/ShiSecretsBrokerd/Info.plist",
                ])
            ]
        ),
        // MARK: - Admin ceremony
        .executableTarget(
            name: "AdminKeyCeremony",
            dependencies: [
                .product(name: "Crypto", package: "swift-crypto"),
            ],
            exclude: ["AdminKeyCeremony.entitlements"]
        ),
        .executableTarget(
            name: "ShiSecretsExec",
            dependencies: ["ShiSecrets"]
        ),
        // MARK: - Tests
        .testTarget(
            name: "AdminKeyCeremonyTests",
            dependencies: [.product(name: "CoreKitTestSupport", package: "CoreKit")]
        ),
        .testTarget(
            name: "ShiSecretsKitTests",
            dependencies: [
                "ShiSecretsKit",
                .product(name: "CoreKit", package: "CoreKit"),
                .product(name: "CoreKitSecurity", package: "CoreKit"),
                .product(name: "CoreKitTestSupport", package: "CoreKit"),
            ]
        ),
        .testTarget(
            name: "ShiSecretsTests",
            dependencies: [
                "ShiSecrets",
                .product(name: "ShikkiPluginAPI", package: "shikki-plugin-api"),
                .product(name: "CoreKit", package: "CoreKit"),
                .product(name: "CoreKitTestSupport", package: "CoreKit"),
            ]
        ),
        .testTarget(
            name: "ShiSecretsDriversTests",
            dependencies: [
                "ShiSecretsDrivers", "ShiSecretsKit",
                .product(name: "CryptoExtras", package: "swift-crypto"),
            ]
        ),
        .testTarget(
            name: "ShiSecretsBrokerdTests",
            dependencies: [
                .product(name: "CoreKitTestSupport", package: "CoreKit"),
                .product(name: "CoreKit", package: "CoreKit"),
                "ShiSecretsBrokerd",
                "ShiSecretsKit",
                "ShiSecretsDrivers",
                "ShiSecretsClient",
                .product(name: "Crypto", package: "swift-crypto"),
                // Bug 3 fix tests: SecretsBrokerdCommand lives in ShiSecrets.
                "ShiSecrets",
                .product(name: "CoreKitTestSupport", package: "CoreKit"),
            ]
        ),
        .testTarget(
            name: "ShiSecretsClientTests",
            dependencies: [
                "HankoMCPKit",
                "ShiSecrets",
                "ShiSecretsClient",
                "ShiSecretsKit",
                .product(name: "CoreKit", package: "CoreKit"),
            ]
        ),
        .testTarget(
            name: "ShiSecretsCLITests",
            dependencies: [
                "ShiSecretsCLI",
                "ShiSecretsClient",
                "ShiSecretsKit",
                .product(name: "CoreKitTestSupport", package: "CoreKit"),
            ]
        ),
        .testTarget(
            name: "ShiSecretsIntegrationTests",
            dependencies: [
                .product(name: "CoreKitTestSupport", package: "CoreKit"),
                .product(name: "CoreKit", package: "CoreKit"),
                "ShiSecretsBrokerd",
                "ShiSecretsCLI",
                "ShiSecretsDrivers",
                "ShiSecretsKit",
            ]
        ),
        .testTarget(
            name: "ShiSecretsE2ETests",
            dependencies: [
                "HankoDaemonExec",
                "ShiSecrets",
                "ShiSecretsBrokerd",
                "ShiSecretsCLI",
                "ShiSecretsClient",
                "ShiSecretsDrivers",
                "ShiSecretsKit",
                .product(name: "ShellKit", package: "ShellKit"),
                .product(name: "CoreKitTestSupport", package: "CoreKit"),
                // Vapor: powers FakeVaultwardenServer — test-only, loopback TCP.
                .product(name: "Vapor", package: "vapor"),
            ]
        ),
    ]
)
