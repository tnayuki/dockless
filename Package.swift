// swift-tools-version:6.0
// dockless: the engine (libdockless, CDockless) in C; for apps, the engine as a process of its own and
// images as layers (DocklessKit); the Docker Engine API server, its containers' monitors, pulls and
// builds (DklCore) in Swift, behind a thin dockless.
import PackageDescription

let package = Package(
    name: "dockless",
    platforms: [.macOS("26.0")],
    products: [
        .executable(name: "dockless", targets: ["dockless"]),
        // an app's containers (Sources/DocklessKit): its executable the engine too, or dockless beside it
        .library(name: "DocklessKit", targets: ["DocklessKit"]),
    ],
    dependencies: [
        .package(url: "https://github.com/apple/swift-nio.git", from: "2.85.0"),
        .package(url: "https://github.com/apple/swift-nio-http2.git", from: "1.38.0"),
        .package(url: "https://github.com/apple/swift-protobuf.git", from: "1.30.0"),
    ],
    targets: [
        // Darwin/arm64 FEXCore and the engine bridge. Only CDockless uses the C interface in vm/fex_host.h.
        .target(
            name: "FEXCore", exclude: ["README.md"], publicHeadersPath: "host",
            cSettings: [
                .headerSearchPath("."), .headerSearchPath("../CDockless/vm"),
                .headerSearchPath("vendor/Generated"),
                .headerSearchPath("vendor/FEXCore/Source"),
                .headerSearchPath("vendor/FEXCore/include"),
                .headerSearchPath("vendor/FEXHeaderUtils"),
                .headerSearchPath("vendor/CodeEmitter"),
                .headerSearchPath("vendor/External/fmt/include"),
                .headerSearchPath("vendor/External/xxhash"),
                .headerSearchPath("vendor/External/unordered_dense/include"),
                .headerSearchPath("vendor/External/cephes/include"),
                .headerSearchPath("vendor/External/SoftFloat-3e/include"),
                .headerSearchPath("vendor/External/SoftFloat-3e/include/SoftFloat-3e"),
                .define("NDEBUG"), .define("ARCHITECTURE_arm64"), .define("FEX_DISABLE_TELEMETRY"),
                .define("FEXCORE_PRESERVE_ALL_ATTR", to: "__attribute__((preserve_all))"),
                .define("INLINE", to: "static inline"), .define("INLINE_LEVEL", to: "4"),
                .define("SOFTFLOAT_BUILTIN_CLZ"), .define("SOFTFLOAT_FAST_INT64"),
                .define("SOFTFLOAT_FAST_DIV32TO16"), .define("SOFTFLOAT_FAST_DIV64TO32"),
            ]),
        // Zstandard's decompressor, vendored as released (Sources/CZstd/README.md): zstd image layers
        .target(
            name: "CZstd", exclude: ["LICENSE", "README.md"], publicHeadersPath: "include",
            cSettings: [.define("ZSTD_DISABLE_ASM", to: "1"), .define("ZSTD_LEGACY_SUPPORT", to: "0"), .define("DEBUGLEVEL", to: "0")]),
        .target(
            name: "CDockless", dependencies: ["CZstd", "FEXCore"], publicHeadersPath: "include",
            linkerSettings: [
                .linkedFramework("AudioToolbox"), .linkedFramework("AVFoundation"),
                .linkedFramework("Hypervisor"), .linkedFramework("CoreServices"), .linkedLibrary("z"), .linkedLibrary("sqlite3"),
                .linkedLibrary("bz2"), .linkedLibrary("compression"), .linkedLibrary("c++"),
            ]),
        // the engine spawned, a container started, signalled and waited for; images as layers
        .target(name: "DocklessKit", dependencies: ["CDockless"]),
        // the server (API/), the image store, pulls and builds
        .target(
            name: "DklCore",
            dependencies: [
                "CDockless", "DocklessKit",
                .product(name: "NIOCore", package: "swift-nio"),
                .product(name: "NIOPosix", package: "swift-nio"),
                .product(name: "NIOHTTP2", package: "swift-nio-http2"),
                .product(name: "NIOHPACK", package: "swift-nio-http2"),
                .product(name: "SwiftProtobuf", package: "swift-protobuf"),
            ]),
        .executableTarget(name: "dockless", dependencies: ["CDockless", "DklCore"]),
        .testTarget(name: "DklCoreTests", dependencies: ["DklCore", "CDockless", "DocklessKit"]),
        .testTarget(name: "DocklessKitTests", dependencies: ["DocklessKit"]),
        // the engine without a VM (include/dockless_testing.h): system calls, paths, conversions, memory
        .testTarget(name: "CDocklessTests", dependencies: ["CDockless"]),
        // dockless itself, on Linux programs: needs bin/dockless (make) and zig; make integration
        .testTarget(name: "IntegrationTests", dependencies: ["CDockless", "DocklessKit"], exclude: ["Guest"]),
    ],
    cLanguageStandard: .gnu11,
    cxxLanguageStandard: .gnucxx20
)
