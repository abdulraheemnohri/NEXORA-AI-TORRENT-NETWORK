# OS support status

| OS | Current implementation | Remaining work |
|---|---|---|
| Windows 10/11 x64 | Rust CLI/core, PowerShell build and node runner | Windows Service, DPAPI/CNG key storage, GUI, installer and signing |
| Linux x64/ARM64 | Rust CLI/core, systemd unit and install helper | OpenRC package, GUI, package signing and platform testing |
| macOS Intel/Apple Silicon | Rust CLI/core, launchd template and build script | Keychain, signed/notarized app and GUI |
| Android | Rust shared-library cross-build script and C ABI | JNI, Kotlin/Compose app, foreground service, Keystore, APK |
| iOS/iPadOS | Rust static-library cross-build script and C ABI | SwiftUI app, FFI wrapper, background transfers, IPA |
| FreeBSD | Portable CLI/core and rc.d wrapper | Package, sandbox policy and host verification |
| OpenBSD/NetBSD | Portable Rust target only | Build validation and native service/sandbox adapters |
| Embedded Linux | Cross-build script and constrained systemd template | Device-specific toolchains, watchdog and hardware testing |

A platform is supported only after target builds, lifecycle, permissions, packaging, and network tests pass. OS background restrictions must be respected. A build script or service template is not equivalent to a completed native application.
