# OS support targets

| OS | Planned integration | Status |
|---|---|---|
| Windows 10/11 x64/ARM64 | Rust core, CLI, Windows Service, desktop | Not verified |
| Linux x64/ARM64 | CLI, daemon, systemd/OpenRC packages | Not verified |
| macOS Intel/Apple Silicon | CLI, launchd helper, signed app | Not verified |
| Android | Kotlin/Compose, Rust JNI, foreground service | Not implemented |
| iOS/iPadOS | SwiftUI, Rust FFI, permitted background transfers | Not implemented |
| ChromeOS | Android/Linux package | Planned |
| FreeBSD | portable daemon/CLI | Planned |
| OpenBSD/NetBSD | portable subset | Experimental target |
| Embedded Linux/OpenWrt | headless reduced build | Experimental target |

A platform is supported only after target builds, lifecycle, permissions, packaging, and network tests pass. OS background restrictions must be respected.
