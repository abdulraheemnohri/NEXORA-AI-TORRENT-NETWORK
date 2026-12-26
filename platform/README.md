# Native OS adapters

- Windows: Windows Service, named-pipe local API, DPAPI/CNG key storage, signed installer.
- Linux: systemd/OpenRC service, distro packages, seccomp/namespaces where available.
- macOS: launchd helper, Keychain, hardened runtime and notarization.
- Android: Kotlin/Compose, Rust JNI, foreground service, WorkManager, Android Keystore.
- iOS: SwiftUI and narrow Rust FFI; background transfers only through permitted APIs.
- BSD: portable core plus native service/sandbox adapters.
- Embedded: headless feature-reduced daemon with strict storage/connection quotas.

These are implementation targets; adapters are not yet present.
