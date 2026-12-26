# Platform integration status

The Rust core builds as an executable and as `rlib`, `cdylib`, and `staticlib`. The C ABI is declared in `include/nexora.h`.

| Platform | Current files | Status |
|---|---|---|
| Windows | PowerShell build and node runner | CLI runner; native Windows Service host and GUI pending |
| Linux | systemd unit and install helper | Headless node service template |
| macOS | launchd plist and native build script | User-agent template; signed/notarized app pending |
| Android | cargo-ndk build script | Rust shared library only; JNI, Kotlin UI and APK pending |
| iOS | Rust static-library build script | Rust library only; Swift UI and app packaging pending |
| BSD | rc.d service wrapper | Headless service template |
| Embedded Linux | constrained systemd unit and cross-build script | Minimal daemon profile |

All network listeners remain disabled by default in configuration. Service templates do not enable themselves automatically. Review bind addresses, firewall rules, trust approvals, filesystem paths and resource limits before deployment.

These are platform build/service adapters, not completed native desktop or mobile applications.
