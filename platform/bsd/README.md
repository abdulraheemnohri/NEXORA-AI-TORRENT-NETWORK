# BSD integration

The portable Rust CLI can be built on a supported FreeBSD host with `cargo build --release`. A starter rc.d wrapper is provided at `platform/bsd/nexora`.

The rc.d service binds to loopback by default. Review the config, trust store, file permissions and firewall policy before enabling it in `/etc/rc.conf`.

OpenBSD and NetBSD are experimental targets and have not been build-verified. Native sandboxing, package manifests and service-specific hardening still need platform testing.
