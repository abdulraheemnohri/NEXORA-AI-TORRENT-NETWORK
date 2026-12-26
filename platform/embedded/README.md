# Embedded Linux profile

Use `scripts/build-embedded.sh` with an installed Rust target triple:

```sh
NEXORA_TARGET=aarch64-unknown-linux-gnu bash scripts/build-embedded.sh
```

The resource-limited systemd template is `platform/embedded/nexora-node.service`. It binds to loopback by default and has a 256 MiB memory limit and 32-task limit. Tune storage, memory, connection count and network access for the actual device.

The profile is headless. No remote agent execution or automatic model execution is enabled.
