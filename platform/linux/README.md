# Linux integration

Build with `cargo build --release`. Install the resulting binary with `sudo install -m 0755 target/release/nexora /usr/bin/nexora`, then run `sudo sh platform/linux/install-user.sh` to create the service account, directories and systemd unit.

Review `/etc/nexora/nexora.toml`; networking is disabled by default. Explicitly set `network.enabled=true`, approve intended peers and configure firewall access before manually enabling the service:

```sh
sudo systemctl enable --now nexora
```

The unit applies systemd filesystem, privilege and resource restrictions. Actual sandboxing of downloaded agent code is not implemented; remote agent execution remains disabled.
