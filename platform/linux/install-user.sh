#!/usr/bin/env sh
set -eu
if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root: sudo sh platform/linux/install-user.sh" >&2
  exit 1
fi
if ! id nexora >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/nexora --create-home --shell /usr/sbin/nologin nexora
fi
install -d -o nexora -g nexora -m 0700 /var/lib/nexora /var/lib/nexora/identity /var/lib/nexora/data /var/lib/nexora/data/store
install -d -o root -g root -m 0755 /etc/nexora
if [ ! -f /etc/nexora/nexora.toml ]; then
  install -m 0640 config/nexora.example.toml /etc/nexora/nexora.toml
  chown root:nexora /etc/nexora/nexora.toml
  echo "Review /etc/nexora/nexora.toml and explicitly set network.enabled=true before starting."
fi
chown root:nexora /etc/nexora/nexora.toml
chmod 0640 /etc/nexora/nexora.toml
install -m 0644 platform/linux/nexora.service /etc/systemd/system/nexora.service
echo "Installed service unit. Enable manually after configuration review: systemctl enable --now nexora"
