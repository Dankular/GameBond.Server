#!/bin/sh
# Run as root ON sw01. Installs the watchdog but does not start it until /etc/gb-recovery has a key, known_hosts
# and exits.json (see exits.example.json).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
install -d -m 0755 /usr/local/lib/gb-recovery /var/lib/gb-recovery
install -d -m 0700 /etc/gb-recovery
install -m 0644 "$here/watchdog.py" /usr/local/lib/gb-recovery/watchdog.py
install -m 0644 "$here/gb-exit-recovery.service" /etc/systemd/system/gb-exit-recovery.service
[ -f /etc/gb-recovery/exits.json ] || install -m 0600 "$here/exits.example.json" /etc/gb-recovery/exits.json
systemctl daemon-reload
if [ -f /etc/gb-recovery/id_ed25519 ] && [ -f /etc/gb-recovery/known_hosts ]; then
  systemctl enable --now gb-exit-recovery.service
  echo "gb-exit-recovery started"
else
  echo "installed; add /etc/gb-recovery/id_ed25519 (+ .pub on each exit's authorized_keys) and known_hosts, then: systemctl enable --now gb-exit-recovery"
fi
