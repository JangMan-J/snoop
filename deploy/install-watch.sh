#!/usr/bin/env bash
# Install the socket-activated snoop watch service and the user-session
# environment that routes harness traffic to it. Idempotent.
# Requires: a release binary at ~/.local/bin/snoop (scripts/gate.sh).
set -euo pipefail
cd "$(dirname "$0")"

install -Dm644 systemd/snoop-watch.socket systemd/snoop-watch.service -t "${HOME}/.config/systemd/user/"

# Session-wide routing: proxy env for proxy-honoring clients, the hook
# preload for Node (which ignores HTTPS_PROXY), snoop's CA everywhere.
systemctl --user set-environment \
  "HTTPS_PROXY=http://127.0.0.1:9990" \
  "WSS_PROXY=http://127.0.0.1:9990" \
  "NO_PROXY=localhost,127.0.0.1,::1" \
  "SNOOP_PORT=9990" \
  "SNOOP_WATCH_FILE=${HOME}/.snoop/watch.json" \
  "NODE_OPTIONS=-r ${HOME}/.snoop/snoop-hook.cjs" \
  "NODE_EXTRA_CA_CERTS=${HOME}/.snoop/ca.crt" \
  "SSL_CERT_FILE=${HOME}/.snoop/ca-bundle.crt"

systemctl --user daemon-reload
systemctl --user enable --now snoop-watch.socket
echo "Installed. The daemon starts on first connection to 127.0.0.1:9990."
echo "Shells already open do not see the new environment; new sessions do."
echo "Choose endpoints with: snoop watch    Check state: snoop watch status"
