#!/bin/sh
# Public-repo deploy: seed pool lives encrypted in state.enc (updated by
# auto-loop Actions). Runtime fetches + decrypts it every 120s, so the
# platform must NOT auto-redeploy on every state.enc commit.
# Required env: SEED_AES_KEY (base64), CORE_UUID. Optional: PORT.
set -u
: "${SEED_AES_KEY:?SEED_AES_KEY env required}"
: "${CORE_UUID:?CORE_UUID env required}"
PORT="${PORT:-8080}"
STATE_URL="https://raw.githubusercontent.com/dpc8897/node-dial-check/main/state.enc"
mkdir -p /tmp/lists
sed "s/__CORE_UUID__/$CORE_UUID/" /app/deploy/core.yaml.tmpl > /tmp/core.yaml
sed "s/__PORT__/$PORT/" /app/deploy/edge.conf.tmpl > /tmp/edge.conf

fetch_seed() {
  if curl -fsSL --max-time 30 "$STATE_URL?ts=$(date +%s)" -o /tmp/state.enc.new \
     && python3 /app/deploy/decrypt_state.py /tmp/state.enc.new /tmp/lists/jp.yaml; then
    return 0
  fi
  return 1
}

start_core() {
  GOMEMLIMIT=280MiB /usr/local/bin/core -d /tmp -f /tmp/core.yaml &
  echo $! > /tmp/core.pid
}

# Initial seed: fresh fetch, fallback to bundled state.enc
if ! fetch_seed; then
  echo "fetch failed, using bundled state.enc"
  python3 /app/deploy/decrypt_state.py /app/state.enc /tmp/lists/jp.yaml || exit 1
fi
start_core

# Refresh loop: replace seed + restart core only when pool changed
(
  last=$(md5sum /tmp/lists/jp.yaml | cut -d' ' -f1)
  while true; do
    sleep 120
    cp /tmp/lists/jp.yaml /tmp/jp.prev
    if fetch_seed; then
      now=$(md5sum /tmp/lists/jp.yaml | cut -d' ' -f1)
      if [ "$now" != "$last" ]; then
        echo "seed changed, restarting core"
        kill "$(cat /tmp/core.pid)" 2>/dev/null
        sleep 1
        start_core
        last=$now
      fi
    else
      cp /tmp/jp.prev /tmp/lists/jp.yaml
      echo "seed refresh failed, keeping previous pool"
    fi
  done
) &

exec env GOMEMLIMIT=64MiB /usr/local/bin/edge run --config /tmp/edge.conf --adapter caddyfile
