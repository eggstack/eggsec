#!/usr/bin/env bash
set -euo pipefail
BIN="${1:-./target/debug/eggsec}"
MEDIA="${2:-/cursor/stores/bc-3c7d62c7-99fb-4ef8-9787-9da30091445d/media}"
export EGGSEC_ALLOW_DEMO_FIXTURE=1
export EGGSEC_LAN_FIXTURE=1
mkdir -p "$MEDIA"
rm -f "$MEDIA"/local-lab-*.png

tui-test close 2>/dev/null || true
tui-test run --cols 120 --rows 40 -- "$BIN" >/dev/null
sleep 1

wireless_tab() {
  tui-test key press Control+p
  sleep 0.2
  tui-test submit wireless
  sleep 0.5
}

# --- LAN discover (enriched depth) ---
wireless_tab
tui-test key press m
sleep 0.2
tui-test key press e
sleep 0.2
tui-test key press Escape
tui-test key press Enter
sleep 0.3
tui-test key press Enter
sleep 2
tui-test screenshot "$MEDIA/local-lab-lan-enriched.png"

# --- Local lab: DHCP rogue ---
wireless_tab
tui-test key press m
sleep 0.2
tui-test key press m
sleep 0.2
tui-test key press Escape
tui-test key press Enter
sleep 0.3
tui-test key press Enter
sleep 2
tui-test screenshot "$MEDIA/local-lab-dhcp-rogue.png"

# --- Local lab: DNS trust ---
tui-test key press n
sleep 0.2
tui-test key press Escape
tui-test key press Enter
sleep 0.3
tui-test key press Enter
sleep 2
tui-test screenshot "$MEDIA/local-lab-dns-trust.png"

# --- Local lab: exposed services ---
tui-test key press n
sleep 0.2
tui-test key press Escape
tui-test key press Enter
sleep 0.3
tui-test key press Enter
sleep 2
tui-test screenshot "$MEDIA/local-lab-exposed-services.png"

tui-test close
ls -la "$MEDIA"/local-lab-*.png