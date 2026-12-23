#!/usr/bin/env bash
set -euo pipefail
BIN="${1:-./target/debug/eggsec}"
MEDIA="${2:-/cursor/stores/bc-3c7d62c7-99fb-4ef8-9787-9da30091445d/media}"
export EGGSEC_ALLOW_DEMO_FIXTURE=1
export EGGSEC_BLE_FIXTURE=1
mkdir -p "$MEDIA"
rm -f "$MEDIA"/packet-scan-01-packet-tab.png "$MEDIA"/packet-scan-02-interfaces.png \
      "$MEDIA"/packet-scan-03-wireless-lan.png

tui-test close 2>/dev/null || true
tui-test run --cols 120 --rows 40 -- "$BIN" >/dev/null
sleep 1

# --- Packet list + decode ---
tui-test key press Control+p
sleep 0.2
tui-test submit packet
sleep 0.5
tui-test key press Tab
tui-test submit fixture
tui-test key press Tab
tui-test write 3
tui-test key press Escape
tui-test key press Enter
sleep 0.3
tui-test key press Enter
sleep 2
tui-test screenshot "$MEDIA/packet-scan-01-capture-list-decode.png"

# --- Wi-Fi signal summary ---
tui-test key press Control+p
sleep 0.2
tui-test submit wireless
sleep 0.5
tui-test key press Tab Tab
tui-test submit fixture
tui-test key press Escape
tui-test key press Enter
sleep 0.3
tui-test key press Enter
sleep 2
tui-test screenshot "$MEDIA/packet-scan-02-wifi-signal-summary.png"

# --- BLE signal summary ---
tui-test key press Control+p
sleep 0.2
tui-test submit ble
sleep 0.5
tui-test key press Escape
tui-test key press Enter
sleep 0.3
tui-test key press Enter
sleep 2
tui-test screenshot "$MEDIA/packet-scan-03-ble-signal-summary.png"

# --- Device probe port map ---
tui-test key press Control+p
sleep 0.2
tui-test submit ports
sleep 0.5
tui-test key press i
tui-test write fixture
tui-test key press Escape
tui-test key press Enter
sleep 0.3
tui-test key press Enter
sleep 0.3
tui-test key press Enter
sleep 2
tui-test screenshot "$MEDIA/packet-scan-04-device-probe-ports.png"

tui-test close
ls -la "$MEDIA"/packet-scan-0*.png