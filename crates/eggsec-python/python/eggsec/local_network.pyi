# Feature-gated: LAN/WLAN/BLE inventory (requires wireless)

from typing import Any

class BleDevicePy:
    address: str
    name: str | None
    rssi: int | None

class BleScanResultPy:
    platform: str
    devices: list[BleDevicePy]

class LanDevicePy:
    ip_address: str
    mac_address: str | None
    interface: str | None
    state: str
    hostname: str | None
    device_kind: str
    friendly_name: str | None

class LanDiscoverResultPy:
    source: str
    interface: str | None
    depth: str
    duration_secs: int
    devices: list[LanDevicePy]

class WirelessAdapterPy:
    name: str
    interface: str
    driver: str | None
    phy: str | None

class WirelessInventoryResultPy:
    adapters: list[WirelessAdapterPy]

def ble_scan(duration_secs: int | None = ..., dry_run: bool = ...) -> BleScanResultPy: ...
def lan_discover(
    interface: str | None = ...,
    dry_run: bool = ...,
    depth: str = ...,
) -> LanDiscoverResultPy: ...
def wireless_inventory() -> WirelessInventoryResultPy: ...

BleDevice = BleDevicePy
BleScanResult = BleScanResultPy
LanDevice = LanDevicePy
LanDiscoverResult = LanDiscoverResultPy
WirelessAdapter = WirelessAdapterPy
WirelessInventoryResult = WirelessInventoryResultPy