//! Passive local-network inventory bindings (BLE, LAN neighbor tables, Wi-Fi adapters).

use crate::runtime_sync;
use pyo3::prelude::*;

#[pyclass(frozen)]
#[derive(Debug, Clone, serde::Serialize)]
pub struct BleDevicePy {
    #[pyo3(get)]
    pub address: String,
    #[pyo3(get)]
    pub name: Option<String>,
    #[pyo3(get)]
    pub rssi: Option<i32>,
}

impl BleDevicePy {
    pub(crate) fn from_engine(d: eggsec::wireless::BleDevice) -> Self {
        Self {
            address: d.address,
            name: d.name,
            rssi: d.rssi,
        }
    }
}

#[pyclass(frozen)]
#[derive(Debug, Clone, serde::Serialize)]
pub struct BleScanResultPy {
    #[pyo3(get)]
    pub platform: String,
    devices: Vec<BleDevicePy>,
    #[pyo3(get)]
    pub scan_duration_secs: u64,
}

impl BleScanResultPy {
    pub(crate) fn from_engine(r: eggsec::wireless::BleScanResult) -> Self {
        Self {
            platform: r.platform,
            devices: r
                .devices
                .into_iter()
                .map(BleDevicePy::from_engine)
                .collect(),
            scan_duration_secs: r.scan_duration_secs,
        }
    }
}

#[pymethods]
impl BleScanResultPy {
    #[getter]
    fn devices(&self) -> Vec<BleDevicePy> {
        self.devices.clone()
    }
}

#[pyclass(frozen)]
#[derive(Debug, Clone, serde::Serialize)]
pub struct LanDevicePy {
    #[pyo3(get)]
    pub ip_address: String,
    #[pyo3(get)]
    pub mac_address: Option<String>,
    #[pyo3(get)]
    pub device_kind: String,
    #[pyo3(get)]
    pub friendly_name: Option<String>,
}

impl LanDevicePy {
    pub(crate) fn from_engine(d: eggsec::wireless::LanDevice) -> Self {
        Self {
            ip_address: d.ip_address,
            mac_address: d.mac_address,
            device_kind: d.device_kind.as_str().to_string(),
            friendly_name: d.friendly_name,
        }
    }
}

#[pyclass(frozen)]
#[derive(Debug, Clone, serde::Serialize)]
pub struct LanDiscoverResultPy {
    #[pyo3(get)]
    pub source: String,
    devices: Vec<LanDevicePy>,
    #[pyo3(get)]
    pub duration_secs: u64,
}

impl LanDiscoverResultPy {
    pub(crate) fn from_engine(r: eggsec::wireless::LanDiscoverResult) -> Self {
        Self {
            source: r.source,
            devices: r
                .devices
                .into_iter()
                .map(LanDevicePy::from_engine)
                .collect(),
            duration_secs: r.duration_secs,
        }
    }
}

#[pymethods]
impl LanDiscoverResultPy {
    #[getter]
    fn devices(&self) -> Vec<LanDevicePy> {
        self.devices.clone()
    }
}

#[pyclass(frozen)]
#[derive(Debug, Clone, serde::Serialize)]
pub struct WirelessAdapterPy {
    #[pyo3(get)]
    pub name: String,
    #[pyo3(get)]
    pub mac_address: Option<String>,
    #[pyo3(get)]
    pub state: String,
}

impl WirelessAdapterPy {
    pub(crate) fn from_engine(a: eggsec::wireless::WirelessAdapter) -> Self {
        Self {
            name: a.name,
            mac_address: a.mac_address,
            state: a.state,
        }
    }
}

#[pyclass(frozen)]
#[derive(Debug, Clone, serde::Serialize)]
pub struct WirelessInventoryResultPy {
    #[pyo3(get)]
    pub platform: String,
    adapters: Vec<WirelessAdapterPy>,
}

impl WirelessInventoryResultPy {
    pub(crate) fn from_engine(r: eggsec::wireless::WirelessInventoryResult) -> Self {
        Self {
            platform: r.platform,
            adapters: r
                .adapters
                .into_iter()
                .map(WirelessAdapterPy::from_engine)
                .collect(),
        }
    }
}

#[pymethods]
impl WirelessInventoryResultPy {
    #[getter]
    fn adapters(&self) -> Vec<WirelessAdapterPy> {
        self.adapters.clone()
    }
}

/// Passive BLE device discovery.
#[pyfunction]
#[pyo3(signature = (duration_secs=10, dry_run=false))]
pub fn ble_scan(duration_secs: u64, dry_run: bool) -> PyResult<BleScanResultPy> {
    Python::attach(|py| {
        let result = runtime_sync::block_on(py, async move {
            eggsec::wireless::scan_ble_devices(eggsec::wireless::BleScanOptions {
                duration_secs,
                dry_run,
            })
            .await
        })
        .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(format!("BLE scan failed: {e}")))?;
        Ok(BleScanResultPy::from_engine(result))
    })
}

/// LAN neighbor / ARP table inventory.
#[pyfunction]
#[pyo3(signature = (interface=None, dry_run=false, enriched=false))]
pub fn lan_discover(
    interface: Option<String>,
    dry_run: bool,
    enriched: bool,
) -> PyResult<LanDiscoverResultPy> {
    use eggsec::wireless::LanDiscoverDepth;
    let depth = if enriched {
        LanDiscoverDepth::Enriched
    } else {
        LanDiscoverDepth::Quick
    };
    Python::attach(|py| {
        let result = runtime_sync::block_on(py, async move {
            eggsec::wireless::discover_lan_devices(eggsec::wireless::LanDiscoverOptions {
                interface,
                dry_run,
                depth,
            })
            .await
        })
        .map_err(|e| {
            pyo3::exceptions::PyRuntimeError::new_err(format!("LAN discovery failed: {e}"))
        })?;
        Ok(LanDiscoverResultPy::from_engine(result))
    })
}

/// List local Wi-Fi adapters (iw / networksetup).
#[pyfunction]
pub fn wireless_inventory() -> PyResult<WirelessInventoryResultPy> {
    Python::attach(|py| {
        let result = runtime_sync::block_on(py, async move {
            eggsec::wireless::collect_wireless_inventory().await
        })
        .map_err(|e| {
            pyo3::exceptions::PyRuntimeError::new_err(format!("Wireless inventory failed: {e}"))
        })?;
        Ok(WirelessInventoryResultPy::from_engine(result))
    })
}
