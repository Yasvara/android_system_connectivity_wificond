// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Full `libbinder_rs` Binder daemon implementing `wificond`'s AIDL interfaces:
//! - `android.net.wifi.nl80211.IWificond` (registered as `"wifinl80211"`)
//! - `android.net.wifi.nl80211.IClientInterface`
//! - `android.net.wifi.nl80211.IApInterface`
//! - `android.net.wifi.nl80211.IWifiScannerImpl`
//! - Oneway callback proxies: `IInterfaceEventCallback`, `IWificondEventCallback`,
//!   `IApInterfaceEventCallback`, `IScanEvent`, `IPnoScanEvent`, `ISendMgmtFrameEvent`.

use std::collections::{BTreeSet, HashMap};
use std::ffi::CStr;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use binder::binder_impl::{
    AssociateClass, Binder, BorrowedParcel, IBinderInternal, InterfaceClass, Remotable,
    TransactionCode, FIRST_CALL_TRANSACTION, FLAG_ONEWAY,
};
use binder::{Interface, SpIBinder, Status, StatusCode};

use crate::netlink_mgr::{
    set_interface_up_state, BandInfo, DriverCapabilities, InterfaceInfo, NetlinkManager,
    Nl80211Event, ScanCapabilities, SchedScanIntervalSetting, SchedScanPlan, SchedScanReqFlags,
    WiphyFeatures,
};
use crate::nl80211_consts::*;
use crate::parcelables::{
    DeviceWiphyCapabilities, NativeScanResult, NativeWifiClient, PnoSettings, SingleScanSettings,
};
use crate::simd_neon::{neon_contains_i32, neon_slice_eq};

pub const SERVICE_NAME: &str = "wifinl80211";
const MAX_EVENT_CALLBACKS: usize = 64;
const MAX_MGMT_FRAME_LEN: usize = 4096;

const DESC_WIFICOND: &str = "android.net.wifi.nl80211.IWificond";
const DESC_CLIENT_IFACE: &str = "android.net.wifi.nl80211.IClientInterface";
const DESC_AP_IFACE: &str = "android.net.wifi.nl80211.IApInterface";
const DESC_SCANNER: &str = "android.net.wifi.nl80211.IWifiScannerImpl";
const DESC_IFACE_EVENT_CB: &str = "android.net.wifi.nl80211.IInterfaceEventCallback";
const DESC_WIFICOND_EVENT_CB: &str = "android.net.wifi.nl80211.IWificondEventCallback";
const DESC_AP_EVENT_CB: &str = "android.net.wifi.nl80211.IApInterfaceEventCallback";
const DESC_SCAN_EVENT: &str = "android.net.wifi.nl80211.IScanEvent";
const DESC_PNO_SCAN_EVENT: &str = "android.net.wifi.nl80211.IPnoScanEvent";
const DESC_SEND_MGMT_EVENT: &str = "android.net.wifi.nl80211.ISendMgmtFrameEvent";

// IWificond transaction codes (exact AIDL declaration order)
const TX_WC_CREATE_AP_IFACE: TransactionCode = FIRST_CALL_TRANSACTION;
const TX_WC_CREATE_CLIENT_IFACE: TransactionCode = FIRST_CALL_TRANSACTION + 1;
const TX_WC_TEARDOWN_AP_IFACE: TransactionCode = FIRST_CALL_TRANSACTION + 2;
const TX_WC_TEARDOWN_CLIENT_IFACE: TransactionCode = FIRST_CALL_TRANSACTION + 3;
const TX_WC_TEARDOWN_INTERFACES: TransactionCode = FIRST_CALL_TRANSACTION + 4;
const TX_WC_GET_CLIENT_IFACES: TransactionCode = FIRST_CALL_TRANSACTION + 5;
const TX_WC_GET_AP_IFACES: TransactionCode = FIRST_CALL_TRANSACTION + 6;
const TX_WC_GET_2G_CHANNELS: TransactionCode = FIRST_CALL_TRANSACTION + 7;
const TX_WC_GET_5G_NON_DFS_CHANNELS: TransactionCode = FIRST_CALL_TRANSACTION + 8;
const TX_WC_GET_DFS_CHANNELS: TransactionCode = FIRST_CALL_TRANSACTION + 9;
const TX_WC_GET_6G_CHANNELS: TransactionCode = FIRST_CALL_TRANSACTION + 10;
const TX_WC_GET_60G_CHANNELS: TransactionCode = FIRST_CALL_TRANSACTION + 11;
const TX_WC_REGISTER_CB: TransactionCode = FIRST_CALL_TRANSACTION + 12;
const TX_WC_UNREGISTER_CB: TransactionCode = FIRST_CALL_TRANSACTION + 13;
const TX_WC_REGISTER_WIFICOND_CB: TransactionCode = FIRST_CALL_TRANSACTION + 14;
const TX_WC_UNREGISTER_WIFICOND_CB: TransactionCode = FIRST_CALL_TRANSACTION + 15;
const TX_WC_GET_DEVICE_WIPHY_CAPS: TransactionCode = FIRST_CALL_TRANSACTION + 16;
const TX_WC_NOTIFY_COUNTRY_CODE_CHANGED: TransactionCode = FIRST_CALL_TRANSACTION + 17;

// IClientInterface transaction codes
const TX_CLI_GET_PACKET_COUNTERS: TransactionCode = FIRST_CALL_TRANSACTION;
const TX_CLI_SIGNAL_POLL: TransactionCode = FIRST_CALL_TRANSACTION + 1;
const TX_CLI_GET_MAC_ADDRESS: TransactionCode = FIRST_CALL_TRANSACTION + 2;
const TX_CLI_GET_IFACE_NAME: TransactionCode = FIRST_CALL_TRANSACTION + 3;
const TX_CLI_GET_SCANNER: TransactionCode = FIRST_CALL_TRANSACTION + 4;
const TX_CLI_SEND_MGMT_FRAME: TransactionCode = FIRST_CALL_TRANSACTION + 5;

// IApInterface transaction codes
const TX_AP_REGISTER_CB: TransactionCode = FIRST_CALL_TRANSACTION;
const TX_AP_GET_IFACE_NAME: TransactionCode = FIRST_CALL_TRANSACTION + 1;

// IWifiScannerImpl transaction codes
const TX_SCAN_GET_RESULTS: TransactionCode = FIRST_CALL_TRANSACTION;
const TX_SCAN_GET_PNO_RESULTS: TransactionCode = FIRST_CALL_TRANSACTION + 1;
const TX_SCAN_GET_MAX_SSIDS: TransactionCode = FIRST_CALL_TRANSACTION + 2;
const TX_SCAN_LEGACY_SCAN: TransactionCode = FIRST_CALL_TRANSACTION + 3;
const TX_SCAN_REQUEST: TransactionCode = FIRST_CALL_TRANSACTION + 4;
const TX_SCAN_SUBSCRIBE: TransactionCode = FIRST_CALL_TRANSACTION + 5;
const TX_SCAN_UNSUBSCRIBE: TransactionCode = FIRST_CALL_TRANSACTION + 6;
const TX_SCAN_SUBSCRIBE_PNO: TransactionCode = FIRST_CALL_TRANSACTION + 7;
const TX_SCAN_UNSUBSCRIBE_PNO: TransactionCode = FIRST_CALL_TRANSACTION + 8;
const TX_SCAN_START_PNO: TransactionCode = FIRST_CALL_TRANSACTION + 9;
const TX_SCAN_STOP_PNO: TransactionCode = FIRST_CALL_TRANSACTION + 10;
const TX_SCAN_ABORT: TransactionCode = FIRST_CALL_TRANSACTION + 11;

// Callback transaction codes
const TX_CB_ON_CLIENT_READY: TransactionCode = FIRST_CALL_TRANSACTION;
const TX_CB_ON_AP_READY: TransactionCode = FIRST_CALL_TRANSACTION + 1;
const TX_CB_ON_CLIENT_TORNDOWN: TransactionCode = FIRST_CALL_TRANSACTION + 2;
const TX_CB_ON_AP_TORNDOWN: TransactionCode = FIRST_CALL_TRANSACTION + 3;

const TX_CB_ON_REG_DOMAIN_CHANGED: TransactionCode = FIRST_CALL_TRANSACTION;

const TX_CB_AP_CLIENTS_CHANGED: TransactionCode = FIRST_CALL_TRANSACTION;
const TX_CB_AP_CHANNEL_SWITCHED: TransactionCode = FIRST_CALL_TRANSACTION + 1;

const TX_CB_SCAN_RESULT_READY: TransactionCode = FIRST_CALL_TRANSACTION;
const TX_CB_SCAN_REQUEST_FAILED: TransactionCode = FIRST_CALL_TRANSACTION + 2;

const TX_CB_PNO_NETWORK_FOUND: TransactionCode = FIRST_CALL_TRANSACTION;
const TX_CB_PNO_SCAN_FAILED: TransactionCode = FIRST_CALL_TRANSACTION + 1;

const TX_CB_MGMT_ON_ACK: TransactionCode = FIRST_CALL_TRANSACTION;
const TX_CB_MGMT_ON_FAILURE: TransactionCode = FIRST_CALL_TRANSACTION + 1;

const PNO_PERCENT_NETWORKS_WITH_FREQ: usize = 30;
const PNO_DEFAULT_FREQS_2G: &[i32] = &[
    2412, 2417, 2422, 2427, 2432, 2437, 2447, 2452, 2457, 2462,
];
const PNO_DEFAULT_FREQS_5G: &[i32] = &[5180, 5200, 5220, 5240, 5745, 5765, 5785, 5805];

// -----------------------------------------------------------------------------
// Proxy-only InterfaceClass stubs for associating remote callback SpIBinders
// -----------------------------------------------------------------------------

macro_rules! define_callback_class {
    ($struct_name:ident, $fn_name:ident, $desc:expr) => {
        struct $struct_name;
        impl Interface for $struct_name {}
        impl Remotable for $struct_name {
            fn get_descriptor() -> &'static str {
                $desc
            }
            fn on_transact(
                &self,
                _code: TransactionCode,
                _data: &BorrowedParcel<'_>,
                _reply: &mut BorrowedParcel<'_>,
            ) -> Result<(), StatusCode> {
                Err(StatusCode::UNKNOWN_TRANSACTION)
            }
            fn on_dump(&self, _w: &mut dyn Write, _args: &[&CStr]) -> Result<(), StatusCode> {
                Ok(())
            }
            fn on_shell_command(
                &self,
                _in: &mut dyn Read,
                _out: &mut dyn Write,
                _err: &mut dyn Write,
                _args: &[&CStr],
            ) -> Result<(), StatusCode> {
                Err(StatusCode::INVALID_OPERATION)
            }
            fn get_class() -> InterfaceClass {
                static CLASS: OnceLock<InterfaceClass> = OnceLock::new();
                *CLASS.get_or_init(|| InterfaceClass::new::<Binder<Self>>())
            }
        }
        fn $fn_name(mut binder: SpIBinder) -> SpIBinder {
            let _ = binder.associate_class(<$struct_name as Remotable>::get_class());
            binder
        }
    };
}

define_callback_class!(IfaceEventCbStub, assoc_iface_event_cb, DESC_IFACE_EVENT_CB);
define_callback_class!(WificondEventCbStub, assoc_wificond_event_cb, DESC_WIFICOND_EVENT_CB);
define_callback_class!(ApEventCbStub, assoc_ap_event_cb, DESC_AP_EVENT_CB);
define_callback_class!(ScanEventStub, assoc_scan_event, DESC_SCAN_EVENT);
define_callback_class!(PnoScanEventStub, assoc_pno_scan_event, DESC_PNO_SCAN_EVENT);
define_callback_class!(SendMgmtEventStub, assoc_send_mgmt_event, DESC_SEND_MGMT_EVENT);

/// Sends a oneway Binder transaction. Returns `false` if the remote peer is dead (`DEAD_OBJECT`).
fn send_oneway<F: FnOnce(&mut BorrowedParcel<'_>) -> Result<(), StatusCode>>(
    target: &SpIBinder,
    code: TransactionCode,
    fill: F,
) -> bool {
    !matches!(
        target.transact(code, FLAG_ONEWAY, |mut p| fill(&mut p)),
        Err(StatusCode::DEAD_OBJECT)
    )
}

// -----------------------------------------------------------------------------
// Scanner state & IWifiScannerImpl binder
// -----------------------------------------------------------------------------

struct ScannerState {
    if_index: u32,
    valid: AtomicBool,
    scan_started: Mutex<bool>,
    pno_scan_started: Mutex<bool>,
    scan_capabilities: ScanCapabilities,
    wiphy_features: WiphyFeatures,
    band_info: Arc<Mutex<BandInfo>>,
    is_associated: Arc<AtomicBool>,
    scan_event_cb: Mutex<Option<SpIBinder>>,
    pno_event_cb: Mutex<Option<SpIBinder>>,
    nl: Arc<NetlinkManager>,
}

impl ScannerState {
    fn invalidate(&self) {
        self.valid.store(false, Ordering::SeqCst);
        if let Ok(mut g) = self.scan_event_cb.lock() {
            *g = None;
        }
        if let Ok(mut g) = self.pno_event_cb.lock() {
            *g = None;
        }
    }

    fn is_valid(&self) -> bool {
        self.valid.load(Ordering::Acquire)
    }

    fn on_scan_results_ready(&self, aborted: bool) {
        if let Ok(mut s) = self.scan_started.lock() {
            *s = false;
        }
        let cb = self.scan_event_cb.lock().ok().and_then(|g| g.clone());
        let Some(cb) = cb else { return };
        let alive = if aborted {
            send_oneway(&cb, TX_CB_SCAN_REQUEST_FAILED, |p| {
                p.write(&SCAN_STATUS_FAILED_ABORT)
            })
        } else {
            send_oneway(&cb, TX_CB_SCAN_RESULT_READY, |_| Ok(()))
        };
        if !alive {
            if let Ok(mut g) = self.scan_event_cb.lock() {
                if g.as_ref() == Some(&cb) {
                    *g = None;
                }
            }
        }
    }

    fn on_sched_scan_results_ready(&self, stopped: bool) {
        let cb = self.pno_event_cb.lock().ok().and_then(|g| g.clone());
        let Some(cb) = cb else { return };
        let alive = if stopped {
            let was_started = self
                .pno_scan_started
                .lock()
                .map(|mut s| {
                    let prev = *s;
                    *s = false;
                    prev
                })
                .unwrap_or(false);
            if was_started {
                send_oneway(&cb, TX_CB_PNO_SCAN_FAILED, |_| Ok(()))
            } else {
                true
            }
        } else {
            send_oneway(&cb, TX_CB_PNO_NETWORK_FOUND, |_| Ok(()))
        };
        if !alive {
            if let Ok(mut g) = self.pno_event_cb.lock() {
                if g.as_ref() == Some(&cb) {
                    *g = None;
                }
            }
        }
    }

    fn scan_request(&self, settings: &SingleScanSettings) -> i32 {
        if !self.is_valid() {
            return SCAN_STATUS_FAILED_GENERIC;
        }
        let request_random_mac = self.wiphy_features.supports_random_mac_oneshot_scan
            && !self.is_associated.load(Ordering::Acquire);
        let scan_type = if is_scan_type_supported(settings.scan_type, &self.wiphy_features) {
            settings.scan_type
        } else {
            SCAN_TYPE_DEFAULT
        };

        let mut ssids: Vec<Vec<u8>> = vec![Vec::new()]; // wildcard SSID
        let max_ssids = self.scan_capabilities.max_num_scan_ssids as usize;
        for net in &settings.hidden_networks {
            if ssids.len() + 1 > max_ssids || net.ssid.len() > 32 {
                continue;
            }
            ssids.push(net.ssid.clone());
        }
        let freqs: Vec<u32> = settings
            .channel_settings
            .iter()
            .filter_map(|c| u32::try_from(c.frequency).ok())
            .collect();

        match self.nl.trigger_scan(
            self.if_index,
            request_random_mac,
            scan_type,
            settings.enable_6ghz_rnr,
            &ssids,
            &freqs,
            &settings.vendor_ies,
        ) {
            Ok(()) => {
                if let Ok(mut s) = self.scan_started.lock() {
                    *s = true;
                }
                SCAN_STATUS_SUCCESS
            }
            Err(errno) => errno_to_scan_status(errno),
        }
    }

    fn start_pno_scan(&self, settings: &PnoSettings) -> bool {
        if !self.is_valid() {
            return false;
        }
        let mut scan_ssids: Vec<Vec<u8>> = vec![Vec::new()];
        let mut match_ssids: Vec<Vec<u8>> = Vec::new();
        let mut unique_freqs: BTreeSet<u32> = BTreeSet::new();
        let mut num_no_freqs = 0usize;

        let band = self
            .band_info
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();

        for net in &settings.pno_networks {
            if net.is_hidden {
                if scan_ssids.len() + 1 > self.scan_capabilities.max_num_sched_scan_ssids as usize {
                    continue;
                }
                scan_ssids.push(net.ssid.clone());
            }
            if match_ssids.len() + 1 > self.scan_capabilities.max_match_sets as usize {
                continue;
            }
            match_ssids.push(net.ssid.clone());
            for &f in &net.frequencies {
                if f > 0
                    && (neon_contains_i32(&band.band_2g, f)
                        || neon_contains_i32(&band.band_5g, f)
                        || neon_contains_i32(&band.band_dfs, f)
                        || neon_contains_i32(&band.band_6g, f)
                        || neon_contains_i32(&band.band_60g, f))
                {
                    unique_freqs.insert(f as u32);
                }
            }
            if net.frequencies.is_empty() {
                num_no_freqs += 1;
            }
        }

        if num_no_freqs * 100 > PNO_PERCENT_NETWORKS_WITH_FREQ * match_ssids.len() {
            for &f in PNO_DEFAULT_FREQS_2G {
                if neon_contains_i32(&band.band_2g, f) {
                    unique_freqs.insert(f as u32);
                }
            }
            for &f in PNO_DEFAULT_FREQS_5G {
                if neon_contains_i32(&band.band_5g, f) {
                    unique_freqs.insert(f as u32);
                }
            }
        }

        let freqs: Vec<u32> = unique_freqs.into_iter().collect();
        let interval_setting = self.generate_interval_setting(settings);
        let req_flags = SchedScanReqFlags {
            request_random_mac: self.wiphy_features.supports_random_mac_sched_scan
                && !self.is_associated.load(Ordering::Acquire),
            request_low_power: self.wiphy_features.supports_low_power_oneshot_scan,
            request_sched_scan_relative_rssi: self
                .wiphy_features
                .supports_ext_sched_scan_relative_rssi,
        };

        if self
            .nl
            .start_scheduled_scan(
                self.if_index,
                &interval_setting,
                settings.min_2g_rssi,
                settings.min_5g_rssi,
                req_flags,
                &scan_ssids,
                &match_ssids,
                &freqs,
            )
            .is_ok()
        {
            if let Ok(mut s) = self.pno_scan_started.lock() {
                *s = true;
            }
            true
        } else {
            false
        }
    }

    fn generate_interval_setting(&self, pno: &PnoSettings) -> SchedScanIntervalSetting {
        let fast_interval = pno.interval_ms.max(0) as u32;
        let support_plans = self.scan_capabilities.max_num_scan_plans >= 2;
        let support_interval = (self.scan_capabilities.max_scan_plan_interval as u64) * 1000
            >= (fast_interval as u64).saturating_mul(pno.scan_interval_multiplier as u64);
        let support_iters =
            self.scan_capabilities.max_scan_plan_iterations >= pno.scan_iterations;
        if support_plans && support_interval && support_iters {
            SchedScanIntervalSetting {
                plans: vec![SchedScanPlan {
                    interval_ms: fast_interval,
                    n_iterations: pno.scan_iterations,
                }],
                final_interval_ms: fast_interval.saturating_mul(pno.scan_interval_multiplier),
            }
        } else {
            SchedScanIntervalSetting {
                plans: Vec::new(),
                final_interval_ms: fast_interval,
            }
        }
    }
}

struct WifiScannerBinder {
    state: Arc<ScannerState>,
}

impl Interface for WifiScannerBinder {}

impl Remotable for WifiScannerBinder {
    fn get_descriptor() -> &'static str {
        DESC_SCANNER
    }

    fn on_transact(
        &self,
        code: TransactionCode,
        data: &BorrowedParcel<'_>,
        reply: &mut BorrowedParcel<'_>,
    ) -> Result<(), StatusCode> {
        match code {
            TX_SCAN_GET_RESULTS | TX_SCAN_GET_PNO_RESULTS => {
                let results: Vec<NativeScanResult> = if self.state.is_valid() {
                    self.state
                        .nl
                        .get_scan_results(self.state.if_index)
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                reply.write(&Status::ok())?;
                reply.write(&(results.len() as i32))?;
                for r in &results {
                    reply.write(&1i32)?;
                    r.write_to_parcel(reply)?;
                }
                Ok(())
            }
            TX_SCAN_GET_MAX_SSIDS => {
                let max = if self.state.is_valid() {
                    self.state.scan_capabilities.max_num_scan_ssids as i32
                } else {
                    0
                };
                reply.write(&Status::ok())?;
                reply.write(&max)
            }
            TX_SCAN_LEGACY_SCAN => {
                let present: i32 = data.read()?;
                let ok = if present != 0 {
                    let settings = SingleScanSettings::read_from_parcel(data)?;
                    self.state.scan_request(&settings) == SCAN_STATUS_SUCCESS
                } else {
                    false
                };
                reply.write(&Status::ok())?;
                reply.write(&ok)
            }
            TX_SCAN_REQUEST => {
                let present: i32 = data.read()?;
                let status = if present != 0 {
                    let settings = SingleScanSettings::read_from_parcel(data)?;
                    self.state.scan_request(&settings)
                } else {
                    SCAN_STATUS_FAILED_INVALID_ARGS
                };
                reply.write(&Status::ok())?;
                reply.write(&status)
            }
            TX_SCAN_SUBSCRIBE => {
                let cb: Option<SpIBinder> = data.read()?;
                if self.state.is_valid() {
                    if let Ok(mut g) = self.state.scan_event_cb.lock() {
                        *g = cb.map(assoc_scan_event);
                    }
                }
                Ok(())
            }
            TX_SCAN_UNSUBSCRIBE => {
                if let Ok(mut g) = self.state.scan_event_cb.lock() {
                    *g = None;
                }
                Ok(())
            }
            TX_SCAN_SUBSCRIBE_PNO => {
                let cb: Option<SpIBinder> = data.read()?;
                if self.state.is_valid() {
                    if let Ok(mut g) = self.state.pno_event_cb.lock() {
                        *g = cb.map(assoc_pno_scan_event);
                    }
                }
                Ok(())
            }
            TX_SCAN_UNSUBSCRIBE_PNO => {
                if let Ok(mut g) = self.state.pno_event_cb.lock() {
                    *g = None;
                }
                Ok(())
            }
            TX_SCAN_START_PNO => {
                let present: i32 = data.read()?;
                let ok = if present != 0 {
                    let settings = PnoSettings::read_from_parcel(data)?;
                    self.state.start_pno_scan(&settings)
                } else {
                    false
                };
                reply.write(&Status::ok())?;
                reply.write(&ok)
            }
            TX_SCAN_STOP_PNO => {
                let ok = if self.state.is_valid() {
                    let stopped = self.state.nl.stop_scheduled_scan(self.state.if_index);
                    if stopped {
                        if let Ok(mut s) = self.state.pno_scan_started.lock() {
                            *s = false;
                        }
                    }
                    stopped
                } else {
                    false
                };
                reply.write(&Status::ok())?;
                reply.write(&ok)
            }
            TX_SCAN_ABORT => {
                if self.state.is_valid() {
                    let started = self
                        .state
                        .scan_started
                        .lock()
                        .map(|s| *s)
                        .unwrap_or(false);
                    if started {
                        let _ = self.state.nl.abort_scan(self.state.if_index);
                    }
                }
                reply.write(&Status::ok())
            }
            _ => Err(StatusCode::UNKNOWN_TRANSACTION),
        }
    }

    fn on_dump(&self, _w: &mut dyn Write, _args: &[&CStr]) -> Result<(), StatusCode> {
        Ok(())
    }

    fn on_shell_command(
        &self,
        _in: &mut dyn Read,
        _out: &mut dyn Write,
        _err: &mut dyn Write,
        _args: &[&CStr],
    ) -> Result<(), StatusCode> {
        Err(StatusCode::INVALID_OPERATION)
    }

    fn get_class() -> InterfaceClass {
        static CLASS: OnceLock<InterfaceClass> = OnceLock::new();
        *CLASS.get_or_init(|| InterfaceClass::new::<Binder<Self>>())
    }
}

// -----------------------------------------------------------------------------
// Client interface state & IClientInterface binder
// -----------------------------------------------------------------------------

struct PendingMgmtTx {
    cookie: u64,
    started_at: Instant,
    callback: SpIBinder,
}

struct ClientInterfaceState {
    wiphy_index: u32,
    if_index: u32,
    iface_name: String,
    mac_address: [u8; 6],
    alive: AtomicBool,
    is_associated: Arc<AtomicBool>,
    bssid: Mutex<[u8; 6]>,
    associate_freq: Mutex<u32>,
    band_info: Arc<Mutex<BandInfo>>,
    wiphy_features: WiphyFeatures,
    driver_capabilities: DriverCapabilities,
    scanner: Arc<ScannerState>,
    scanner_binder: SpIBinder,
    pending_mgmt_tx: Mutex<Option<PendingMgmtTx>>,
    nl: Arc<NetlinkManager>,
}

impl ClientInterfaceState {
    fn new(info: &InterfaceInfo, nl: Arc<NetlinkManager>) -> Arc<Self> {
        let wiphy = nl.get_wiphy_info(info.wiphy_index).unwrap_or_default();
        let band_info = Arc::new(Mutex::new(wiphy.band_info));
        let is_associated = Arc::new(AtomicBool::new(false));
        let scanner = Arc::new(ScannerState {
            if_index: info.if_index,
            valid: AtomicBool::new(true),
            scan_started: Mutex::new(false),
            pno_scan_started: Mutex::new(false),
            scan_capabilities: wiphy.scan_capabilities,
            wiphy_features: wiphy.wiphy_features,
            band_info: Arc::clone(&band_info),
            is_associated: Arc::clone(&is_associated),
            scan_event_cb: Mutex::new(None),
            pno_event_cb: Mutex::new(None),
            nl: Arc::clone(&nl),
        });
        let scanner_binder = Binder::new(WifiScannerBinder {
            state: Arc::clone(&scanner),
        })
        .as_binder();

        let _ = set_interface_up_state(&info.name, true);

        Arc::new(Self {
            wiphy_index: info.wiphy_index,
            if_index: info.if_index,
            iface_name: info.name.clone(),
            mac_address: info.mac_address,
            alive: AtomicBool::new(true),
            is_associated,
            bssid: Mutex::new([0; 6]),
            associate_freq: Mutex::new(0),
            band_info,
            wiphy_features: wiphy.wiphy_features,
            driver_capabilities: wiphy.driver_capabilities,
            scanner,
            scanner_binder,
            pending_mgmt_tx: Mutex::new(None),
            nl,
        })
    }

    fn teardown(&self) {
        self.alive.store(false, Ordering::SeqCst);
        self.scanner.invalidate();
        if let Ok(mut g) = self.pending_mgmt_tx.lock() {
            *g = None;
        }
        let _ = set_interface_up_state(&self.iface_name, false);
    }

    fn refresh_associate_freq(&self) {
        if let Some(results) = self.nl.get_scan_results(self.if_index) {
            for r in results {
                if r.associated {
                    if let Ok(mut f) = self.associate_freq.lock() {
                        *f = r.frequency;
                    }
                }
            }
        }
    }

    fn update_band_info(&self) {
        if let Some(wiphy) = self.nl.get_wiphy_info(self.wiphy_index) {
            if let Ok(mut b) = self.band_info.lock() {
                *b = wiphy.band_info;
            }
        }
    }

    fn on_frame_tx_status(&self, cookie: u64, was_acked: bool) {
        let pending = self.pending_mgmt_tx.lock().ok().and_then(|mut g| {
            if g.as_ref().map(|p| p.cookie) == Some(cookie) {
                g.take()
            } else {
                None
            }
        });
        if let Some(tx) = pending {
            if was_acked {
                let elapsed = tx.started_at.elapsed().as_millis().min(i32::MAX as u128) as i32;
                send_oneway(&tx.callback, TX_CB_MGMT_ON_ACK, |p| p.write(&elapsed));
            } else {
                send_oneway(&tx.callback, TX_CB_MGMT_ON_FAILURE, |p| {
                    p.write(&SEND_MGMT_FRAME_ERROR_NO_ACK)
                });
            }
        }
    }
}

struct ClientInterfaceBinder {
    state: Arc<ClientInterfaceState>,
}

impl Interface for ClientInterfaceBinder {}

impl Remotable for ClientInterfaceBinder {
    fn get_descriptor() -> &'static str {
        DESC_CLIENT_IFACE
    }

    fn on_transact(
        &self,
        code: TransactionCode,
        data: &BorrowedParcel<'_>,
        reply: &mut BorrowedParcel<'_>,
    ) -> Result<(), StatusCode> {
        match code {
            TX_CLI_GET_PACKET_COUNTERS => {
                let mut counters: Vec<i32> = Vec::new();
                if self.state.alive.load(Ordering::Acquire) {
                    let bssid = self.state.bssid.lock().map(|g| *g).unwrap_or([0; 6]);
                    if let Some(sta) = self.state.nl.get_station_info(self.state.if_index, &bssid) {
                        counters.push(sta.tx_packets);
                        counters.push(sta.tx_failed);
                    }
                }
                reply.write(&Status::ok())?;
                reply.write(counters.as_slice())
            }
            TX_CLI_SIGNAL_POLL => {
                let mut res: Vec<i32> = Vec::new();
                if self.state.alive.load(Ordering::Acquire)
                    && self.state.is_associated.load(Ordering::Acquire)
                {
                    let bssid = self.state.bssid.lock().map(|g| *g).unwrap_or([0; 6]);
                    if let Some(sta) = self.state.nl.get_station_info(self.state.if_index, &bssid) {
                        let freq = self.state.associate_freq.lock().map(|g| *g).unwrap_or(0);
                        res.push(sta.current_rssi as i32);
                        res.push((sta.tx_bitrate / 10) as i32);
                        res.push(freq as i32);
                        res.push((sta.rx_bitrate / 10) as i32);
                    }
                }
                reply.write(&Status::ok())?;
                reply.write(res.as_slice())
            }
            TX_CLI_GET_MAC_ADDRESS => {
                let mac: &[u8] = if self.state.alive.load(Ordering::Acquire) {
                    &self.state.mac_address
                } else {
                    &[]
                };
                reply.write(&Status::ok())?;
                reply.write(mac)
            }
            TX_CLI_GET_IFACE_NAME => {
                let name = if self.state.alive.load(Ordering::Acquire) {
                    self.state.iface_name.as_str()
                } else {
                    ""
                };
                reply.write(&Status::ok())?;
                reply.write(name)
            }
            TX_CLI_GET_SCANNER => {
                let opt = if self.state.alive.load(Ordering::Acquire) {
                    Some(self.state.scanner_binder.clone())
                } else {
                    None
                };
                reply.write(&Status::ok())?;
                reply.write(&opt)
            }
            TX_CLI_SEND_MGMT_FRAME => {
                let frame: Vec<u8> = data.read()?;
                let cb_opt: Option<SpIBinder> = data.read()?;
                let mcs: i32 = data.read()?;
                if let Some(cb_raw) = cb_opt {
                    let cb = assoc_send_mgmt_event(cb_raw);
                    if !self.state.alive.load(Ordering::Acquire) || frame.len() > MAX_MGMT_FRAME_LEN
                    {
                        send_oneway(&cb, TX_CB_MGMT_ON_FAILURE, |p| {
                            p.write(&SEND_MGMT_FRAME_ERROR_UNKNOWN)
                        });
                    } else if mcs >= 0 && !self.state.wiphy_features.supports_tx_mgmt_frame_mcs {
                        send_oneway(&cb, TX_CB_MGMT_ON_FAILURE, |p| {
                            p.write(&SEND_MGMT_FRAME_ERROR_MCS_UNSUPPORTED)
                        });
                    } else if let Some(cookie) =
                        self.state.nl.send_mgmt_frame(self.state.if_index, &frame)
                    {
                        if let Ok(mut g) = self.state.pending_mgmt_tx.lock() {
                            *g = Some(PendingMgmtTx {
                                cookie,
                                started_at: Instant::now(),
                                callback: cb,
                            });
                        }
                    } else {
                        send_oneway(&cb, TX_CB_MGMT_ON_FAILURE, |p| {
                            p.write(&SEND_MGMT_FRAME_ERROR_UNKNOWN)
                        });
                    }
                }
                Ok(())
            }
            _ => Err(StatusCode::UNKNOWN_TRANSACTION),
        }
    }

    fn on_dump(&self, _w: &mut dyn Write, _args: &[&CStr]) -> Result<(), StatusCode> {
        Ok(())
    }

    fn on_shell_command(
        &self,
        _in: &mut dyn Read,
        _out: &mut dyn Write,
        _err: &mut dyn Write,
        _args: &[&CStr],
    ) -> Result<(), StatusCode> {
        Err(StatusCode::INVALID_OPERATION)
    }

    fn get_class() -> InterfaceClass {
        static CLASS: OnceLock<InterfaceClass> = OnceLock::new();
        *CLASS.get_or_init(|| InterfaceClass::new::<Binder<Self>>())
    }
}

// -----------------------------------------------------------------------------
// AP interface state & IApInterface binder
// -----------------------------------------------------------------------------

struct ApInterfaceState {
    if_index: u32,
    iface_name: String,
    alive: AtomicBool,
    callback: Mutex<Option<SpIBinder>>,
}

impl ApInterfaceState {
    fn new(info: &InterfaceInfo) -> Arc<Self> {
        Arc::new(Self {
            if_index: info.if_index,
            iface_name: info.name.clone(),
            alive: AtomicBool::new(true),
            callback: Mutex::new(None),
        })
    }

    fn teardown(&self) {
        self.alive.store(false, Ordering::SeqCst);
        let _ = set_interface_up_state(&self.iface_name, false);
        if let Ok(mut g) = self.callback.lock() {
            *g = None;
        }
    }

    fn on_station_event(&self, mac: [u8; 6], connected: bool) {
        let cb = self.callback.lock().ok().and_then(|g| g.clone());
        let Some(cb) = cb else { return };
        let client = NativeWifiClient {
            mac_address: mac.to_vec(),
        };
        let alive = send_oneway(&cb, TX_CB_AP_CLIENTS_CHANGED, |p| {
            p.write(&1i32)?;
            client.write_to_parcel(p)?;
            p.write(&connected)
        });
        if !alive {
            if let Ok(mut g) = self.callback.lock() {
                if g.as_ref() == Some(&cb) {
                    *g = None;
                }
            }
        }
    }

    fn on_channel_switched(&self, frequency: u32, bandwidth: i32) {
        let cb = self.callback.lock().ok().and_then(|g| g.clone());
        let Some(cb) = cb else { return };
        let alive = send_oneway(&cb, TX_CB_AP_CHANNEL_SWITCHED, |p| {
            p.write(&(frequency as i32))?;
            p.write(&bandwidth)
        });
        if !alive {
            if let Ok(mut g) = self.callback.lock() {
                if g.as_ref() == Some(&cb) {
                    *g = None;
                }
            }
        }
    }
}

struct ApInterfaceBinder {
    state: Arc<ApInterfaceState>,
}

impl Interface for ApInterfaceBinder {}

impl Remotable for ApInterfaceBinder {
    fn get_descriptor() -> &'static str {
        DESC_AP_IFACE
    }

    fn on_transact(
        &self,
        code: TransactionCode,
        data: &BorrowedParcel<'_>,
        reply: &mut BorrowedParcel<'_>,
    ) -> Result<(), StatusCode> {
        match code {
            TX_AP_REGISTER_CB => {
                let cb_opt: Option<SpIBinder> = data.read()?;
                let ok = if self.state.alive.load(Ordering::Acquire) {
                    if let Ok(mut g) = self.state.callback.lock() {
                        *g = cb_opt.map(assoc_ap_event_cb);
                    }
                    true
                } else {
                    false
                };
                reply.write(&Status::ok())?;
                reply.write(&ok)
            }
            TX_AP_GET_IFACE_NAME => {
                let name = if self.state.alive.load(Ordering::Acquire) {
                    self.state.iface_name.as_str()
                } else {
                    ""
                };
                reply.write(&Status::ok())?;
                reply.write(name)
            }
            _ => Err(StatusCode::UNKNOWN_TRANSACTION),
        }
    }

    fn on_dump(&self, _w: &mut dyn Write, _args: &[&CStr]) -> Result<(), StatusCode> {
        Ok(())
    }

    fn on_shell_command(
        &self,
        _in: &mut dyn Read,
        _out: &mut dyn Write,
        _err: &mut dyn Write,
        _args: &[&CStr],
    ) -> Result<(), StatusCode> {
        Err(StatusCode::INVALID_OPERATION)
    }

    fn get_class() -> InterfaceClass {
        static CLASS: OnceLock<InterfaceClass> = OnceLock::new();
        *CLASS.get_or_init(|| InterfaceClass::new::<Binder<Self>>())
    }
}

// -----------------------------------------------------------------------------
// Top-level IWificond server
// -----------------------------------------------------------------------------

struct ClientEntry {
    state: Arc<ClientInterfaceState>,
    binder: SpIBinder,
}

struct ApEntry {
    state: Arc<ApInterfaceState>,
    binder: SpIBinder,
}

#[derive(Default)]
struct ServerState {
    client_interfaces: HashMap<String, ClientEntry>,
    ap_interfaces: HashMap<String, ApEntry>,
    iface_to_wiphy: HashMap<String, u32>,
    band_to_wiphy: HashMap<u32, u32>,
    iface_event_cbs: Vec<SpIBinder>,
    wificond_event_cbs: Vec<SpIBinder>,
    current_country_code: String,
    debug_interfaces: Vec<InterfaceInfo>,
}

pub struct WificondServer {
    nl: Arc<NetlinkManager>,
    state: Arc<Mutex<ServerState>>,
}

impl WificondServer {
    pub fn new(nl: Arc<NetlinkManager>) -> Arc<Self> {
        let state = Arc::new(Mutex::new(ServerState::default()));
        let server = Arc::new(Self {
            nl: Arc::clone(&nl),
            state,
        });
        let weak_server = Arc::downgrade(&server);
        nl.set_event_listener(Arc::new(move |evt| {
            if let Some(srv) = weak_server.upgrade() {
                srv.handle_nl_event(evt);
            }
        }));
        server
    }

    fn handle_nl_event(&self, evt: Nl80211Event) {
        match evt {
            Nl80211Event::ScanResultsReady { if_index, aborted } => {
                if let Some(cli) = self.find_client_by_ifindex(if_index) {
                    cli.scanner.on_scan_results_ready(aborted);
                }
            }
            Nl80211Event::SchedScanResultsReady { if_index, stopped } => {
                if let Some(cli) = self.find_client_by_ifindex(if_index) {
                    cli.scanner.on_sched_scan_results_ready(stopped);
                }
            }
            Nl80211Event::MlmeConnect {
                if_index,
                bssid,
                status_code,
                is_timeout,
            } => {
                if let Some(cli) = self.find_client_by_ifindex(if_index) {
                    if !is_timeout && status_code == 0 {
                        cli.is_associated.store(true, Ordering::Release);
                        if let Ok(mut b) = cli.bssid.lock() {
                            *b = bssid;
                        }
                        cli.refresh_associate_freq();
                    } else {
                        cli.is_associated.store(false, Ordering::Release);
                        if let Ok(mut b) = cli.bssid.lock() {
                            *b = [0; 6];
                        }
                    }
                }
            }
            Nl80211Event::MlmeAssociate {
                if_index,
                bssid,
                is_timeout,
            } => {
                if let Some(cli) = self.find_client_by_ifindex(if_index) {
                    if !is_timeout {
                        cli.is_associated.store(true, Ordering::Release);
                        if let Ok(mut b) = cli.bssid.lock() {
                            *b = bssid;
                        }
                        cli.refresh_associate_freq();
                    } else {
                        cli.is_associated.store(false, Ordering::Release);
                        if let Ok(mut b) = cli.bssid.lock() {
                            *b = [0; 6];
                        }
                    }
                }
            }
            Nl80211Event::MlmeRoam { if_index, bssid } => {
                if let Some(cli) = self.find_client_by_ifindex(if_index) {
                    cli.is_associated.store(true, Ordering::Release);
                    if let Ok(mut b) = cli.bssid.lock() {
                        *b = bssid;
                    }
                    cli.refresh_associate_freq();
                }
            }
            Nl80211Event::MlmeDisconnect { if_index } => {
                if let Some(cli) = self.find_client_by_ifindex(if_index) {
                    cli.is_associated.store(false, Ordering::Release);
                    if let Ok(mut b) = cli.bssid.lock() {
                        *b = [0; 6];
                    }
                }
            }
            Nl80211Event::RegDomainChanged { country_code } => {
                let resolved = if country_code.is_empty() {
                    self.nl
                        .get_wiphy_index(None)
                        .and_then(|w| self.nl.get_country_code(w))
                        .unwrap_or_default()
                } else {
                    country_code
                };
                if !resolved.is_empty() {
                    let cbs = {
                        let mut st = self.state.lock().unwrap();
                        st.current_country_code = resolved.clone();
                        st.wificond_event_cbs.clone()
                    };
                    let mut dead = Vec::new();
                    for cb in &cbs {
                        if !send_oneway(cb, TX_CB_ON_REG_DOMAIN_CHANGED, |p| {
                            p.write(resolved.as_str())
                        }) {
                            dead.push(cb.clone());
                        }
                    }
                    self.prune_dead_wificond_cbs(&dead);
                }
                self.handle_country_code_changed();
            }
            Nl80211Event::StationEvent {
                if_index,
                mac_address,
                connected,
            } => {
                if let Some(ap) = self.find_ap_by_ifindex(if_index) {
                    ap.on_station_event(mac_address, connected);
                }
            }
            Nl80211Event::ChannelSwitch {
                if_index,
                frequency,
                bandwidth,
            } => {
                if let Some(cli) = self.find_client_by_ifindex(if_index) {
                    if frequency != 0 {
                        if let Ok(mut f) = cli.associate_freq.lock() {
                            *f = frequency;
                        }
                    }
                }
                if let Some(ap) = self.find_ap_by_ifindex(if_index) {
                    ap.on_channel_switched(frequency, bandwidth);
                }
            }
            Nl80211Event::FrameTxStatus {
                if_index,
                cookie,
                was_acked,
            } => {
                if let Some(cli) = self.find_client_by_ifindex(if_index) {
                    cli.on_frame_tx_status(cookie, was_acked);
                }
            }
        }
    }

    fn find_client_by_ifindex(&self, if_index: u32) -> Option<Arc<ClientInterfaceState>> {
        let st = self.state.lock().ok()?;
        st.client_interfaces
            .values()
            .find(|e| e.state.if_index == if_index)
            .map(|e| Arc::clone(&e.state))
    }

    fn find_ap_by_ifindex(&self, if_index: u32) -> Option<Arc<ApInterfaceState>> {
        let st = self.state.lock().ok()?;
        st.ap_interfaces
            .values()
            .find(|e| e.state.if_index == if_index)
            .map(|e| Arc::clone(&e.state))
    }

    fn prune_dead_iface_cbs(&self, dead: &[SpIBinder]) {
        if dead.is_empty() {
            return;
        }
        if let Ok(mut st) = self.state.lock() {
            st.iface_event_cbs.retain(|cb| !dead.iter().any(|d| d == cb));
        }
    }

    fn prune_dead_wificond_cbs(&self, dead: &[SpIBinder]) {
        if dead.is_empty() {
            return;
        }
        if let Ok(mut st) = self.state.lock() {
            st.wificond_event_cbs
                .retain(|cb| !dead.iter().any(|d| d == cb));
        }
    }

    fn setup_interface(&self, iface_name: &str) -> Option<(InterfaceInfo, u32)> {
        let wiphy_index = self.nl.get_wiphy_index(Some(iface_name))?;
        if let Some(cc) = self.nl.get_country_code(wiphy_index) {
            if !cc.is_empty() {
                let notify_cbs = {
                    let mut st = self.state.lock().unwrap();
                    if !neon_slice_eq(st.current_country_code.as_bytes(), cc.as_bytes()) {
                        st.current_country_code = cc.clone();
                        Some(st.wificond_event_cbs.clone())
                    } else {
                        None
                    }
                };
                if let Some(cbs) = notify_cbs {
                    let mut dead = Vec::new();
                    for cb in &cbs {
                        if !send_oneway(cb, TX_CB_ON_REG_DOMAIN_CHANGED, |p| p.write(cc.as_str())) {
                            dead.push(cb.clone());
                        }
                    }
                    self.prune_dead_wificond_cbs(&dead);
                }
            }
        }
        let ifaces = self.nl.get_interfaces(wiphy_index)?;
        let found = ifaces
            .iter()
            .find(|i| neon_slice_eq(i.name.as_bytes(), iface_name.as_bytes()))
            .cloned();
        if let Ok(mut st) = self.state.lock() {
            st.debug_interfaces = ifaces;
        }
        found.map(|info| (info, wiphy_index))
    }

    fn update_band_wiphy_map(&self, wiphy_index: u32) {
        let Some(wiphy) = self.nl.get_wiphy_info(wiphy_index) else {
            return;
        };
        let mut st = self.state.lock().unwrap();
        let b = &wiphy.band_info;
        if !b.band_2g.is_empty() {
            st.band_to_wiphy.entry(NL80211_BAND_2GHZ).or_insert(wiphy_index);
        }
        if !b.band_5g.is_empty() || !b.band_dfs.is_empty() {
            st.band_to_wiphy.entry(NL80211_BAND_5GHZ).or_insert(wiphy_index);
        }
        if !b.band_6g.is_empty() {
            st.band_to_wiphy.entry(NL80211_BAND_6GHZ).or_insert(wiphy_index);
        }
        if !b.band_60g.is_empty() {
            st.band_to_wiphy.entry(NL80211_BAND_60GHZ).or_insert(wiphy_index);
        }
    }

    fn handle_country_code_changed(&self) {
        let (clients, iface_names): (Vec<Arc<ClientInterfaceState>>, Vec<String>) = {
            let st = self.state.lock().unwrap();
            let c = st
                .client_interfaces
                .values()
                .map(|e| Arc::clone(&e.state))
                .collect();
            let names = st
                .client_interfaces
                .keys()
                .chain(st.ap_interfaces.keys())
                .cloned()
                .collect();
            (c, names)
        };
        for cli in clients {
            cli.update_band_info();
        }
        let mut seen = BTreeSet::new();
        for name in iface_names {
            if let Some(wiphy) = self.nl.get_wiphy_index(Some(&name)) {
                if seen.insert(wiphy) {
                    self.update_band_wiphy_map(wiphy);
                }
            }
        }
    }

    fn get_channels_for_band(&self, band: u32, dfs_only: bool) -> Option<Vec<i32>> {
        let wiphy_idx = self.state.lock().ok()?.band_to_wiphy.get(&band).copied()?;
        let wiphy = self.nl.get_wiphy_info(wiphy_idx)?;
        let vec = match (band, dfs_only) {
            (NL80211_BAND_2GHZ, _) => wiphy.band_info.band_2g,
            (NL80211_BAND_5GHZ, false) => wiphy.band_info.band_5g,
            (NL80211_BAND_5GHZ, true) => wiphy.band_info.band_dfs,
            (NL80211_BAND_6GHZ, _) => wiphy.band_info.band_6g,
            (NL80211_BAND_60GHZ, _) => wiphy.band_info.band_60g,
            _ => Vec::new(),
        };
        if vec.is_empty() {
            None
        } else {
            Some(vec)
        }
    }
}

pub struct WificondBinder {
    server: Arc<WificondServer>,
}

impl WificondBinder {
    pub fn new(server: Arc<WificondServer>) -> Self {
        Self { server }
    }
}

impl Interface for WificondBinder {}

impl Remotable for WificondBinder {
    fn get_descriptor() -> &'static str {
        DESC_WIFICOND
    }

    fn on_transact(
        &self,
        code: TransactionCode,
        data: &BorrowedParcel<'_>,
        reply: &mut BorrowedParcel<'_>,
    ) -> Result<(), StatusCode> {
        match code {
            TX_WC_CREATE_AP_IFACE => {
                let iface_name: String = data.read()?;
                let created = if let Some((info, wiphy_index)) =
                    self.server.setup_interface(&iface_name)
                {
                    let ap_state = ApInterfaceState::new(&info);
                    let ap_binder = Binder::new(ApInterfaceBinder {
                        state: Arc::clone(&ap_state),
                    })
                    .as_binder();
                    let (cbs, need_band_update, replaced) = {
                        let mut st = self.server.state.lock().unwrap();
                        let had_wiphy = st.iface_to_wiphy.values().any(|&w| w == wiphy_index);
                        let old = st.ap_interfaces.insert(
                            iface_name.clone(),
                            ApEntry {
                                state: ap_state,
                                binder: ap_binder.clone(),
                            },
                        );
                        st.iface_to_wiphy.insert(iface_name, wiphy_index);
                        (st.iface_event_cbs.clone(), !had_wiphy, old)
                    };
                    if let Some(old) = replaced {
                        old.state.teardown();
                    }
                    if need_band_update {
                        self.server.update_band_wiphy_map(wiphy_index);
                    }
                    let mut dead = Vec::new();
                    for cb in &cbs {
                        if !send_oneway(cb, TX_CB_ON_AP_READY, |p| p.write(&ap_binder)) {
                            dead.push(cb.clone());
                        }
                    }
                    self.server.prune_dead_iface_cbs(&dead);
                    Some(ap_binder)
                } else {
                    None
                };
                reply.write(&Status::ok())?;
                reply.write(&created)
            }
            TX_WC_CREATE_CLIENT_IFACE => {
                let iface_name: String = data.read()?;
                let created = if let Some((info, wiphy_index)) =
                    self.server.setup_interface(&iface_name)
                {
                    let cli_state = ClientInterfaceState::new(&info, Arc::clone(&self.server.nl));
                    let cli_binder = Binder::new(ClientInterfaceBinder {
                        state: Arc::clone(&cli_state),
                    })
                    .as_binder();
                    let (cbs, need_band_update, replaced) = {
                        let mut st = self.server.state.lock().unwrap();
                        let had_wiphy = st.iface_to_wiphy.values().any(|&w| w == wiphy_index);
                        let old = st.client_interfaces.insert(
                            iface_name.clone(),
                            ClientEntry {
                                state: cli_state,
                                binder: cli_binder.clone(),
                            },
                        );
                        st.iface_to_wiphy.insert(iface_name, wiphy_index);
                        (st.iface_event_cbs.clone(), !had_wiphy, old)
                    };
                    if let Some(old) = replaced {
                        old.state.teardown();
                    }
                    if need_band_update {
                        self.server.update_band_wiphy_map(wiphy_index);
                    }
                    let mut dead = Vec::new();
                    for cb in &cbs {
                        if !send_oneway(cb, TX_CB_ON_CLIENT_READY, |p| p.write(&cli_binder)) {
                            dead.push(cb.clone());
                        }
                    }
                    self.server.prune_dead_iface_cbs(&dead);
                    Some(cli_binder)
                } else {
                    None
                };
                reply.write(&Status::ok())?;
                reply.write(&created)
            }
            TX_WC_TEARDOWN_AP_IFACE => {
                let iface_name: String = data.read()?;
                let (removed, cbs) = {
                    let mut st = self.server.state.lock().unwrap();
                    let rem = st.ap_interfaces.remove(&iface_name);
                    if let Some(wiphy_idx) = st.iface_to_wiphy.remove(&iface_name) {
                        if !st.iface_to_wiphy.values().any(|&w| w == wiphy_idx) {
                            st.band_to_wiphy.retain(|_, &mut w| w != wiphy_idx);
                        }
                    }
                    (rem, st.iface_event_cbs.clone())
                };
                let ok = if let Some(entry) = removed {
                    let mut dead = Vec::new();
                    for cb in &cbs {
                        if !send_oneway(cb, TX_CB_ON_AP_TORNDOWN, |p| p.write(&entry.binder)) {
                            dead.push(cb.clone());
                        }
                    }
                    self.server.prune_dead_iface_cbs(&dead);
                    entry.state.teardown();
                    true
                } else {
                    false
                };
                reply.write(&Status::ok())?;
                reply.write(&ok)
            }
            TX_WC_TEARDOWN_CLIENT_IFACE => {
                let iface_name: String = data.read()?;
                let (removed, cbs) = {
                    let mut st = self.server.state.lock().unwrap();
                    let rem = st.client_interfaces.remove(&iface_name);
                    if let Some(wiphy_idx) = st.iface_to_wiphy.remove(&iface_name) {
                        if !st.iface_to_wiphy.values().any(|&w| w == wiphy_idx) {
                            st.band_to_wiphy.retain(|_, &mut w| w != wiphy_idx);
                        }
                    }
                    (rem, st.iface_event_cbs.clone())
                };
                let ok = if let Some(entry) = removed {
                    let mut dead = Vec::new();
                    for cb in &cbs {
                        if !send_oneway(cb, TX_CB_ON_CLIENT_TORNDOWN, |p| p.write(&entry.binder)) {
                            dead.push(cb.clone());
                        }
                    }
                    self.server.prune_dead_iface_cbs(&dead);
                    entry.state.teardown();
                    true
                } else {
                    false
                };
                reply.write(&Status::ok())?;
                reply.write(&ok)
            }
            TX_WC_TEARDOWN_INTERFACES => {
                let (clients, aps, iface_names, cbs) = {
                    let mut st = self.server.state.lock().unwrap();
                    let c: Vec<ClientEntry> = st.client_interfaces.drain().map(|(_, v)| v).collect();
                    let a: Vec<ApEntry> = st.ap_interfaces.drain().map(|(_, v)| v).collect();
                    let names: Vec<String> = st.iface_to_wiphy.drain().map(|(k, _)| k).collect();
                    st.band_to_wiphy.clear();
                    st.debug_interfaces.clear();
                    (c, a, names, st.iface_event_cbs.clone())
                };
                let mut dead = Vec::new();
                for entry in clients {
                    for cb in &cbs {
                        if !send_oneway(cb, TX_CB_ON_CLIENT_TORNDOWN, |p| p.write(&entry.binder)) {
                            dead.push(cb.clone());
                        }
                    }
                    entry.state.teardown();
                }
                for entry in aps {
                    for cb in &cbs {
                        if !send_oneway(cb, TX_CB_ON_AP_TORNDOWN, |p| p.write(&entry.binder)) {
                            dead.push(cb.clone());
                        }
                    }
                    entry.state.teardown();
                }
                self.server.prune_dead_iface_cbs(&dead);
                for name in iface_names {
                    let _ = set_interface_up_state(&name, false);
                }
                reply.write(&Status::ok())
            }
            TX_WC_GET_CLIENT_IFACES => {
                let list: Vec<SpIBinder> = self
                    .server
                    .state
                    .lock()
                    .unwrap()
                    .client_interfaces
                    .values()
                    .map(|e| e.binder.clone())
                    .collect();
                reply.write(&Status::ok())?;
                reply.write(list.as_slice())
            }
            TX_WC_GET_AP_IFACES => {
                let list: Vec<SpIBinder> = self
                    .server
                    .state
                    .lock()
                    .unwrap()
                    .ap_interfaces
                    .values()
                    .map(|e| e.binder.clone())
                    .collect();
                reply.write(&Status::ok())?;
                reply.write(list.as_slice())
            }
            TX_WC_GET_2G_CHANNELS => {
                let ch = self.server.get_channels_for_band(NL80211_BAND_2GHZ, false);
                reply.write(&Status::ok())?;
                reply.write(&ch)
            }
            TX_WC_GET_5G_NON_DFS_CHANNELS => {
                let ch = self.server.get_channels_for_band(NL80211_BAND_5GHZ, false);
                reply.write(&Status::ok())?;
                reply.write(&ch)
            }
            TX_WC_GET_DFS_CHANNELS => {
                let ch = self.server.get_channels_for_band(NL80211_BAND_5GHZ, true);
                reply.write(&Status::ok())?;
                reply.write(&ch)
            }
            TX_WC_GET_6G_CHANNELS => {
                let ch = self.server.get_channels_for_band(NL80211_BAND_6GHZ, false);
                reply.write(&Status::ok())?;
                reply.write(&ch)
            }
            TX_WC_GET_60G_CHANNELS => {
                let ch = self.server.get_channels_for_band(NL80211_BAND_60GHZ, false);
                reply.write(&Status::ok())?;
                reply.write(&ch)
            }
            TX_WC_REGISTER_CB => {
                if let Some(cb) = data.read::<Option<SpIBinder>>()? {
                    let cb = assoc_iface_event_cb(cb);
                    let mut st = self.server.state.lock().unwrap();
                    if st.iface_event_cbs.len() < MAX_EVENT_CALLBACKS
                        && !st.iface_event_cbs.iter().any(|x| *x == cb)
                    {
                        st.iface_event_cbs.push(cb);
                    }
                }
                Ok(())
            }
            TX_WC_UNREGISTER_CB => {
                if let Some(cb) = data.read::<Option<SpIBinder>>()? {
                    let mut st = self.server.state.lock().unwrap();
                    st.iface_event_cbs.retain(|x| *x != cb);
                }
                Ok(())
            }
            TX_WC_REGISTER_WIFICOND_CB => {
                if let Some(cb) = data.read::<Option<SpIBinder>>()? {
                    let cb = assoc_wificond_event_cb(cb);
                    let cur_cc = {
                        let mut st = self.server.state.lock().unwrap();
                        if st.wificond_event_cbs.len() < MAX_EVENT_CALLBACKS
                            && !st.wificond_event_cbs.iter().any(|x| *x == cb)
                        {
                            st.wificond_event_cbs.push(cb.clone());
                        }
                        st.current_country_code.clone()
                    };
                    if !cur_cc.is_empty()
                        && !send_oneway(&cb, TX_CB_ON_REG_DOMAIN_CHANGED, |p| {
                            p.write(cur_cc.as_str())
                        })
                    {
                        self.server.prune_dead_wificond_cbs(&[cb]);
                    }
                }
                Ok(())
            }
            TX_WC_UNREGISTER_WIFICOND_CB => {
                if let Some(cb) = data.read::<Option<SpIBinder>>()? {
                    let mut st = self.server.state.lock().unwrap();
                    st.wificond_event_cbs.retain(|x| *x != cb);
                }
                Ok(())
            }
            TX_WC_GET_DEVICE_WIPHY_CAPS => {
                let iface_name: String = data.read()?;
                let wiphy_idx = self
                    .server
                    .state
                    .lock()
                    .unwrap()
                    .iface_to_wiphy
                    .get(&iface_name)
                    .copied();
                let caps = wiphy_idx
                    .and_then(|w| self.server.nl.get_wiphy_info(w))
                    .map(|info| DeviceWiphyCapabilities {
                        is_80211n_supported: info.band_info.is_80211n_supported,
                        is_80211ac_supported: info.band_info.is_80211ac_supported,
                        is_80211ax_supported: info.band_info.is_80211ax_supported,
                        is_80211be_supported: info.band_info.is_80211be_supported,
                        is_160mhz_supported: info.band_info.is_160_mhz_supported,
                        is_80p80mhz_supported: info.band_info.is_80p80_mhz_supported,
                        is_320mhz_supported: info.band_info.is_320_mhz_supported,
                        max_tx_streams: info.band_info.max_tx_streams,
                        max_rx_streams: info.band_info.max_rx_streams,
                        max_num_akms: info.driver_capabilities.max_num_akms as u32,
                    });
                reply.write(&Status::ok())?;
                match caps {
                    Some(c) => {
                        reply.write(&1i32)?;
                        c.write_to_parcel(reply)
                    }
                    None => reply.write(&0i32),
                }
            }
            TX_WC_NOTIFY_COUNTRY_CODE_CHANGED => {
                self.server.handle_country_code_changed();
                Ok(())
            }
            _ => Err(StatusCode::UNKNOWN_TRANSACTION),
        }
    }

    fn on_dump(&self, writer: &mut dyn Write, _args: &[&CStr]) -> Result<(), StatusCode> {
        let st = self.server.state.lock().unwrap();
        let _ = writeln!(writer, "wificond (Yasvara Rust Wave 2 / SM8735 NEON + CRC32C)");
        let _ = writeln!(writer, "Current country code: {}", st.current_country_code);
        for iface in &st.debug_interfaces {
            let _ = writeln!(
                writer,
                "Interface index: {}, name: {}, wiphy: {}, mac: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                iface.if_index,
                iface.name,
                iface.wiphy_index,
                iface.mac_address[0],
                iface.mac_address[1],
                iface.mac_address[2],
                iface.mac_address[3],
                iface.mac_address[4],
                iface.mac_address[5],
            );
        }
        for (name, cli) in &st.client_interfaces {
            let _ = writeln!(
                writer,
                "Client iface {}: if_index={}, wiphy={}, max_num_akms={}",
                name,
                cli.state.if_index,
                cli.state.wiphy_index,
                cli.state.driver_capabilities.max_num_akms,
            );
        }
        for (name, ap) in &st.ap_interfaces {
            let _ = writeln!(writer, "AP iface {}: if_index={}", name, ap.state.if_index);
        }
        for (band, wiphy) in &st.band_to_wiphy {
            let _ = writeln!(writer, "Channel type {}: wiphy {}", band, wiphy);
        }
        Ok(())
    }

    fn on_shell_command(
        &self,
        _in: &mut dyn Read,
        _out: &mut dyn Write,
        _err: &mut dyn Write,
        _args: &[&CStr],
    ) -> Result<(), StatusCode> {
        Err(StatusCode::INVALID_OPERATION)
    }

    fn get_class() -> InterfaceClass {
        static CLASS: OnceLock<InterfaceClass> = OnceLock::new();
        *CLASS.get_or_init(|| InterfaceClass::new::<Binder<Self>>())
    }
}

#[inline]
fn is_scan_type_supported(scan_type: i32, f: &WiphyFeatures) -> bool {
    match scan_type {
        SCAN_TYPE_LOW_SPAN => f.supports_low_span_oneshot_scan,
        SCAN_TYPE_LOW_POWER => f.supports_low_power_oneshot_scan,
        SCAN_TYPE_HIGH_ACCURACY => f.supports_high_accuracy_oneshot_scan,
        _ => false,
    }
}

#[inline]
fn errno_to_scan_status(errno: i32) -> i32 {
    match errno {
        libc::EINVAL => SCAN_STATUS_FAILED_INVALID_ARGS,
        libc::EBUSY => SCAN_STATUS_FAILED_BUSY,
        libc::ENODEV => SCAN_STATUS_FAILED_NODEV,
        _ => SCAN_STATUS_FAILED_GENERIC,
    }
}
