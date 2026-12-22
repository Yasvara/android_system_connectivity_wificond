// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-leak RAII `nl80211` Netlink + `epoll` event engine and Wi-Fi wiphy/scan/station controller.
//!
//! Manages:
//! - Dual RAII `NETLINK_GENERIC` sockets (`sync_fd` for synchronous queries with 4s `poll()`
//!   timeout, `async_fd` for multicast events monitored via `epoll` + `eventfd` wakeup).
//! - Genetlink `"nl80211"` family discovery and multicast subscriptions (`regulatory`, `scan`, `mlme`).
//! - Split wiphy dump merging, HT/VHT/HE/EHT capability parsing, and 2.4/5/DFS/6/60 GHz band extraction.
//! - Bounds-checked scan result parsing using hand-written NEON 802.11 IE parser + HW CRC32C hashers.
//! - RAII `SIOCGIFFLAGS`/`SIOCSIFFLAGS` interface up/down control.

use std::collections::HashMap;
use std::ffi::CString;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::nl80211_consts::*;
use crate::nl80211_packet::{merge_split_wiphy_packets, NlaSlice, NlPacket, NlPacketBuilder};
use crate::parcelables::{NativeScanResult, RadioChainInfo};
use crate::simd_neon::{bssid_hash_crc32c, extract_ssid_from_ies, ssid_hash_crc32c};

const RECEIVE_BUFFER_SIZE: usize = 32 * 1024;
const NETLINK_TIMEOUT_MS: i32 = 4000;
const BROADCAST_SEQ: u32 = 0;
const MAX_NETLINK_DUMP_PACKETS: usize = 4096;
const MAX_SCAN_RESULTS: usize = 1024;
const MAX_IE_BLOB_LEN: usize = 8192;
const MAX_RADIO_CHAINS: usize = 16;

// Frequency band bounds (MHz) matching wificond/net/netlink_utils.cpp
const FREQ_2G_LO: u32 = 2400;
const FREQ_2G_HI: u32 = 2500;
const FREQ_5G_LO: u32 = 5000;
const FREQ_5G_HI: u32 = 5885;
const FREQ_6G_LO: u32 = 5925;
const FREQ_6G_HI: u32 = 7125;
const FREQ_60G_LO: u32 = 58320;
const FREQ_60G_HI: u32 = 70200;

const VHT_160MHZ_MASK: u32 = 0x4;
const VHT_80P80MHZ_MASK: u32 = 0x8;
const HE_160MHZ_MASK: u8 = 0x8;
const HE_80P80MHZ_MASK: u8 = 0x10;
const EHT_320MHZ_MASK: u8 = 0x2;

/// Zero-leak RAII wrapper around a Linux file descriptor.
#[derive(Debug)]
pub struct OwnedFd {
    fd: RawFd,
}

impl OwnedFd {
    #[inline]
    pub fn from_raw(fd: RawFd) -> Option<Self> {
        if fd >= 0 {
            Some(Self { fd })
        } else {
            None
        }
    }

    #[inline]
    pub fn as_raw(&self) -> RawFd {
        self.fd
    }
}

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
            self.fd = -1;
        }
    }
}

/// Kernel interface descriptor from `NL80211_CMD_NEW_INTERFACE`.
#[derive(Debug, Clone)]
pub struct InterfaceInfo {
    pub if_index: u32,
    pub wiphy_index: u32,
    pub name: String,
    pub mac_address: [u8; 6],
}

/// Parsed wiphy band frequencies & PHY capabilities.
#[derive(Debug, Clone)]
pub struct BandInfo {
    pub band_2g: Vec<i32>,
    pub band_5g: Vec<i32>,
    pub band_dfs: Vec<i32>,
    pub band_6g: Vec<i32>,
    pub band_60g: Vec<i32>,
    pub is_80211n_supported: bool,
    pub is_80211ac_supported: bool,
    pub is_80211ax_supported: bool,
    pub is_80211be_supported: bool,
    pub is_160_mhz_supported: bool,
    pub is_80p80_mhz_supported: bool,
    pub is_320_mhz_supported: bool,
    pub max_tx_streams: u32,
    pub max_rx_streams: u32,
}

impl Default for BandInfo {
    fn default() -> Self {
        Self {
            band_2g: Vec::new(),
            band_5g: Vec::new(),
            band_dfs: Vec::new(),
            band_6g: Vec::new(),
            band_60g: Vec::new(),
            is_80211n_supported: false,
            is_80211ac_supported: false,
            is_80211ax_supported: false,
            is_80211be_supported: false,
            is_160_mhz_supported: false,
            is_80p80_mhz_supported: false,
            is_320_mhz_supported: false,
            max_tx_streams: 1,
            max_rx_streams: 1,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ScanCapabilities {
    pub max_num_scan_ssids: u8,
    pub max_num_sched_scan_ssids: u8,
    pub max_match_sets: u8,
    pub max_num_scan_plans: u32,
    pub max_scan_plan_interval: u32,
    pub max_scan_plan_iterations: u32,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct WiphyFeatures {
    pub supports_random_mac_oneshot_scan: bool,
    pub supports_random_mac_sched_scan: bool,
    pub supports_low_span_oneshot_scan: bool,
    pub supports_low_power_oneshot_scan: bool,
    pub supports_high_accuracy_oneshot_scan: bool,
    pub supports_tx_mgmt_frame_mcs: bool,
    pub supports_ext_sched_scan_relative_rssi: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct DriverCapabilities {
    pub max_num_akms: u16,
}

impl Default for DriverCapabilities {
    fn default() -> Self {
        Self { max_num_akms: 1 }
    }
}

#[derive(Debug, Clone, Default)]
pub struct WiphyInfo {
    pub band_info: BandInfo,
    pub scan_capabilities: ScanCapabilities,
    pub wiphy_features: WiphyFeatures,
    pub driver_capabilities: DriverCapabilities,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct StationInfo {
    pub tx_packets: i32,
    pub tx_failed: i32,
    pub tx_bitrate: u32,
    pub rx_bitrate: u32,
    pub current_rssi: i8,
}

#[derive(Debug, Clone, Copy)]
pub struct SchedScanPlan {
    pub interval_ms: u32,
    pub n_iterations: u32,
}

#[derive(Debug, Clone)]
pub struct SchedScanIntervalSetting {
    pub plans: Vec<SchedScanPlan>,
    pub final_interval_ms: u32,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SchedScanReqFlags {
    pub request_random_mac: bool,
    pub request_low_power: bool,
    pub request_sched_scan_relative_rssi: bool,
}

/// Asynchronous multicast events emitted by the kernel `nl80211` subsystem.
#[derive(Debug, Clone)]
pub enum Nl80211Event {
    ScanResultsReady {
        if_index: u32,
        aborted: bool,
    },
    SchedScanResultsReady {
        if_index: u32,
        stopped: bool,
    },
    MlmeConnect {
        if_index: u32,
        bssid: [u8; 6],
        status_code: u16,
        is_timeout: bool,
    },
    MlmeAssociate {
        if_index: u32,
        bssid: [u8; 6],
        is_timeout: bool,
    },
    MlmeRoam {
        if_index: u32,
        bssid: [u8; 6],
    },
    MlmeDisconnect {
        if_index: u32,
    },
    RegDomainChanged {
        country_code: String,
    },
    StationEvent {
        if_index: u32,
        mac_address: [u8; 6],
        connected: bool,
    },
    ChannelSwitch {
        if_index: u32,
        frequency: u32,
        bandwidth: i32,
    },
    FrameTxStatus {
        if_index: u32,
        cookie: u64,
        was_acked: bool,
    },
}

pub type EventCallback = Arc<dyn Fn(Nl80211Event) + Send + Sync>;

/// Thread-safe RAII `nl80211` Netlink manager with dedicated `epoll` multicast listener.
pub struct NetlinkManager {
    sync_fd: Mutex<OwnedFd>,
    family_id: u16,
    supports_split_wiphy_dump: bool,
    seq: AtomicU32,
    running: Arc<AtomicBool>,
    wakeup_fd: Option<OwnedFd>,
    event_thread: Mutex<Option<JoinHandle<()>>>,
    event_listener: Arc<Mutex<Option<EventCallback>>>,
}

impl NetlinkManager {
    /// Creates dual Netlink sockets, discovers `nl80211` family + multicast groups,
    /// subscribes to `regulatory`, `scan`, and `mlme`, and starts the `epoll` worker thread.
    pub fn start() -> Result<Arc<Self>, String> {
        let sync_fd = create_genl_socket()?;
        let async_fd = create_genl_socket()?;
        let seq = AtomicU32::new(1);

        let (family_id, groups) = discover_nl80211_family(&sync_fd, &seq)?;

        for group_name in [
            NL80211_MULTICAST_GROUP_REG,
            NL80211_MULTICAST_GROUP_SCAN,
            NL80211_MULTICAST_GROUP_MLME,
        ] {
            if let Some(&gid) = groups.get(group_name) {
                subscribe_mcast_group(&async_fd, gid)?;
            }
        }

        let supports_split_wiphy_dump = query_protocol_features(&sync_fd, family_id, &seq)
            .map(|f| (f & NL80211_PROTOCOL_FEATURE_SPLIT_WIPHY_DUMP) != 0)
            .unwrap_or(false);

        let epoll_fd = OwnedFd::from_raw(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) })
            .ok_or_else(|| "epoll_create1 failed".to_string())?;
        let wakeup_fd =
            OwnedFd::from_raw(unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) })
                .ok_or_else(|| "eventfd failed".to_string())?;

        add_epoll_fd(&epoll_fd, async_fd.as_raw(), 1)?;
        add_epoll_fd(&epoll_fd, wakeup_fd.as_raw(), 2)?;

        let running = Arc::new(AtomicBool::new(true));
        let event_listener: Arc<Mutex<Option<EventCallback>>> = Arc::new(Mutex::new(None));

        let running_bg = Arc::clone(&running);
        let listener_bg = Arc::clone(&event_listener);
        let handle = thread::Builder::new()
            .name("wificond-nl-epoll".into())
            .spawn(move || {
                run_epoll_loop(epoll_fd, async_fd, family_id, running_bg, listener_bg);
            })
            .map_err(|e| format!("failed to spawn epoll thread: {e}"))?;

        Ok(Arc::new(Self {
            sync_fd: Mutex::new(sync_fd),
            family_id,
            supports_split_wiphy_dump,
            seq,
            running,
            wakeup_fd: Some(wakeup_fd),
            event_thread: Mutex::new(Some(handle)),
            event_listener,
        }))
    }

    pub fn set_event_listener(&self, cb: EventCallback) {
        if let Ok(mut guard) = self.event_listener.lock() {
            *guard = Some(cb);
        }
    }

    pub fn shutdown(&self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(ref wfd) = self.wakeup_fd {
            let val: u64 = 1;
            unsafe {
                libc::write(
                    wfd.as_raw(),
                    &val as *const u64 as *const libc::c_void,
                    std::mem::size_of::<u64>(),
                );
            }
        }
        if let Ok(mut guard) = self.event_thread.lock() {
            if let Some(h) = guard.take() {
                let _ = h.join();
            }
        }
        if let Ok(mut listener) = self.event_listener.lock() {
            *listener = None;
        }
    }

    fn next_seq(&self) -> u32 {
        loop {
            let s = self.seq.fetch_add(1, Ordering::Relaxed);
            if s != BROADCAST_SEQ {
                return s;
            }
        }
    }

    fn send_and_recv(&self, payload: &[u8], expected_seq: u32) -> Result<Vec<NlPacket>, i32> {
        let fd = self.sync_fd.lock().map_err(|_| libc::EIO)?;
        send_and_recv_on_fd(&fd, payload, expected_seq)
    }

    fn send_and_get_ack_or_err(&self, payload: &[u8], expected_seq: u32) -> Result<i32, i32> {
        let pkts = self.send_and_recv(payload, expected_seq)?;
        let pkt = pkts.into_iter().next().ok_or(libc::EPROTO)?;
        if pkt.msg_type == NLMSG_ERROR {
            Ok(pkt.error_code)
        } else {
            Err(libc::EPROTO)
        }
    }

    pub fn get_wiphy_index(&self, iface_name: Option<&str>) -> Option<u32> {
        let if_idx = match iface_name {
            Some(name) if !name.is_empty() => {
                let c = CString::new(name).ok()?;
                let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
                if idx == 0 {
                    return None;
                }
                Some(idx)
            }
            _ => None,
        };

        for _attempt in 0..2 {
            let seq = self.next_seq();
            let mut b = NlPacketBuilder::new(
                self.family_id,
                NL80211_CMD_GET_WIPHY,
                seq,
                unsafe { libc::getpid() as u32 },
                NLM_F_DUMP,
            );
            if let Some(idx) = if_idx {
                b.put_u32(NL80211_ATTR_IFINDEX, idx);
            }
            if let Ok(pkts) = self.send_and_recv(&b.finish(), seq) {
                for pkt in pkts {
                    if pkt.msg_type == self.family_id && pkt.cmd == NL80211_CMD_NEW_WIPHY {
                        if let Some(wiphy) = pkt.attrs().get_u32(NL80211_ATTR_WIPHY) {
                            return Some(wiphy);
                        }
                    }
                }
            }
        }
        None
    }

    pub fn get_interfaces(&self, wiphy_index: u32) -> Option<Vec<InterfaceInfo>> {
        let seq = self.next_seq();
        let mut b = NlPacketBuilder::new(
            self.family_id,
            NL80211_CMD_GET_INTERFACE,
            seq,
            unsafe { libc::getpid() as u32 },
            NLM_F_DUMP,
        );
        b.put_u32(NL80211_ATTR_WIPHY, wiphy_index);
        let pkts = self.send_and_recv(&b.finish(), seq).ok()?;
        let mut out = Vec::new();
        for pkt in pkts {
            if pkt.msg_type != self.family_id || pkt.cmd != NL80211_CMD_NEW_INTERFACE {
                continue;
            }
            let a = pkt.attrs();
            let Some(if_index) = a.get_u32(NL80211_ATTR_IFINDEX) else {
                continue;
            };
            let Some(name) = a.get_string(NL80211_ATTR_IFNAME) else {
                continue;
            };
            let Some(mac_address) = a.get_mac(NL80211_ATTR_MAC) else {
                continue;
            };
            out.push(InterfaceInfo {
                if_index,
                wiphy_index,
                name,
                mac_address,
            });
        }
        if out.is_empty() {
            None
        } else {
            Some(out)
        }
    }

    pub fn get_wiphy_info(&self, wiphy_index: u32) -> Option<WiphyInfo> {
        let mut pkts = Vec::new();
        for _attempt in 0..2 {
            let seq = self.next_seq();
            let extra = if self.supports_split_wiphy_dump {
                NLM_F_DUMP
            } else {
                0
            };
            let mut b = NlPacketBuilder::new(
                self.family_id,
                NL80211_CMD_GET_WIPHY,
                seq,
                unsafe { libc::getpid() as u32 },
                extra,
            );
            b.put_u32(NL80211_ATTR_WIPHY, wiphy_index);
            if self.supports_split_wiphy_dump {
                b.put_flag(NL80211_ATTR_SPLIT_WIPHY_DUMP);
            }
            if let Ok(resp) = self.send_and_recv(&b.finish(), seq) {
                pkts = resp;
                break;
            }
        }
        if pkts.is_empty() {
            return None;
        }
        let merged = if self.supports_split_wiphy_dump {
            merge_split_wiphy_packets(&pkts)
        } else {
            pkts
        };

        for pkt in &merged {
            if pkt.attrs().get_u32(NL80211_ATTR_WIPHY) != Some(wiphy_index) {
                continue;
            }
            if let Some(info) = parse_wiphy_info_from_packet(pkt) {
                return Some(info);
            }
        }
        None
    }

    pub fn get_country_code(&self, wiphy_index: u32) -> Option<String> {
        let seq = self.next_seq();
        let mut b = NlPacketBuilder::new(
            self.family_id,
            NL80211_CMD_GET_REG,
            seq,
            unsafe { libc::getpid() as u32 },
            0,
        );
        b.put_u32(NL80211_ATTR_WIPHY, wiphy_index);
        let pkts = self.send_and_recv(&b.finish(), seq).ok()?;
        let pkt = pkts.into_iter().next()?;
        if pkt.msg_type == NLMSG_ERROR {
            return None;
        }
        pkt.attrs().get_string(NL80211_ATTR_REG_ALPHA2)
    }

    pub fn get_station_info(&self, if_index: u32, mac: &[u8; 6]) -> Option<StationInfo> {
        let seq = self.next_seq();
        let mut b = NlPacketBuilder::new(
            self.family_id,
            NL80211_CMD_GET_STATION,
            seq,
            unsafe { libc::getpid() as u32 },
            0,
        );
        b.put_u32(NL80211_ATTR_IFINDEX, if_index);
        b.put_mac(NL80211_ATTR_MAC, mac);
        let pkts = self.send_and_recv(&b.finish(), seq).ok()?;
        let pkt = pkts.into_iter().next()?;
        if pkt.msg_type == NLMSG_ERROR || pkt.cmd != NL80211_CMD_NEW_STATION {
            return None;
        }
        let sta = pkt.attrs().get_nested(NL80211_ATTR_STA_INFO)?;
        let tx_packets = sta.get_i32(NL80211_STA_INFO_TX_PACKETS)?;
        let tx_failed = sta.get_i32(NL80211_STA_INFO_TX_FAILED)?;
        let current_rssi = sta.get_i8(NL80211_STA_INFO_SIGNAL)?;
        let tx_bitrate = sta
            .get_nested(NL80211_STA_INFO_TX_BITRATE)
            .and_then(|n| n.get_u32(NL80211_RATE_INFO_BITRATE32))
            .unwrap_or(0);
        let rx_bitrate = sta
            .get_nested(NL80211_STA_INFO_RX_BITRATE)
            .and_then(|n| n.get_u32(NL80211_RATE_INFO_BITRATE32))
            .unwrap_or(0);
        Some(StationInfo {
            tx_packets,
            tx_failed,
            tx_bitrate,
            rx_bitrate,
            current_rssi,
        })
    }

    pub fn send_mgmt_frame(&self, if_index: u32, frame: &[u8]) -> Option<u64> {
        let seq = self.next_seq();
        let mut b = NlPacketBuilder::new(
            self.family_id,
            NL80211_CMD_FRAME,
            seq,
            unsafe { libc::getpid() as u32 },
            0,
        );
        b.put_u32(NL80211_ATTR_IFINDEX, if_index);
        b.put_attr(NL80211_ATTR_FRAME, frame);
        let pkts = self.send_and_recv(&b.finish(), seq).ok()?;
        let pkt = pkts.into_iter().next()?;
        if pkt.msg_type == NLMSG_ERROR {
            return None;
        }
        pkt.attrs().get_u64(NL80211_ATTR_COOKIE)
    }

    pub fn get_scan_results(&self, if_index: u32) -> Option<Vec<NativeScanResult>> {
        let seq = self.next_seq();
        let mut b = NlPacketBuilder::new(
            self.family_id,
            NL80211_CMD_GET_SCAN,
            seq,
            unsafe { libc::getpid() as u32 },
            NLM_F_DUMP,
        );
        b.put_u32(NL80211_ATTR_IFINDEX, if_index);
        let pkts = self.send_and_recv(&b.finish(), seq).ok()?;
        let mut results = Vec::new();
        for pkt in &pkts {
            if results.len() >= MAX_SCAN_RESULTS {
                break;
            }
            if pkt.msg_type != self.family_id || pkt.cmd != NL80211_CMD_NEW_SCAN_RESULTS {
                continue;
            }
            if pkt.attrs().get_u32(NL80211_ATTR_IFINDEX) != Some(if_index) {
                continue;
            }
            if let Some(res) = parse_scan_result_from_packet(pkt) {
                results.push(res);
            }
        }
        Some(results)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn trigger_scan(
        &self,
        if_index: u32,
        request_random_mac: bool,
        scan_type: i32,
        enable_6ghz_rnr: bool,
        ssids: &[Vec<u8>],
        freqs: &[u32],
        vendor_ies: &[u8],
    ) -> Result<(), i32> {
        let seq = self.next_seq();
        let mut b = NlPacketBuilder::new(
            self.family_id,
            NL80211_CMD_TRIGGER_SCAN,
            seq,
            unsafe { libc::getpid() as u32 },
            NLM_F_ACK,
        );
        b.put_u32(NL80211_ATTR_IFINDEX, if_index);
        b.put_nested(NL80211_ATTR_SCAN_SSIDS, |n| {
            for (i, ssid) in ssids.iter().enumerate() {
                n.put_attr(i as u16, ssid);
            }
        });
        if !freqs.is_empty() {
            b.put_nested(NL80211_ATTR_SCAN_FREQUENCIES, |n| {
                for (i, &freq) in freqs.iter().enumerate() {
                    n.put_u32(i as u16, freq);
                }
            });
        }
        let mut flags: u32 = 0;
        if request_random_mac {
            flags |= NL80211_SCAN_FLAG_RANDOM_ADDR;
        }
        match scan_type {
            SCAN_TYPE_LOW_SPAN => flags |= NL80211_SCAN_FLAG_LOW_SPAN,
            SCAN_TYPE_LOW_POWER => flags |= NL80211_SCAN_FLAG_LOW_POWER,
            SCAN_TYPE_HIGH_ACCURACY => flags |= NL80211_SCAN_FLAG_HIGH_ACCURACY,
            _ => {}
        }
        if enable_6ghz_rnr {
            flags |= NL80211_SCAN_FLAG_COLOCATED_6GHZ;
        }
        if flags != 0 {
            b.put_u32(NL80211_ATTR_SCAN_FLAGS, flags);
        }
        if !vendor_ies.is_empty() {
            b.put_attr(NL80211_ATTR_IE, vendor_ies);
        }

        let err = self.send_and_get_ack_or_err(&b.finish(), seq)?;
        if err == 0 {
            Ok(())
        } else {
            Err(err)
        }
    }

    pub fn abort_scan(&self, if_index: u32) -> bool {
        let seq = self.next_seq();
        let mut b = NlPacketBuilder::new(
            self.family_id,
            NL80211_CMD_ABORT_SCAN,
            seq,
            unsafe { libc::getpid() as u32 },
            NLM_F_ACK,
        );
        b.put_u32(NL80211_ATTR_IFINDEX, if_index);
        matches!(self.send_and_get_ack_or_err(&b.finish(), seq), Ok(0))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_scheduled_scan(
        &self,
        if_index: u32,
        interval_setting: &SchedScanIntervalSetting,
        rssi_threshold_2g: i32,
        rssi_threshold_5g: i32,
        req_flags: SchedScanReqFlags,
        scan_ssids: &[Vec<u8>],
        match_ssids: &[Vec<u8>],
        freqs: &[u32],
    ) -> Result<(), i32> {
        let seq = self.next_seq();
        let mut b = NlPacketBuilder::new(
            self.family_id,
            NL80211_CMD_START_SCHED_SCAN,
            seq,
            unsafe { libc::getpid() as u32 },
            NLM_F_ACK,
        );
        b.put_nested(NL80211_ATTR_SCHED_SCAN_MATCH, |n| {
            for (i, ssid) in match_ssids.iter().enumerate() {
                n.put_nested(i as u16, |g| {
                    g.put_attr(NL80211_SCHED_SCAN_MATCH_ATTR_SSID, ssid);
                    g.put_i32(NL80211_SCHED_SCAN_MATCH_ATTR_RSSI, rssi_threshold_5g);
                });
            }
        });
        if req_flags.request_sched_scan_relative_rssi {
            // struct nl80211_bss_select_rssi_adjust { __u8 band; __s8 delta; }
            let delta = (rssi_threshold_2g - rssi_threshold_5g).clamp(-128, 127) as i8;
            let raw = [NL80211_BAND_2GHZ as u8, delta as u8];
            b.put_attr(NL80211_ATTR_SCHED_SCAN_RSSI_ADJUST, &raw);
        }
        b.put_u32(NL80211_ATTR_IFINDEX, if_index);
        b.put_nested(NL80211_ATTR_SCAN_SSIDS, |n| {
            for (i, ssid) in scan_ssids.iter().enumerate() {
                n.put_attr(i as u16, ssid);
            }
        });
        if !freqs.is_empty() {
            b.put_nested(NL80211_ATTR_SCAN_FREQUENCIES, |n| {
                for (i, &freq) in freqs.iter().enumerate() {
                    n.put_u32(i as u16, freq);
                }
            });
        }
        if !interval_setting.plans.is_empty() {
            b.put_nested(NL80211_ATTR_SCHED_SCAN_PLANS, |n| {
                for (i, plan) in interval_setting.plans.iter().enumerate() {
                    n.put_nested((i + 1) as u16, |p| {
                        p.put_u32(NL80211_SCHED_SCAN_PLAN_INTERVAL, plan.interval_ms / 1000);
                        p.put_u32(NL80211_SCHED_SCAN_PLAN_ITERATIONS, plan.n_iterations);
                    });
                }
                let last_idx = (interval_setting.plans.len() + 1) as u16;
                n.put_nested(last_idx, |p| {
                    p.put_u32(
                        NL80211_SCHED_SCAN_PLAN_INTERVAL,
                        interval_setting.final_interval_ms / 1000,
                    );
                });
            });
        } else {
            b.put_u32(
                NL80211_ATTR_SCHED_SCAN_INTERVAL,
                interval_setting.final_interval_ms,
            );
        }
        let mut scan_flags: u32 = 0;
        if req_flags.request_random_mac {
            scan_flags |= NL80211_SCAN_FLAG_RANDOM_ADDR;
        }
        if req_flags.request_low_power {
            scan_flags |= NL80211_SCAN_FLAG_LOW_POWER;
        }
        if scan_flags != 0 {
            b.put_u32(NL80211_ATTR_SCAN_FLAGS, scan_flags);
        }

        let err = self.send_and_get_ack_or_err(&b.finish(), seq)?;
        if err == 0 {
            Ok(())
        } else {
            Err(err)
        }
    }

    pub fn stop_scheduled_scan(&self, if_index: u32) -> bool {
        let seq = self.next_seq();
        let mut b = NlPacketBuilder::new(
            self.family_id,
            NL80211_CMD_STOP_SCHED_SCAN,
            seq,
            unsafe { libc::getpid() as u32 },
            NLM_F_ACK,
        );
        b.put_u32(NL80211_ATTR_IFINDEX, if_index);
        matches!(self.send_and_get_ack_or_err(&b.finish(), seq), Ok(0))
    }
}

impl Drop for NetlinkManager {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Sets a Linux network interface `IFF_UP` flag via RAII `AF_INET` ioctl socket.
pub fn set_interface_up_state(iface_name: &str, up: bool) -> bool {
    let Some(sock) = OwnedFd::from_raw(unsafe {
        libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0)
    }) else {
        return false;
    };
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    let bytes = iface_name.as_bytes();
    let max_len = ifr.ifr_name.len().saturating_sub(1);
    if bytes.is_empty() || bytes.len() > max_len {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        ifr.ifr_name[i] = b as libc::c_char;
    }
    unsafe {
        if libc::ioctl(sock.as_raw(), libc::SIOCGIFFLAGS as _, &mut ifr) < 0 {
            return false;
        }
        if up {
            ifr.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
        } else {
            ifr.ifr_ifru.ifru_flags &= !(libc::IFF_UP as libc::c_short);
        }
        libc::ioctl(sock.as_raw(), libc::SIOCSIFFLAGS as _, &mut ifr) == 0
    }
}

// -----------------------------------------------------------------------------
// Pure parsing helpers (unit-testable on host & device)
// -----------------------------------------------------------------------------

pub fn parse_scan_result_from_packet(pkt: &NlPacket) -> Option<NativeScanResult> {
    if pkt.cmd != NL80211_CMD_NEW_SCAN_RESULTS {
        return None;
    }
    let bss = pkt.attrs().get_nested(NL80211_ATTR_BSS)?;
    let bssid = bss.get_mac(NL80211_BSS_BSSID)?;
    let frequency = bss.get_u32(NL80211_BSS_FREQUENCY)?;
    let ie = bss.get_bytes(NL80211_BSS_INFORMATION_ELEMENTS)?;
    if ie.len() > MAX_IE_BLOB_LEN {
        return None;
    }
    let ssid_slice = extract_ssid_from_ies(ie)?;
    let tsf = parse_bss_timestamp(bss)?;
    let signal_mbm = bss.get_i32(NL80211_BSS_SIGNAL_MBM)?;
    let capability = bss.get_u16(NL80211_BSS_CAPABILITY)?;
    let associated = matches!(
        bss.get_u32(NL80211_BSS_STATUS),
        Some(NL80211_BSS_STATUS_AUTHENTICATED | NL80211_BSS_STATUS_ASSOCIATED)
    );
    let mut radio_chain_infos = Vec::new();
    if let Some(chain_nested) = bss.get_nested(NL80211_BSS_CHAIN_SIGNAL) {
        for attr in chain_nested.iter().take(MAX_RADIO_CHAINS) {
            if let Some(level) = attr.as_i8() {
                radio_chain_infos.push(RadioChainInfo {
                    chain_id: attr.attr_id() as i32,
                    level: level as i32,
                });
            }
        }
    }
    let bssid_crc32c = bssid_hash_crc32c(&bssid);
    let ssid_crc32c = ssid_hash_crc32c(ssid_slice);

    Some(NativeScanResult {
        ssid: ssid_slice.to_vec(),
        bssid,
        info_element: ie.to_vec(),
        frequency,
        signal_mbm,
        tsf,
        capability,
        associated,
        radio_chain_infos,
        bssid_crc32c,
        ssid_crc32c,
    })
}

fn parse_bss_timestamp(bss: NlaSlice<'_>) -> Option<u64> {
    if let Some(ns) = bss.get_u64(NL80211_BSS_LAST_SEEN_BOOTTIME) {
        return Some(ns / 1000);
    }
    let mut tsf = bss.get_u64(NL80211_BSS_TSF)?;
    if let Some(beacon_tsf) = bss.get_u64(NL80211_BSS_BEACON_TSF) {
        tsf = tsf.max(beacon_tsf);
    }
    Some(tsf)
}

pub fn parse_wiphy_info_from_packet(pkt: &NlPacket) -> Option<WiphyInfo> {
    if pkt.cmd != NL80211_CMD_NEW_WIPHY {
        return None;
    }
    let attrs = pkt.attrs();
    let band_info = parse_band_info(attrs)?;
    let scan_capabilities = parse_scan_capabilities(attrs)?;
    let feature_flags = attrs.get_u32(NL80211_ATTR_FEATURE_FLAGS)?;
    let ext_features = attrs.get_bytes(NL80211_ATTR_EXT_FEATURES).unwrap_or(&[]);
    let wiphy_features = WiphyFeatures {
        supports_random_mac_oneshot_scan: (feature_flags & NL80211_FEATURE_SCAN_RANDOM_MAC_ADDR)
            != 0,
        supports_random_mac_sched_scan: (feature_flags
            & NL80211_FEATURE_SCHED_SCAN_RANDOM_MAC_ADDR)
            != 0,
        supports_low_span_oneshot_scan: is_ext_feature_set(
            ext_features,
            NL80211_EXT_FEATURE_LOW_SPAN_SCAN,
        ),
        supports_low_power_oneshot_scan: is_ext_feature_set(
            ext_features,
            NL80211_EXT_FEATURE_LOW_POWER_SCAN,
        ),
        supports_high_accuracy_oneshot_scan: is_ext_feature_set(
            ext_features,
            NL80211_EXT_FEATURE_HIGH_ACCURACY_SCAN,
        ),
        supports_tx_mgmt_frame_mcs: false,
        supports_ext_sched_scan_relative_rssi: is_ext_feature_set(
            ext_features,
            NL80211_EXT_FEATURE_SCHED_SCAN_RELATIVE_RSSI,
        ),
    };
    let max_num_akms = attrs.get_u16(NL80211_ATTR_MAX_NUM_AKM_SUITES).unwrap_or(1);
    Some(WiphyInfo {
        band_info,
        scan_capabilities,
        wiphy_features,
        driver_capabilities: DriverCapabilities { max_num_akms },
    })
}

#[inline]
fn is_ext_feature_set(bytes: &[u8], bit_idx: usize) -> bool {
    let byte_pos = bit_idx / 8;
    let bit_pos = bit_idx % 8;
    bytes
        .get(byte_pos)
        .map(|&b| (b & (1u8 << bit_pos)) != 0)
        .unwrap_or(false)
}

fn parse_scan_capabilities(attrs: NlaSlice<'_>) -> Option<ScanCapabilities> {
    Some(ScanCapabilities {
        max_num_scan_ssids: attrs.get_u8(NL80211_ATTR_MAX_NUM_SCAN_SSIDS)?,
        max_num_sched_scan_ssids: attrs.get_u8(NL80211_ATTR_MAX_NUM_SCHED_SCAN_SSIDS)?,
        max_match_sets: attrs.get_u8(NL80211_ATTR_MAX_MATCH_SETS)?,
        max_num_scan_plans: attrs
            .get_u32(NL80211_ATTR_MAX_NUM_SCHED_SCAN_PLANS)
            .unwrap_or(0),
        max_scan_plan_interval: attrs
            .get_u32(NL80211_ATTR_MAX_SCAN_PLAN_INTERVAL)
            .unwrap_or(0),
        max_scan_plan_iterations: attrs
            .get_u32(NL80211_ATTR_MAX_SCAN_PLAN_ITERATIONS)
            .unwrap_or(0),
    })
}

fn parse_band_info(attrs: NlaSlice<'_>) -> Option<BandInfo> {
    let bands_attr = attrs.get_nested(NL80211_ATTR_WIPHY_BANDS)?;
    let mut info = BandInfo::default();
    for band_item in bands_attr.iter() {
        let band = band_item.nested();
        if let Some(freqs_attr) = band.get_nested(NL80211_BAND_ATTR_FREQS) {
            for freq_item in freqs_attr.iter() {
                let freq = freq_item.nested();
                let Some(mhz) = freq.get_u32(NL80211_FREQUENCY_ATTR_FREQ) else {
                    continue;
                };
                if freq.has(NL80211_FREQUENCY_ATTR_DISABLED) {
                    continue;
                }
                if mhz > FREQ_2G_LO && mhz < FREQ_2G_HI {
                    info.band_2g.push(mhz as i32);
                } else if mhz > FREQ_5G_LO && mhz <= FREQ_5G_HI {
                    let is_dfs = matches!(
                        freq.get_u32(NL80211_FREQUENCY_ATTR_DFS_STATE),
                        Some(NL80211_DFS_AVAILABLE | NL80211_DFS_USABLE)
                    );
                    if is_dfs || freq.has(NL80211_FREQUENCY_ATTR_NO_IR) {
                        info.band_dfs.push(mhz as i32);
                    } else {
                        info.band_5g.push(mhz as i32);
                    }
                } else if mhz > FREQ_6G_LO && mhz < FREQ_6G_HI {
                    info.band_6g.push(mhz as i32);
                } else if (FREQ_60G_LO..FREQ_60G_HI).contains(&mhz) {
                    info.band_60g.push(mhz as i32);
                }
            }
        }
        if band.has(NL80211_BAND_ATTR_HT_CAPA) {
            info.is_80211n_supported = true;
        }
        if let Some(vht_cap) = band.get_u32(NL80211_BAND_ATTR_VHT_CAPA) {
            info.is_80211ac_supported = true;
            if (vht_cap & VHT_160MHZ_MASK) != 0 {
                info.is_160_mhz_supported = true;
            }
            if (vht_cap & VHT_80P80MHZ_MASK) != 0 {
                info.is_80p80_mhz_supported = true;
            }
        }
        if let Some(ht_mcs) = band.get_bytes(NL80211_BAND_ATTR_HT_MCS_SET) {
            if ht_mcs.len() >= 16 {
                let (tx, rx) = parse_ht_mcs_set(ht_mcs);
                info.max_tx_streams = info.max_tx_streams.max(tx);
                info.max_rx_streams = info.max_rx_streams.max(rx);
            }
        }
        if let Some(vht_mcs) = band.get_bytes(NL80211_BAND_ATTR_VHT_MCS_SET) {
            if vht_mcs.len() >= 8 {
                let rx_map = u16::from_le_bytes([vht_mcs[0], vht_mcs[1]]);
                let tx_map = u16::from_le_bytes([vht_mcs[4], vht_mcs[5]]);
                info.max_rx_streams = info.max_rx_streams.max(parse_mcs_map(rx_map));
                info.max_tx_streams = info.max_tx_streams.max(parse_mcs_map(tx_map));
            }
        }
        if let Some(iftype_data) = band.get_nested(NL80211_BAND_ATTR_IFTYPE_DATA) {
            if let Some(first) = iftype_data.iter().next() {
                let entry = first.nested();
                if let Some(he_phy) = entry.get_bytes(NL80211_BAND_IFTYPE_ATTR_HE_CAP_PHY) {
                    info.is_80211ax_supported = true;
                    if he_phy.len() >= 9 {
                        if (he_phy[0] & HE_160MHZ_MASK) != 0 {
                            info.is_160_mhz_supported = true;
                        }
                        if (he_phy[0] & HE_80P80MHZ_MASK) != 0 {
                            info.is_80p80_mhz_supported = true;
                        }
                    }
                }
                if let Some(he_mcs) = entry.get_bytes(NL80211_BAND_IFTYPE_ATTR_HE_CAP_MCS_SET) {
                    if he_mcs.len() >= 4 {
                        let rx_map = u16::from_le_bytes([he_mcs[0], he_mcs[1]]);
                        let tx_map = u16::from_le_bytes([he_mcs[2], he_mcs[3]]);
                        info.max_rx_streams = info.max_rx_streams.max(parse_mcs_map(rx_map));
                        info.max_tx_streams = info.max_tx_streams.max(parse_mcs_map(tx_map));
                    }
                }
                if let Some(eht_phy) = entry.get_bytes(NL80211_BAND_IFTYPE_ATTR_EHT_CAP_PHY) {
                    info.is_80211be_supported = true;
                    if eht_phy.len() >= 8 && (eht_phy[0] & EHT_320MHZ_MASK) != 0 {
                        info.is_320_mhz_supported = true;
                    }
                }
            }
        }
    }
    Some(info)
}

/// Parses 802.11n HT MCS set into `(max_tx_streams, max_rx_streams)`.
pub fn parse_ht_mcs_set(ht_mcs: &[u8]) -> (u32, u32) {
    if ht_mcs.len() < 13 {
        return (1, 1);
    }
    let mut max_rx = 1u32;
    for i in (1..=4).rev() {
        if ht_mcs[i - 1] > 0 {
            max_rx = i as u32;
            break;
        }
    }
    let mut max_tx = max_rx;
    let tx_flags = ht_mcs[12];
    if (tx_flags & 0x1) != 0 && ((tx_flags >> 1) & 0x1) != 0 {
        max_tx = (((tx_flags >> 2) & 0x3) + 1) as u32;
    }
    (max_tx, max_rx)
}

/// Parses 16-bit VHT/HE MCS map into max supported spatial streams (1..=8).
pub fn parse_mcs_map(mcs_map: u16) -> u32 {
    for i in (1..=8u32).rev() {
        let code = (mcs_map >> ((i - 1) * 2)) & 0x3;
        if code != 0x3 {
            return i;
        }
    }
    1
}

// -----------------------------------------------------------------------------
// Low-level Netlink & epoll helpers
// -----------------------------------------------------------------------------

fn create_genl_socket() -> Result<OwnedFd, String> {
    let raw = unsafe {
        libc::socket(
            libc::PF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            NETLINK_GENERIC,
        )
    };
    let fd = OwnedFd::from_raw(raw).ok_or_else(|| "socket(NETLINK_GENERIC) failed".to_string())?;

    let buf_sz = RECEIVE_BUFFER_SIZE as libc::c_int;
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUFFORCE,
            &buf_sz as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        unsafe {
            libc::setsockopt(
                fd.as_raw(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &buf_sz as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }

    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let bind_rc = unsafe {
        libc::bind(
            fd.as_raw(),
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if bind_rc < 0 {
        return Err("bind(AF_NETLINK) failed".to_string());
    }
    Ok(fd)
}

fn subscribe_mcast_group(fd: &OwnedFd, group_id: u32) -> Result<(), String> {
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw(),
            SOL_NETLINK,
            NETLINK_ADD_MEMBERSHIP,
            &group_id as *const u32 as *const libc::c_void,
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(format!("NETLINK_ADD_MEMBERSHIP({group_id}) failed"))
    } else {
        Ok(())
    }
}

fn add_epoll_fd(epoll_fd: &OwnedFd, target_fd: RawFd, token: u64) -> Result<(), String> {
    let mut ev = libc::epoll_event {
        events: libc::EPOLLIN as u32,
        u64: token,
    };
    let rc = unsafe {
        libc::epoll_ctl(
            epoll_fd.as_raw(),
            libc::EPOLL_CTL_ADD,
            target_fd,
            &mut ev as *mut libc::epoll_event,
        )
    };
    if rc < 0 {
        Err(format!("epoll_ctl(ADD, {target_fd}) failed"))
    } else {
        Ok(())
    }
}

fn send_and_recv_on_fd(fd: &OwnedFd, payload: &[u8], expected_seq: u32) -> Result<Vec<NlPacket>, i32> {
    let mut dst: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    dst.nl_family = libc::AF_NETLINK as libc::sa_family_t;

    let sent = loop {
        let r = unsafe {
            libc::sendto(
                fd.as_raw(),
                payload.as_ptr() as *const libc::c_void,
                payload.len(),
                0,
                &dst as *const libc::sockaddr_nl as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if r < 0 {
            let err = last_errno();
            if err == libc::EINTR {
                continue;
            }
            return Err(err);
        }
        break r;
    };
    if sent < 0 {
        return Err(libc::EIO);
    }

    let mut out = Vec::new();
    let mut buf = vec![0u8; RECEIVE_BUFFER_SIZE];
    let deadline = Instant::now() + Duration::from_millis(NETLINK_TIMEOUT_MS as u64);

    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(libc::ETIMEDOUT);
        }
        let mut pfd = libc::pollfd {
            fd: fd.as_raw(),
            events: libc::POLLIN,
            revents: 0,
        };
        let pr = unsafe { libc::poll(&mut pfd, 1, rem.as_millis().min(i32::MAX as u128) as i32) };
        if pr < 0 {
            let err = last_errno();
            if err == libc::EINTR {
                continue;
            }
            return Err(err);
        }
        if pr == 0 {
            return Err(libc::ETIMEDOUT);
        }
        let n = unsafe { libc::read(fd.as_raw(), buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n <= 0 {
            return Err(last_errno());
        }
        let pkts = NlPacket::parse_datagram(&buf[..n as usize]);
        for pkt in pkts {
            if pkt.seq != expected_seq {
                continue;
            }
            if pkt.msg_type == NLMSG_DONE || pkt.msg_type == NLMSG_NOOP {
                return Ok(out);
            }
            if pkt.msg_type == NLMSG_OVERRUN {
                return Err(libc::ENOBUFS);
            }
            let multi = pkt.is_multi();
            if out.len() < MAX_NETLINK_DUMP_PACKETS {
                out.push(pkt);
            }
            if !multi {
                return Ok(out);
            }
        }
    }
}

fn discover_nl80211_family(
    sync_fd: &OwnedFd,
    seq_gen: &AtomicU32,
) -> Result<(u16, HashMap<String, u32>), String> {
    let seq = seq_gen.fetch_add(1, Ordering::Relaxed);
    let mut b = NlPacketBuilder::new(
        GENL_ID_CTRL,
        CTRL_CMD_GETFAMILY,
        seq,
        unsafe { libc::getpid() as u32 },
        0,
    );
    b.put_cstr(CTRL_ATTR_FAMILY_NAME, NL80211_GENL_NAME);
    let pkts = send_and_recv_on_fd(sync_fd, &b.finish(), seq)
        .map_err(|e| format!("CTRL_CMD_GETFAMILY failed: errno {e}"))?;
    let pkt = pkts
        .into_iter()
        .find(|p| p.msg_type == GENL_ID_CTRL && p.cmd == CTRL_CMD_NEWFAMILY)
        .ok_or_else(|| "missing CTRL_CMD_NEWFAMILY response".to_string())?;

    let attrs = pkt.attrs();
    let family_id = attrs
        .get_u16(CTRL_ATTR_FAMILY_ID)
        .ok_or_else(|| "missing CTRL_ATTR_FAMILY_ID".to_string())?;
    let mut groups = HashMap::new();
    if let Some(mcast) = attrs.get_nested(CTRL_ATTR_MCAST_GROUPS) {
        for g in mcast.iter() {
            let gn = g.nested();
            if let (Some(name), Some(id)) = (
                gn.get_string(CTRL_ATTR_MCAST_GRP_NAME),
                gn.get_u32(CTRL_ATTR_MCAST_GRP_ID),
            ) {
                groups.insert(name, id);
            }
        }
    }
    Ok((family_id, groups))
}

fn query_protocol_features(sync_fd: &OwnedFd, family_id: u16, seq_gen: &AtomicU32) -> Option<u32> {
    let seq = seq_gen.fetch_add(1, Ordering::Relaxed);
    let b = NlPacketBuilder::new(
        family_id,
        NL80211_CMD_GET_PROTOCOL_FEATURES,
        seq,
        unsafe { libc::getpid() as u32 },
        0,
    );
    let pkts = send_and_recv_on_fd(sync_fd, &b.finish(), seq).ok()?;
    let pkt = pkts.into_iter().next()?;
    if pkt.msg_type == NLMSG_ERROR {
        return None;
    }
    pkt.attrs().get_u32(NL80211_ATTR_PROTOCOL_FEATURES)
}

fn run_epoll_loop(
    epoll_fd: OwnedFd,
    async_fd: OwnedFd,
    family_id: u16,
    running: Arc<AtomicBool>,
    listener: Arc<Mutex<Option<EventCallback>>>,
) {
    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 8];
    let mut buf = vec![0u8; RECEIVE_BUFFER_SIZE];

    while running.load(Ordering::Relaxed) {
        let n = unsafe {
            libc::epoll_wait(
                epoll_fd.as_raw(),
                events.as_mut_ptr(),
                events.len() as libc::c_int,
                -1,
            )
        };
        if n < 0 {
            if last_errno() == libc::EINTR {
                continue;
            }
            break;
        }
        for ev in &events[..n as usize] {
            if ev.u64 == 2 {
                // Wakeup eventfd signaled shutdown
                return;
            }
            if ev.u64 == 1 {
                let len = unsafe {
                    libc::read(
                        async_fd.as_raw(),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                    )
                };
                if len <= 0 {
                    continue;
                }
                let cb = listener.lock().ok().and_then(|g| g.clone());
                let Some(cb) = cb else { continue };
                for pkt in NlPacket::parse_datagram(&buf[..len as usize]) {
                    if pkt.msg_type != family_id || pkt.seq != BROADCAST_SEQ {
                        continue;
                    }
                    if let Some(evt) = decode_broadcast_event(&pkt) {
                        cb(evt);
                    }
                }
            }
        }
    }
}

fn decode_broadcast_event(pkt: &NlPacket) -> Option<Nl80211Event> {
    let a = pkt.attrs();
    match pkt.cmd {
        NL80211_CMD_NEW_SCAN_RESULTS | NL80211_CMD_SCAN_ABORTED => {
            let if_index = a.get_u32(NL80211_ATTR_IFINDEX)?;
            Some(Nl80211Event::ScanResultsReady {
                if_index,
                aborted: pkt.cmd == NL80211_CMD_SCAN_ABORTED,
            })
        }
        NL80211_CMD_SCHED_SCAN_RESULTS | NL80211_CMD_SCHED_SCAN_STOPPED => {
            let if_index = a.get_u32(NL80211_ATTR_IFINDEX)?;
            Some(Nl80211Event::SchedScanResultsReady {
                if_index,
                stopped: pkt.cmd == NL80211_CMD_SCHED_SCAN_STOPPED,
            })
        }
        NL80211_CMD_CONNECT => {
            let if_index = a.get_u32(NL80211_ATTR_IFINDEX)?;
            let bssid = a.get_mac(NL80211_ATTR_MAC).unwrap_or([0; 6]);
            let status_code = a.get_u16(NL80211_ATTR_STATUS_CODE).unwrap_or(0);
            let is_timeout = a.has(NL80211_ATTR_TIMED_OUT);
            Some(Nl80211Event::MlmeConnect {
                if_index,
                bssid,
                status_code,
                is_timeout,
            })
        }
        NL80211_CMD_ASSOCIATE => {
            let if_index = a.get_u32(NL80211_ATTR_IFINDEX)?;
            let bssid = a.get_mac(NL80211_ATTR_MAC).unwrap_or([0; 6]);
            let is_timeout = a.has(NL80211_ATTR_TIMED_OUT);
            Some(Nl80211Event::MlmeAssociate {
                if_index,
                bssid,
                is_timeout,
            })
        }
        NL80211_CMD_ROAM => {
            let if_index = a.get_u32(NL80211_ATTR_IFINDEX)?;
            let bssid = a.get_mac(NL80211_ATTR_MAC).unwrap_or([0; 6]);
            Some(Nl80211Event::MlmeRoam { if_index, bssid })
        }
        NL80211_CMD_DISCONNECT | NL80211_CMD_DISASSOCIATE => {
            let if_index = a.get_u32(NL80211_ATTR_IFINDEX)?;
            Some(Nl80211Event::MlmeDisconnect { if_index })
        }
        NL80211_CMD_REG_CHANGE | NL80211_CMD_WIPHY_REG_CHANGE => {
            let reg_type = a.get_u8(NL80211_ATTR_REG_TYPE)?;
            let country_code = match reg_type {
                NL80211_REGDOM_TYPE_COUNTRY => a.get_string(NL80211_ATTR_REG_ALPHA2)?,
                NL80211_REGDOM_TYPE_WORLD
                | NL80211_REGDOM_TYPE_CUSTOM_WORLD
                | NL80211_REGDOM_TYPE_INTERSECTION => String::new(),
                _ => return None,
            };
            Some(Nl80211Event::RegDomainChanged { country_code })
        }
        NL80211_CMD_NEW_STATION | NL80211_CMD_DEL_STATION => {
            let if_index = a.get_u32(NL80211_ATTR_IFINDEX)?;
            let mac_address = a.get_mac(NL80211_ATTR_MAC)?;
            Some(Nl80211Event::StationEvent {
                if_index,
                mac_address,
                connected: pkt.cmd == NL80211_CMD_NEW_STATION,
            })
        }
        NL80211_CMD_CH_SWITCH_NOTIFY => {
            let if_index = a.get_u32(NL80211_ATTR_IFINDEX)?;
            let frequency = a.get_u32(NL80211_ATTR_WIPHY_FREQ)?;
            let width = a.get_u32(NL80211_ATTR_CHANNEL_WIDTH)?;
            Some(Nl80211Event::ChannelSwitch {
                if_index,
                frequency,
                bandwidth: chan_width_to_aidl_bandwidth(width),
            })
        }
        NL80211_CMD_FRAME_TX_STATUS => {
            let if_index = a.get_u32(NL80211_ATTR_IFINDEX)?;
            let cookie = a.get_u64(NL80211_ATTR_COOKIE)?;
            let was_acked = a.has(NL80211_ATTR_ACK);
            Some(Nl80211Event::FrameTxStatus {
                if_index,
                cookie,
                was_acked,
            })
        }
        _ => None,
    }
}

#[inline]
fn last_errno() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}
