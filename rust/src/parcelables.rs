// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Wire-compatible Rust representations of `wificond`'s unstructured AIDL parcelables.
//!
//! Field order and types match the C++ `writeToParcel` / `readFromParcel` implementations
//! in `system/connectivity/wificond/` byte-for-byte so Java `WifiNl80211Manager` and C++
//! clients interoperate seamlessly.

use crate::nl80211_consts::{
    SCAN_TYPE_HIGH_ACCURACY, SCAN_TYPE_LOW_POWER, SCAN_TYPE_LOW_SPAN,
};

#[cfg(target_os = "android")]
use binder::binder_impl::BorrowedParcel;
#[cfg(target_os = "android")]
use binder::StatusCode;

/// `android.net.wifi.nl80211.DeviceWiphyCapabilities`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceWiphyCapabilities {
    pub is_80211n_supported: bool,
    pub is_80211ac_supported: bool,
    pub is_80211ax_supported: bool,
    pub is_80211be_supported: bool,
    pub is_160mhz_supported: bool,
    pub is_80p80mhz_supported: bool,
    pub is_320mhz_supported: bool,
    pub max_tx_streams: u32,
    pub max_rx_streams: u32,
    pub max_num_akms: u32,
}

impl Default for DeviceWiphyCapabilities {
    fn default() -> Self {
        Self {
            is_80211n_supported: false,
            is_80211ac_supported: false,
            is_80211ax_supported: false,
            is_80211be_supported: false,
            is_160mhz_supported: false,
            is_80p80mhz_supported: false,
            is_320mhz_supported: false,
            max_tx_streams: 1,
            max_rx_streams: 1,
            max_num_akms: 1,
        }
    }
}

#[cfg(target_os = "android")]
impl DeviceWiphyCapabilities {
    pub fn write_to_parcel(&self, parcel: &mut BorrowedParcel<'_>) -> Result<(), StatusCode> {
        parcel.write(&self.is_80211n_supported)?;
        parcel.write(&self.is_80211ac_supported)?;
        parcel.write(&self.is_80211ax_supported)?;
        parcel.write(&self.is_80211be_supported)?;
        parcel.write(&self.is_160mhz_supported)?;
        parcel.write(&self.is_80p80mhz_supported)?;
        parcel.write(&self.is_320mhz_supported)?;
        parcel.write(&(self.max_tx_streams as i32))?;
        parcel.write(&(self.max_rx_streams as i32))?;
        parcel.write(&(self.max_num_akms as i32))?;
        Ok(())
    }
}

/// `android.net.wifi.nl80211.NativeWifiClient`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeWifiClient {
    pub mac_address: Vec<u8>,
}

#[cfg(target_os = "android")]
impl NativeWifiClient {
    pub fn write_to_parcel(&self, parcel: &mut BorrowedParcel<'_>) -> Result<(), StatusCode> {
        parcel.write(self.mac_address.as_slice())
    }
}

/// `android.net.wifi.nl80211.RadioChainInfo`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RadioChainInfo {
    pub chain_id: i32,
    pub level: i32,
}

#[cfg(target_os = "android")]
impl RadioChainInfo {
    pub fn write_to_parcel(&self, parcel: &mut BorrowedParcel<'_>) -> Result<(), StatusCode> {
        parcel.write(&self.chain_id)?;
        parcel.write(&self.level)?;
        Ok(())
    }
}

/// `android.net.wifi.nl80211.NativeScanResult`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeScanResult {
    pub ssid: Vec<u8>,
    pub bssid: [u8; 6],
    pub info_element: Vec<u8>,
    pub frequency: u32,
    pub signal_mbm: i32,
    pub tsf: u64,
    pub capability: u16,
    pub associated: bool,
    pub radio_chain_infos: Vec<RadioChainInfo>,
    /// Precomputed ARMv8.1 HW CRC32C hash of `bssid` for O(1) dedup/diagnostics.
    pub bssid_crc32c: u32,
    /// Precomputed ARMv8.1 HW CRC32C hash of `ssid`.
    pub ssid_crc32c: u32,
}

#[cfg(target_os = "android")]
impl NativeScanResult {
    pub fn write_to_parcel(&self, parcel: &mut BorrowedParcel<'_>) -> Result<(), StatusCode> {
        parcel.write(self.ssid.as_slice())?;
        parcel.write(&self.bssid[..])?;
        parcel.write(self.info_element.as_slice())?;
        parcel.write(&(self.frequency as i32))?;
        parcel.write(&self.signal_mbm)?;
        parcel.write(&(self.tsf as i64))?;
        parcel.write(&(self.capability as u32 as i32))?;
        parcel.write(&(if self.associated { 1i32 } else { 0i32 }))?;
        parcel.write(&(self.radio_chain_infos.len() as i32))?;
        for info in &self.radio_chain_infos {
            parcel.write(&1i32)?;
            info.write_to_parcel(parcel)?;
        }
        Ok(())
    }
}

/// `android.net.wifi.nl80211.ChannelSettings`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelSettings {
    pub frequency: i32,
}

/// `android.net.wifi.nl80211.HiddenNetwork`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiddenNetwork {
    pub ssid: Vec<u8>,
}

/// `android.net.wifi.nl80211.SingleScanSettings`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingleScanSettings {
    pub scan_type: i32,
    pub enable_6ghz_rnr: bool,
    pub channel_settings: Vec<ChannelSettings>,
    pub hidden_networks: Vec<HiddenNetwork>,
    pub vendor_ies: Vec<u8>,
}

impl SingleScanSettings {
    #[inline]
    pub fn is_valid_scan_type(scan_type: i32) -> bool {
        matches!(
            scan_type,
            SCAN_TYPE_LOW_SPAN | SCAN_TYPE_LOW_POWER | SCAN_TYPE_HIGH_ACCURACY
        )
    }
}

#[cfg(target_os = "android")]
const MAX_SCAN_CHANNELS: usize = 1024;
#[cfg(target_os = "android")]
const MAX_HIDDEN_NETWORKS: usize = 1024;
#[cfg(target_os = "android")]
const MAX_VENDOR_IE_LEN: usize = 4096;
#[cfg(target_os = "android")]
const MAX_PNO_NETWORKS: usize = 1024;
#[cfg(target_os = "android")]
const MAX_PNO_FREQS_PER_NET: usize = 1024;

#[cfg(target_os = "android")]
impl SingleScanSettings {
    pub fn read_from_parcel(parcel: &BorrowedParcel<'_>) -> Result<Self, StatusCode> {
        let scan_type: i32 = parcel.read()?;
        if !Self::is_valid_scan_type(scan_type) {
            return Err(StatusCode::BAD_VALUE);
        }
        let enable_6ghz_rnr: bool = parcel.read()?;
        let num_channels: i32 = parcel.read()?;
        let mut channel_settings = Vec::new();
        if num_channels > 0 {
            let count = num_channels as usize;
            if count > MAX_SCAN_CHANNELS {
                return Err(StatusCode::BAD_VALUE);
            }
            channel_settings.reserve(count);
            for _ in 0..count {
                let leading: i32 = parcel.read()?;
                if leading != 1 {
                    return Err(StatusCode::BAD_VALUE);
                }
                let frequency: i32 = parcel.read()?;
                channel_settings.push(ChannelSettings { frequency });
            }
        }
        let num_hidden: i32 = parcel.read()?;
        let mut hidden_networks = Vec::new();
        if num_hidden > 0 {
            let count = num_hidden as usize;
            if count > MAX_HIDDEN_NETWORKS {
                return Err(StatusCode::BAD_VALUE);
            }
            hidden_networks.reserve(count);
            for _ in 0..count {
                let leading: i32 = parcel.read()?;
                if leading != 1 {
                    return Err(StatusCode::BAD_VALUE);
                }
                let ssid: Vec<u8> = parcel.read()?;
                hidden_networks.push(HiddenNetwork { ssid });
            }
        }
        let vendor_ies: Vec<u8> = parcel.read()?;
        if vendor_ies.len() > MAX_VENDOR_IE_LEN {
            return Err(StatusCode::BAD_VALUE);
        }
        Ok(Self {
            scan_type,
            enable_6ghz_rnr,
            channel_settings,
            hidden_networks,
            vendor_ies,
        })
    }
}

/// `android.net.wifi.nl80211.PnoNetwork`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PnoNetwork {
    pub is_hidden: bool,
    pub ssid: Vec<u8>,
    pub frequencies: Vec<i32>,
}

/// `android.net.wifi.nl80211.PnoSettings`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PnoSettings {
    pub interval_ms: i64,
    pub min_2g_rssi: i32,
    pub min_5g_rssi: i32,
    pub min_6g_rssi: i32,
    pub scan_iterations: u32,
    pub scan_interval_multiplier: u32,
    pub pno_networks: Vec<PnoNetwork>,
}

#[cfg(target_os = "android")]
impl PnoSettings {
    pub fn read_from_parcel(parcel: &BorrowedParcel<'_>) -> Result<Self, StatusCode> {
        let interval_ms: i64 = parcel.read()?;
        let min_2g_rssi: i32 = parcel.read()?;
        let min_5g_rssi: i32 = parcel.read()?;
        let min_6g_rssi: i32 = parcel.read()?;
        let scan_iterations = parcel.read::<i32>()? as u32;
        let scan_interval_multiplier = parcel.read::<i32>()? as u32;
        let num_networks: i32 = parcel.read()?;
        let mut pno_networks = Vec::new();
        if num_networks > 0 {
            let count = num_networks as usize;
            if count > MAX_PNO_NETWORKS {
                return Err(StatusCode::BAD_VALUE);
            }
            pno_networks.reserve(count);
            for _ in 0..count {
                let leading: i32 = parcel.read()?;
                if leading != 1 {
                    return Err(StatusCode::BAD_VALUE);
                }
                let is_hidden = parcel.read::<i32>()? != 0;
                let ssid: Vec<u8> = parcel.read()?;
                let frequencies: Vec<i32> = parcel.read()?;
                if frequencies.len() > MAX_PNO_FREQS_PER_NET {
                    return Err(StatusCode::BAD_VALUE);
                }
                pno_networks.push(PnoNetwork {
                    is_hidden,
                    ssid,
                    frequencies,
                });
            }
        }
        Ok(Self {
            interval_ms,
            min_2g_rssi,
            min_5g_rssi,
            min_6g_rssi,
            scan_iterations,
            scan_interval_multiplier,
            pno_networks,
        })
    }
}
