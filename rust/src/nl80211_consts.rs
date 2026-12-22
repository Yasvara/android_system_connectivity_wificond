// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Linux Netlink / Generic Netlink / `nl80211` protocol constants.
//!
//! All `NL80211_*` values are verified directly against
//! `system/connectivity/wificond/net/kernel-header-latest/nl80211.h`.

// Netlink socket & header constants
pub const NETLINK_GENERIC: i32 = 16;
pub const SOL_NETLINK: i32 = 270;
pub const NETLINK_ADD_MEMBERSHIP: i32 = 1;

pub const NLMSG_HDRLEN: usize = 16;
pub const GENL_HDRLEN: usize = 4;
pub const NLA_HDRLEN: usize = 4;
pub const NLA_ALIGNTO: usize = 4;
pub const NLA_F_NESTED: u16 = 1 << 15;
pub const NLA_TYPE_MASK: u16 = !(NLA_F_NESTED | (1 << 14));

pub const NLMSG_NOOP: u16 = 0x1;
pub const NLMSG_ERROR: u16 = 0x2;
pub const NLMSG_DONE: u16 = 0x3;
pub const NLMSG_OVERRUN: u16 = 0x4;

pub const NLM_F_REQUEST: u16 = 0x01;
pub const NLM_F_MULTI: u16 = 0x02;
pub const NLM_F_ACK: u16 = 0x04;
pub const NLM_F_ROOT: u16 = 0x100;
pub const NLM_F_MATCH: u16 = 0x200;
pub const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;

// Generic Netlink controller
pub const GENL_ID_CTRL: u16 = 0x10;
pub const CTRL_CMD_NEWFAMILY: u8 = 1;
pub const CTRL_CMD_GETFAMILY: u8 = 3;
pub const CTRL_ATTR_FAMILY_ID: u16 = 1;
pub const CTRL_ATTR_FAMILY_NAME: u16 = 2;
pub const CTRL_ATTR_MCAST_GROUPS: u16 = 7;
pub const CTRL_ATTR_MCAST_GRP_NAME: u16 = 1;
pub const CTRL_ATTR_MCAST_GRP_ID: u16 = 2;

pub const NL80211_GENL_NAME: &str = "nl80211";
pub const NL80211_MULTICAST_GROUP_SCAN: &str = "scan";
pub const NL80211_MULTICAST_GROUP_MLME: &str = "mlme";
pub const NL80211_MULTICAST_GROUP_REG: &str = "regulatory";

// nl80211 commands
pub const NL80211_CMD_GET_WIPHY: u8 = 1;
pub const NL80211_CMD_NEW_WIPHY: u8 = 3;
pub const NL80211_CMD_GET_INTERFACE: u8 = 5;
pub const NL80211_CMD_SET_INTERFACE: u8 = 6;
pub const NL80211_CMD_NEW_INTERFACE: u8 = 7;
pub const NL80211_CMD_GET_STATION: u8 = 17;
pub const NL80211_CMD_NEW_STATION: u8 = 19;
pub const NL80211_CMD_DEL_STATION: u8 = 20;
pub const NL80211_CMD_GET_REG: u8 = 31;
pub const NL80211_CMD_GET_SCAN: u8 = 32;
pub const NL80211_CMD_TRIGGER_SCAN: u8 = 33;
pub const NL80211_CMD_NEW_SCAN_RESULTS: u8 = 34;
pub const NL80211_CMD_SCAN_ABORTED: u8 = 35;
pub const NL80211_CMD_REG_CHANGE: u8 = 36;
pub const NL80211_CMD_ASSOCIATE: u8 = 38;
pub const NL80211_CMD_DISASSOCIATE: u8 = 40;
pub const NL80211_CMD_CONNECT: u8 = 46;
pub const NL80211_CMD_ROAM: u8 = 47;
pub const NL80211_CMD_DISCONNECT: u8 = 48;
pub const NL80211_CMD_FRAME: u8 = 59;
pub const NL80211_CMD_FRAME_TX_STATUS: u8 = 60;
pub const NL80211_CMD_START_SCHED_SCAN: u8 = 75;
pub const NL80211_CMD_STOP_SCHED_SCAN: u8 = 76;
pub const NL80211_CMD_SCHED_SCAN_RESULTS: u8 = 77;
pub const NL80211_CMD_SCHED_SCAN_STOPPED: u8 = 78;
pub const NL80211_CMD_CH_SWITCH_NOTIFY: u8 = 88;
pub const NL80211_CMD_GET_PROTOCOL_FEATURES: u8 = 95;
pub const NL80211_CMD_WIPHY_REG_CHANGE: u8 = 113;
pub const NL80211_CMD_ABORT_SCAN: u8 = 114;

// nl80211 top-level attributes
pub const NL80211_ATTR_WIPHY: u16 = 1;
pub const NL80211_ATTR_IFINDEX: u16 = 3;
pub const NL80211_ATTR_IFNAME: u16 = 4;
pub const NL80211_ATTR_IFTYPE: u16 = 5;
pub const NL80211_ATTR_MAC: u16 = 6;
pub const NL80211_ATTR_STA_INFO: u16 = 21;
pub const NL80211_ATTR_WIPHY_BANDS: u16 = 22;
pub const NL80211_ATTR_REG_ALPHA2: u16 = 33;
pub const NL80211_ATTR_WIPHY_FREQ: u16 = 38;
pub const NL80211_ATTR_IE: u16 = 42;
pub const NL80211_ATTR_MAX_NUM_SCAN_SSIDS: u16 = 43;
pub const NL80211_ATTR_SCAN_FREQUENCIES: u16 = 44;
pub const NL80211_ATTR_SCAN_SSIDS: u16 = 45;
pub const NL80211_ATTR_BSS: u16 = 47;
pub const NL80211_ATTR_REG_TYPE: u16 = 49;
pub const NL80211_ATTR_FRAME: u16 = 51;
pub const NL80211_ATTR_TIMED_OUT: u16 = 65;
pub const NL80211_ATTR_STATUS_CODE: u16 = 72;
pub const NL80211_ATTR_COOKIE: u16 = 88;
pub const NL80211_ATTR_ACK: u16 = 92;
pub const NL80211_ATTR_SCHED_SCAN_INTERVAL: u16 = 119;
pub const NL80211_ATTR_MAX_NUM_SCHED_SCAN_SSIDS: u16 = 123;
pub const NL80211_ATTR_SCHED_SCAN_MATCH: u16 = 132;
pub const NL80211_ATTR_MAX_MATCH_SETS: u16 = 133;
pub const NL80211_ATTR_FEATURE_FLAGS: u16 = 143;
pub const NL80211_ATTR_WDEV: u16 = 153;
pub const NL80211_ATTR_SCAN_FLAGS: u16 = 158;
pub const NL80211_ATTR_CHANNEL_WIDTH: u16 = 159;
pub const NL80211_ATTR_PROTOCOL_FEATURES: u16 = 173;
pub const NL80211_ATTR_SPLIT_WIPHY_DUMP: u16 = 174;
pub const NL80211_ATTR_EXT_FEATURES: u16 = 217;
pub const NL80211_ATTR_MAX_NUM_SCHED_SCAN_PLANS: u16 = 222;
pub const NL80211_ATTR_MAX_SCAN_PLAN_INTERVAL: u16 = 223;
pub const NL80211_ATTR_MAX_SCAN_PLAN_ITERATIONS: u16 = 224;
pub const NL80211_ATTR_SCHED_SCAN_PLANS: u16 = 225;
pub const NL80211_ATTR_SCHED_SCAN_RSSI_ADJUST: u16 = 247;
pub const NL80211_ATTR_MAX_NUM_AKM_SUITES: u16 = 316;

// nl80211 interface types
pub const NL80211_IFTYPE_STATION: u32 = 2;

// nl80211 bands
pub const NL80211_BAND_2GHZ: u32 = 0;
pub const NL80211_BAND_5GHZ: u32 = 1;
pub const NL80211_BAND_60GHZ: u32 = 2;
pub const NL80211_BAND_6GHZ: u32 = 3;

// nl80211 band attributes
pub const NL80211_BAND_ATTR_FREQS: u16 = 1;
pub const NL80211_BAND_ATTR_HT_MCS_SET: u16 = 3;
pub const NL80211_BAND_ATTR_HT_CAPA: u16 = 4;
pub const NL80211_BAND_ATTR_VHT_MCS_SET: u16 = 7;
pub const NL80211_BAND_ATTR_VHT_CAPA: u16 = 8;
pub const NL80211_BAND_ATTR_IFTYPE_DATA: u16 = 9;

// nl80211 band iftype data attributes
pub const NL80211_BAND_IFTYPE_ATTR_HE_CAP_PHY: u16 = 3;
pub const NL80211_BAND_IFTYPE_ATTR_HE_CAP_MCS_SET: u16 = 4;
pub const NL80211_BAND_IFTYPE_ATTR_EHT_CAP_PHY: u16 = 9;

// nl80211 frequency attributes
pub const NL80211_FREQUENCY_ATTR_FREQ: u16 = 1;
pub const NL80211_FREQUENCY_ATTR_DISABLED: u16 = 2;
pub const NL80211_FREQUENCY_ATTR_NO_IR: u16 = 3;
pub const NL80211_FREQUENCY_ATTR_DFS_STATE: u16 = 7;

// nl80211 DFS states
pub const NL80211_DFS_USABLE: u32 = 0;
pub const NL80211_DFS_AVAILABLE: u32 = 2;

// nl80211 BSS attributes
pub const NL80211_BSS_BSSID: u16 = 1;
pub const NL80211_BSS_FREQUENCY: u16 = 2;
pub const NL80211_BSS_TSF: u16 = 3;
pub const NL80211_BSS_CAPABILITY: u16 = 5;
pub const NL80211_BSS_INFORMATION_ELEMENTS: u16 = 6;
pub const NL80211_BSS_SIGNAL_MBM: u16 = 7;
pub const NL80211_BSS_STATUS: u16 = 9;
pub const NL80211_BSS_BEACON_TSF: u16 = 13;
pub const NL80211_BSS_LAST_SEEN_BOOTTIME: u16 = 15;
pub const NL80211_BSS_CHAIN_SIGNAL: u16 = 19;

// nl80211 BSS status
pub const NL80211_BSS_STATUS_AUTHENTICATED: u32 = 0;
pub const NL80211_BSS_STATUS_ASSOCIATED: u32 = 1;

// nl80211 station info attributes
pub const NL80211_STA_INFO_SIGNAL: u16 = 7;
pub const NL80211_STA_INFO_TX_BITRATE: u16 = 8;
pub const NL80211_STA_INFO_TX_PACKETS: u16 = 10;
pub const NL80211_STA_INFO_TX_FAILED: u16 = 12;
pub const NL80211_STA_INFO_RX_BITRATE: u16 = 14;

// nl80211 rate info attributes
pub const NL80211_RATE_INFO_BITRATE32: u16 = 5;

// nl80211 channel widths
pub const NL80211_CHAN_WIDTH_20_NOHT: u32 = 0;
pub const NL80211_CHAN_WIDTH_20: u32 = 1;
pub const NL80211_CHAN_WIDTH_40: u32 = 2;
pub const NL80211_CHAN_WIDTH_80: u32 = 3;
pub const NL80211_CHAN_WIDTH_80P80: u32 = 4;
pub const NL80211_CHAN_WIDTH_160: u32 = 5;
pub const NL80211_CHAN_WIDTH_320: u32 = 13;

// nl80211 scheduled scan attributes
pub const NL80211_SCHED_SCAN_MATCH_ATTR_SSID: u16 = 1;
pub const NL80211_SCHED_SCAN_MATCH_ATTR_RSSI: u16 = 2;
pub const NL80211_SCHED_SCAN_PLAN_INTERVAL: u16 = 1;
pub const NL80211_SCHED_SCAN_PLAN_ITERATIONS: u16 = 2;

// nl80211 scan flags
pub const NL80211_SCAN_FLAG_RANDOM_ADDR: u32 = 1 << 3;
pub const NL80211_SCAN_FLAG_LOW_SPAN: u32 = 1 << 8;
pub const NL80211_SCAN_FLAG_LOW_POWER: u32 = 1 << 9;
pub const NL80211_SCAN_FLAG_HIGH_ACCURACY: u32 = 1 << 10;
pub const NL80211_SCAN_FLAG_COLOCATED_6GHZ: u32 = 1 << 14;

// nl80211 feature flags & ext features
pub const NL80211_FEATURE_SCAN_RANDOM_MAC_ADDR: u32 = 1 << 29;
pub const NL80211_FEATURE_SCHED_SCAN_RANDOM_MAC_ADDR: u32 = 1 << 30;
pub const NL80211_EXT_FEATURE_SCHED_SCAN_RELATIVE_RSSI: usize = 12;
pub const NL80211_EXT_FEATURE_LOW_SPAN_SCAN: usize = 22;
pub const NL80211_EXT_FEATURE_LOW_POWER_SCAN: usize = 23;
pub const NL80211_EXT_FEATURE_HIGH_ACCURACY_SCAN: usize = 24;
pub const NL80211_PROTOCOL_FEATURE_SPLIT_WIPHY_DUMP: u32 = 1 << 0;

// nl80211 regulatory domain types
pub const NL80211_REGDOM_TYPE_COUNTRY: u8 = 0;
pub const NL80211_REGDOM_TYPE_WORLD: u8 = 1;
pub const NL80211_REGDOM_TYPE_CUSTOM_WORLD: u8 = 2;
pub const NL80211_REGDOM_TYPE_INTERSECTION: u8 = 3;

// AIDL IWifiScannerImpl constants
pub const SCAN_TYPE_DEFAULT: i32 = -1;
pub const SCAN_TYPE_LOW_SPAN: i32 = 0;
pub const SCAN_TYPE_LOW_POWER: i32 = 1;
pub const SCAN_TYPE_HIGH_ACCURACY: i32 = 2;

pub const SCAN_STATUS_SUCCESS: i32 = 0;
pub const SCAN_STATUS_FAILED_GENERIC: i32 = 1;
pub const SCAN_STATUS_FAILED_BUSY: i32 = 2;
pub const SCAN_STATUS_FAILED_ABORT: i32 = 3;
pub const SCAN_STATUS_FAILED_NODEV: i32 = 4;
pub const SCAN_STATUS_FAILED_INVALID_ARGS: i32 = 5;

// AIDL IApInterfaceEventCallback bandwidth constants
pub const BANDWIDTH_INVALID: i32 = 0;
pub const BANDWIDTH_20_NOHT: i32 = 1;
pub const BANDWIDTH_20: i32 = 2;
pub const BANDWIDTH_40: i32 = 3;
pub const BANDWIDTH_80: i32 = 4;
pub const BANDWIDTH_80P80: i32 = 5;
pub const BANDWIDTH_160: i32 = 6;
pub const BANDWIDTH_320: i32 = 7;

// AIDL ISendMgmtFrameEvent error constants
pub const SEND_MGMT_FRAME_ERROR_UNKNOWN: i32 = 1;
pub const SEND_MGMT_FRAME_ERROR_MCS_UNSUPPORTED: i32 = 2;
pub const SEND_MGMT_FRAME_ERROR_NO_ACK: i32 = 3;

/// Maps Linux `nl80211_chan_width` to AIDL `IApInterfaceEventCallback.BANDWIDTH_*`.
#[inline]
pub fn chan_width_to_aidl_bandwidth(width: u32) -> i32 {
    match width {
        NL80211_CHAN_WIDTH_20_NOHT => BANDWIDTH_20_NOHT,
        NL80211_CHAN_WIDTH_20 => BANDWIDTH_20,
        NL80211_CHAN_WIDTH_40 => BANDWIDTH_40,
        NL80211_CHAN_WIDTH_80 => BANDWIDTH_80,
        NL80211_CHAN_WIDTH_80P80 => BANDWIDTH_80P80,
        NL80211_CHAN_WIDTH_160 => BANDWIDTH_160,
        NL80211_CHAN_WIDTH_320 => BANDWIDTH_320,
        _ => BANDWIDTH_INVALID,
    }
}
