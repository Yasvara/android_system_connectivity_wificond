// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Full Rust `wificond` (Android Wi-Fi `nl80211` Control Daemon) for Yasvara OS.
//!
//! Optimized for SM8735 (ARMv9.2 Cortex-A720):
//! - Hand-written AArch64 NEON + ARMv8.1 HW CRC32C primitives (strictly 0 SVE/SVE2)
//! - 100% memory-safe, bounds-checked 802.11 IE & `nl80211` Netlink TLV parser
//! - Zero-leak RAII Netlink & `epoll` file descriptors
//! - Wire-compatible `libbinder_rs` `IWificond` / `IClientInterface` / `IApInterface` /
//!   `IWifiScannerImpl` service implementation.

pub mod netlink_mgr;
pub mod nl80211_consts;
pub mod nl80211_packet;
pub mod parcelables;
pub mod simd_neon;

#[cfg(target_os = "android")]
pub mod binder_service;

/// Main daemon entrypoint invoked by `wificond` binary (`rust/src/main.rs`).
#[cfg(target_os = "android")]
pub fn run_daemon() {
    use binder::Interface;

    let nl = match netlink_mgr::NetlinkManager::start() {
        Ok(m) => m,
        Err(e) => {
            eprintln!("wificond: failed to start netlink manager: {e}");
            std::process::exit(1);
        }
    };

    let server = binder_service::WificondServer::new(std::sync::Arc::clone(&nl));
    let binder_obj = binder::binder_impl::Binder::new(binder_service::WificondBinder::new(server));

    if let Err(e) = binder::add_service(binder_service::SERVICE_NAME, binder_obj.as_binder()) {
        eprintln!(
            "wificond: failed to register service {}: {:?}",
            binder_service::SERVICE_NAME,
            e
        );
        nl.shutdown();
        std::process::exit(1);
    }

    binder::ProcessState::start_thread_pool();
    binder::ProcessState::join_thread_pool();
    nl.shutdown();
}

#[cfg(not(target_os = "android"))]
pub fn run_daemon() {
    eprintln!("wificond: daemon runtime is Android-only");
}

#[cfg(test)]
mod tests {
    use super::netlink_mgr::{parse_ht_mcs_set, parse_mcs_map, parse_scan_result_from_packet};
    use super::nl80211_consts::*;
    use super::nl80211_packet::{merge_split_wiphy_packets, NlPacket, NlPacketBuilder};
    use super::simd_neon::*;

    #[test]
    fn test_crc32c_standard_vector() {
        assert_eq!(crc32c_hw(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c_hw(b""), 0x0000_0000);
    }

    #[test]
    fn test_bssid_and_ssid_crc32c_hash() {
        let mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        assert_eq!(bssid_hash_crc32c(&mac), crc32c_hw(&mac));
        assert_eq!(ssid_hash_crc32c(b"Yasvara-WiFi7"), crc32c_hw(b"Yasvara-WiFi7"));
    }

    #[test]
    fn test_neon_slice_helpers() {
        let a = b"Yasvara-SM8735-WCN7750-WiFi7-6GHz";
        let b = b"Yasvara-SM8735-WCN7750-WiFi7-6GHz";
        let c = b"Yasvara-SM8735-WCN7750-WiFi7-5GHz";
        assert!(neon_slice_eq(a, b));
        assert!(!neon_slice_eq(a, c));
        assert!(neon_is_printable_ascii(a));
        assert!(!neon_is_printable_ascii(b"hello\x00world"));
        assert_eq!(neon_find_byte(b"wlan0\0extra", 0), Some(5));
        assert_eq!(neon_find_byte(b"0123456789abcdef\0z", 0), Some(16));
    }

    #[test]
    fn test_ie_parser_valid_and_malformed() {
        // SSID="Onyx" + DS chan=6 + Country="ID " + Extension(EHT)
        let mut ies = Vec::new();
        ies.extend_from_slice(&[IE_ID_SSID, 4, b'O', b'n', b'y', b'x']);
        ies.extend_from_slice(&[IE_ID_DS_PARAM_SET, 1, 6]);
        ies.extend_from_slice(&[IE_ID_COUNTRY, 3, b'I', b'D', b' ']);
        ies.extend_from_slice(&[IE_ID_EXTENSION, 2, IE_EXT_EHT_CAPABILITIES, 0x02]);

        let parsed = validate_and_parse_ies(&ies).expect("valid IE blob");
        assert_eq!(parsed.ssid, Some(&b"Onyx"[..]));
        assert_eq!(parsed.ds_channel, Some(6));
        assert_eq!(parsed.country_code, Some([b'I', b'D']));
        assert!(parsed.has_eht);
        assert_eq!(parsed.element_count, 4);

        // Truncated payload must return Err and never panic
        let malformed = [IE_ID_SSID, 20, b'A', b'B'];
        assert!(matches!(
            validate_and_parse_ies(&malformed),
            Err(IeParseError::TruncatedPayload { .. })
        ));
        assert_eq!(extract_ssid_from_ies(&malformed), None);

        // Oversized SSID (>32 bytes) must be rejected
        let mut long_ssid = vec![IE_ID_SSID, 33];
        long_ssid.extend_from_slice(&[b'X'; 33]);
        assert_eq!(extract_ssid_from_ies(&long_ssid), None);
    }

    #[test]
    fn test_nl80211_packet_roundtrip_and_zero_len_guard() {
        let mut b = NlPacketBuilder::new(28, NL80211_CMD_NEW_SCAN_RESULTS, 42, 100, 0);
        b.put_u32(NL80211_ATTR_IFINDEX, 7);
        b.put_nested(NL80211_ATTR_BSS, |bss| {
            bss.put_attr(NL80211_BSS_BSSID, &[1, 2, 3, 4, 5, 6]);
            bss.put_u32(NL80211_BSS_FREQUENCY, 5955);
            bss.put_attr(
                NL80211_BSS_INFORMATION_ELEMENTS,
                &[0, 5, b'W', b'i', b'F', b'i', b'7'],
            );
            bss.put_attr(NL80211_BSS_LAST_SEEN_BOOTTIME, &12_345_000u64.to_ne_bytes());
            bss.put_i32(NL80211_BSS_SIGNAL_MBM, -4200);
            bss.put_attr(NL80211_BSS_CAPABILITY, &0x0411u16.to_ne_bytes());
        });
        let raw = b.finish();
        let pkts = NlPacket::parse_datagram(&raw);
        assert_eq!(pkts.len(), 1);
        let res = parse_scan_result_from_packet(&pkts[0]).expect("parsed scan result");
        assert_eq!(res.ssid, b"WiFi7");
        assert_eq!(res.bssid, [1, 2, 3, 4, 5, 6]);
        assert_eq!(res.frequency, 5955);
        assert_eq!(res.signal_mbm, -4200);
        assert_eq!(res.tsf, 12_345);
        assert_eq!(res.bssid_crc32c, bssid_hash_crc32c(&[1, 2, 3, 4, 5, 6]));

        // Malformed zero-length nlattr must terminate iteration safely without infinite loop
        let bad_nla = [0u8, 0, 1, 0, 0, 0, 0, 0];
        assert_eq!(super::nl80211_packet::NlaSlice::new(&bad_nla).iter().count(), 0);
    }

    #[test]
    fn test_split_wiphy_merge_and_mcs_helpers() {
        let mut b1 = NlPacketBuilder::new(28, NL80211_CMD_NEW_WIPHY, 1, 1, NLM_F_MULTI);
        b1.put_u32(NL80211_ATTR_WIPHY, 0);
        b1.put_attr(NL80211_ATTR_EXT_FEATURES, &[0xAA, 0xBB]);
        let mut b2 = NlPacketBuilder::new(28, NL80211_CMD_NEW_WIPHY, 1, 1, NLM_F_MULTI);
        b2.put_u32(NL80211_ATTR_WIPHY, 0);
        b2.put_attr(NL80211_ATTR_EXT_FEATURES, &[0xCC, 0xDD]);

        let p1 = NlPacket::parse_datagram(&b1.finish()).remove(0);
        let p2 = NlPacket::parse_datagram(&b2.finish()).remove(0);
        let merged = merge_split_wiphy_packets(&[p1, p2]);
        assert_eq!(merged.len(), 1);
        assert_eq!(
            merged[0].attrs().get_bytes(NL80211_ATTR_EXT_FEATURES),
            Some(&[0xAA, 0xBB, 0xCC, 0xDD][..])
        );

        let mut ht = [0u8; 16];
        ht[0] = 0xFF;
        ht[1] = 0xFF;
        assert_eq!(parse_ht_mcs_set(&ht), (2, 2));
        // Short slice must never panic
        assert_eq!(parse_ht_mcs_set(&[0xFF; 4]), (1, 1));
        // 2 streams supported (0b10 for stream 1 & 2, 0b11 for 3..8)
        assert_eq!(parse_mcs_map(0xFFFA), 2);
    }

    #[test]
    fn test_neon_freq_lookup_and_batched_ie_scan() {
        let freqs_u32 = [2412u32, 2417, 2422, 2427, 5180, 5200, 5745, 5955, 6115];
        assert!(neon_contains_u32(&freqs_u32, 2412));
        assert!(neon_contains_u32(&freqs_u32, 5745));
        assert!(neon_contains_u32(&freqs_u32, 6115));
        assert!(!neon_contains_u32(&freqs_u32, 5500));
        assert!(!neon_contains_u32(&[], 2412));

        let freqs_i32 = [2412i32, 2437, 2462, 5180, 5240, 5745, 5805];
        assert!(neon_contains_i32(&freqs_i32, 2412));
        assert!(neon_contains_i32(&freqs_i32, 5240));
        assert!(neon_contains_i32(&freqs_i32, 5805));
        assert!(!neon_contains_i32(&freqs_i32, 5320));

        // Exercise >16 IEs to cover the 16-tag NEON batched matching path
        let mut ies = Vec::new();
        for i in 1u8..=18 {
            ies.extend_from_slice(&[i, 1, i]);
        }
        ies.extend_from_slice(&[IE_ID_RSN, 3, 0x01, 0x00, 0x0F]);
        assert_eq!(parse_ie_find_id(&ies, IE_ID_RSN), Some(&[0x01, 0x00, 0x0F][..]));
        assert_eq!(parse_ie_find_id(&ies, IE_ID_VHT_CAPABILITIES), None);

        // Oversized nlattr payload must be rejected cleanly without u16 wraparound
        let mut buf = Vec::new();
        let huge = vec![0xAAu8; super::nl80211_packet::MAX_NLA_PAYLOAD + 1];
        assert!(!super::nl80211_packet::append_nla(&mut buf, 1, &huge));
        assert!(buf.is_empty());
    }
}
