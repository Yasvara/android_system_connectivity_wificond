// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Hand-written AArch64 NEON + ARMv8.1 HW CRC32C primitives for SM8735 (Cortex-A720).
//!
//! Strictly 0 SVE/SVE2 instructions. All external Wi-Fi 802.11 Information Element (IE)
//! and Netlink (`nlattr`) parsers are 100% bounds-checked with zero unchecked pointer
//! arithmetic on untrusted frame bytes.

/// Maximum valid 802.11 SSID length in bytes (IEEE 802.11-2020 §9.4.2.2).
pub const MAX_SSID_LEN: usize = 32;

/// 802.11 Information Element IDs.
pub const IE_ID_SSID: u8 = 0;
pub const IE_ID_SUPPORTED_RATES: u8 = 1;
pub const IE_ID_DS_PARAM_SET: u8 = 3;
pub const IE_ID_COUNTRY: u8 = 7;
pub const IE_ID_HT_CAPABILITIES: u8 = 45;
pub const IE_ID_RSN: u8 = 48;
pub const IE_ID_VHT_CAPABILITIES: u8 = 191;
pub const IE_ID_VENDOR_SPECIFIC: u8 = 221;
pub const IE_ID_EXTENSION: u8 = 255;

/// Extension IE sub-IDs (when Element ID == 255).
pub const IE_EXT_HE_CAPABILITIES: u8 = 35;
pub const IE_EXT_EHT_CAPABILITIES: u8 = 108;

/// Error returned when an untrusted 802.11 IE buffer is malformed or truncated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IeParseError {
    /// Truncated TLV header (only 1 trailing byte remaining).
    TruncatedHeader { offset: usize },
    /// Declared IE length exceeds remaining buffer bounds.
    TruncatedPayload { offset: usize, id: u8, declared_len: usize, remaining: usize },
    /// SSID IE exceeded IEEE 802.11 32-byte limit.
    SsidTooLong { len: usize },
}

/// Single parsed 802.11 Information Element borrowing directly from the frame buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InfoElement<'a> {
    pub id: u8,
    pub data: &'a [u8],
}

/// Summary extracted in a single bounds-checked pass over a beacon/probe-response IE blob.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedIes<'a> {
    pub ssid: Option<&'a [u8]>,
    pub ds_channel: Option<u8>,
    pub country_code: Option<[u8; 2]>,
    pub has_rsn: bool,
    pub has_ht: bool,
    pub has_vht: bool,
    pub has_he: bool,
    pub has_eht: bool,
    pub vendor_ie_count: u16,
    pub element_count: u16,
}

/// Software Castagnoli CRC32C fallback (polynomial 0x82F63B78) for non-ARM64 host tests.
#[inline]
#[allow(dead_code)]
fn crc32c_scalar(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
        }
    }
    crc
}

/// ARMv8.1 hardware CRC32C (`__crc32cd` / `__crc32cw` / `__crc32ch` / `__crc32cb`).
///
/// Matches standard Castagnoli CRC32C (`crc32c_hw(b"123456789") == 0xE306_9283`).
#[inline]
pub fn crc32c_hw(data: &[u8]) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    unsafe {
        use core::arch::aarch64::{__crc32cb, __crc32cd, __crc32ch, __crc32cw};
        let mut crc: u32 = 0xFFFF_FFFF;
        let mut rest = data;

        while rest.len() >= 8 {
            let chunk = u64::from_le_bytes([
                rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6], rest[7],
            ]);
            crc = __crc32cd(crc, chunk);
            rest = &rest[8..];
        }
        if rest.len() >= 4 {
            let chunk = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
            crc = __crc32cw(crc, chunk);
            rest = &rest[4..];
        }
        if rest.len() >= 2 {
            let chunk = u16::from_le_bytes([rest[0], rest[1]]);
            crc = __crc32ch(crc, chunk);
            rest = &rest[2..];
        }
        if let Some(&b) = rest.first() {
            crc = __crc32cb(crc, b);
        }
        !crc
    }

    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        !crc32c_scalar(0xFFFF_FFFF, data)
    }
}

/// Hardware-accelerated CRC32C hash of a 6-byte 802.11 BSSID/MAC address.
///
/// Uses a single `__crc32cw` + `__crc32ch` pair on SM8735 (2 cycles, zero branches).
#[inline]
pub fn bssid_hash_crc32c(bssid: &[u8; 6]) -> u32 {
    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    unsafe {
        use core::arch::aarch64::{__crc32ch, __crc32cw};
        let lo = u32::from_le_bytes([bssid[0], bssid[1], bssid[2], bssid[3]]);
        let hi = u16::from_le_bytes([bssid[4], bssid[5]]);
        let crc = __crc32cw(0xFFFF_FFFF, lo);
        !__crc32ch(crc, hi)
    }

    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        crc32c_hw(bssid)
    }
}

/// Hardware-accelerated CRC32C hash of an 802.11 SSID byte slice.
#[inline]
pub fn ssid_hash_crc32c(ssid: &[u8]) -> u32 {
    crc32c_hw(ssid)
}

/// Hand-written AArch64 NEON 16-byte-wide slice equality comparison.
///
/// Uses `vld1q_u8` + `vceqq_u8` + `vminvq_u8` (strictly NEON, 0 SVE/SVE2).
#[inline]
pub fn neon_slice_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    unsafe {
        use core::arch::aarch64::{vceqq_u8, vld1q_u8, vminvq_u8};
        let mut i = 0usize;
        let len = a.len();
        while i + 16 <= len {
            let va = vld1q_u8(a.as_ptr().add(i));
            let vb = vld1q_u8(b.as_ptr().add(i));
            let cmp = vceqq_u8(va, vb);
            if vminvq_u8(cmp) != 0xFF {
                return false;
            }
            i += 16;
        }
        a[i..] == b[i..]
    }

    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        a == b
    }
}

/// Hand-written AArch64 NEON fast check whether a byte slice contains only printable ASCII
/// (`0x20..=0x7E`), useful for safe SSID / regulatory alpha2 inspection.
#[inline]
pub fn neon_is_printable_ascii(bytes: &[u8]) -> bool {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    unsafe {
        use core::arch::aarch64::{vandq_u8, vcgeq_u8, vcleq_u8, vdupq_n_u8, vld1q_u8, vminvq_u8};
        let lo = vdupq_n_u8(0x20);
        let hi = vdupq_n_u8(0x7E);
        let mut i = 0usize;
        let len = bytes.len();
        while i + 16 <= len {
            let v = vld1q_u8(bytes.as_ptr().add(i));
            let ok = vandq_u8(vcgeq_u8(v, lo), vcleq_u8(v, hi));
            if vminvq_u8(ok) != 0xFF {
                return false;
            }
            i += 16;
        }
        bytes[i..].iter().all(|&b| (0x20..=0x7E).contains(&b))
    }

    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        bytes.iter().all(|&b| (0x20..=0x7E).contains(&b))
    }
}

/// Hand-written AArch64 NEON fast byte search (`memchr`-style) for locating NUL terminators
/// in Netlink strings (`NL80211_ATTR_IFNAME`, `CTRL_ATTR_FAMILY_NAME`, `CTRL_ATTR_MCAST_GRP_NAME`).
#[inline]
pub fn neon_find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    unsafe {
        use core::arch::aarch64::{vceqq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8};
        let vneedle = vdupq_n_u8(needle);
        let mut i = 0usize;
        let len = haystack.len();
        while i + 16 <= len {
            let v = vld1q_u8(haystack.as_ptr().add(i));
            let eq = vceqq_u8(v, vneedle);
            if vmaxvq_u8(eq) != 0 {
                for j in 0..16 {
                    if haystack[i + j] == needle {
                        return Some(i + j);
                    }
                }
            }
            i += 16;
        }
        for (j, &b) in haystack[i..].iter().enumerate() {
            if b == needle {
                return Some(i + j);
            }
        }
        None
    }

    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        haystack.iter().position(|&b| b == needle)
    }
}

/// 100% bounds-checked zero-copy iterator over 802.11 Information Elements (TLV: `[id: u8, len: u8, payload: [u8; len]]`).
///
/// Guarantees no out-of-bounds reads or integer overflows on untrusted over-the-air Wi-Fi frames.
pub struct IeIter<'a> {
    buf: &'a [u8],
    offset: usize,
}

impl<'a> IeIter<'a> {
    #[inline]
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, offset: 0 }
    }
}

impl<'a> Iterator for IeIter<'a> {
    type Item = Result<InfoElement<'a>, IeParseError>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let remaining = self.buf.len().saturating_sub(self.offset);
        if remaining == 0 {
            return None;
        }
        if remaining < 2 {
            let off = self.offset;
            self.offset = self.buf.len();
            return Some(Err(IeParseError::TruncatedHeader { offset: off }));
        }
        let id = self.buf[self.offset];
        let elem_len = self.buf[self.offset + 1] as usize;
        let payload_start = self.offset + 2;
        let payload_end = match payload_start.checked_add(elem_len) {
            Some(end) if end <= self.buf.len() => end,
            _ => {
                let off = self.offset;
                self.offset = self.buf.len();
                return Some(Err(IeParseError::TruncatedPayload {
                    offset: off,
                    id,
                    declared_len: elem_len,
                    remaining: remaining - 2,
                }));
            }
        };
        self.offset = payload_end;
        Some(Ok(InfoElement {
            id,
            data: &self.buf[payload_start..payload_end],
        }))
    }
}

/// Hand-written AArch64 NEON 4-lane `u32` frequency / value array lookup.
///
/// Uses `vdupq_n_u32` + `vld1q_u32` + `vceqq_u32` + `vmaxvq_u32` (strictly NEON, 0 SVE/SVE2).
#[inline]
pub fn neon_contains_u32(haystack: &[u32], needle: u32) -> bool {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    unsafe {
        use core::arch::aarch64::{vceqq_u32, vdupq_n_u32, vld1q_u32, vmaxvq_u32};
        let vneedle = vdupq_n_u32(needle);
        let mut i = 0usize;
        let len = haystack.len();
        while i + 4 <= len {
            let v = vld1q_u32(haystack.as_ptr().add(i));
            if vmaxvq_u32(vceqq_u32(v, vneedle)) != 0 {
                return true;
            }
            i += 4;
        }
        haystack[i..].contains(&needle)
    }

    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        haystack.contains(&needle)
    }
}

/// Hand-written AArch64 NEON 4-lane `i32` frequency array lookup (matches AIDL `int[]` channels).
///
/// Uses `vdupq_n_s32` + `vld1q_s32` + `vceqq_s32` + `vmaxvq_u32` (strictly NEON, 0 SVE/SVE2).
#[inline]
pub fn neon_contains_i32(haystack: &[i32], needle: i32) -> bool {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    unsafe {
        use core::arch::aarch64::{vceqq_s32, vdupq_n_s32, vld1q_s32, vmaxvq_u32};
        let vneedle = vdupq_n_s32(needle);
        let mut i = 0usize;
        let len = haystack.len();
        while i + 4 <= len {
            let v = vld1q_s32(haystack.as_ptr().add(i));
            if vmaxvq_u32(vceqq_s32(v, vneedle)) != 0 {
                return true;
            }
            i += 4;
        }
        haystack[i..].contains(&needle)
    }

    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        haystack.contains(&needle)
    }
}

/// Finds the first 802.11 Information Element matching `target_id` with full TLV bounds checking
/// and AArch64 NEON fast-reject + 16-tag batched vector matching.
///
/// Mirrors `ScanUtils::GetSSIDFromInfoElement` semantics: returns `None` if any encountered
/// TLV header or length is malformed/truncated before finding `target_id`.
#[inline]
pub fn parse_ie_find_id(ies: &[u8], target_id: u8) -> Option<&[u8]> {
    if ies.len() < 2 {
        return None;
    }
    // Fast O(1) path for the first IE (e.g., SSID = 0 is almost always first in beacons).
    if ies[0] == target_id {
        let elem_len = ies[1] as usize;
        let end = 2usize.checked_add(elem_len)?;
        return if end <= ies.len() {
            Some(&ies[2..end])
        } else {
            None
        };
    }

    // NEON fast-reject: if `target_id` does not occur anywhere in `ies`, it cannot be a TLV tag.
    neon_find_byte(ies, target_id)?;

    // Walk validated TLV boundaries in batches of up to 16 tags, matching 16 tag IDs per NEON
    // vector instruction while preserving exact fail-closed TLV validation semantics.
    let mut iter = IeIter::new(ies);
    let mut tag_ids = [0u8; 16];
    let mut payloads: [&[u8]; 16] = [&[]; 16];

    loop {
        let mut count = 0usize;
        let mut hit_err = false;
        while count < 16 {
            match iter.next() {
                Some(Ok(ie)) => {
                    tag_ids[count] = ie.id;
                    payloads[count] = ie.data;
                    count += 1;
                }
                Some(Err(_)) => {
                    hit_err = true;
                    break;
                }
                None => break,
            }
        }
        if count == 0 {
            return None;
        }

        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        let maybe_present = if count == 16 {
            unsafe {
                use core::arch::aarch64::{vceqq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8};
                let v = vld1q_u8(tag_ids.as_ptr());
                vmaxvq_u8(vceqq_u8(v, vdupq_n_u8(target_id))) != 0
            }
        } else {
            true
        };
        #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
        let maybe_present = true;

        if maybe_present {
            for j in 0..count {
                if tag_ids[j] == target_id {
                    return Some(payloads[j]);
                }
            }
        }

        if hit_err || count < 16 {
            return None;
        }
    }
}

/// Extracts the SSID bytes (Element ID 0) from an 802.11 IE buffer.
///
/// Rejects malformed TLVs and SSIDs exceeding 32 bytes.
#[inline]
pub fn extract_ssid_from_ies(ies: &[u8]) -> Option<&[u8]> {
    let ssid = parse_ie_find_id(ies, IE_ID_SSID)?;
    if ssid.len() > MAX_SSID_LEN {
        return None;
    }
    Some(ssid)
}

/// Single-pass 100% bounds-checked 802.11 IE validator and metadata extractor.
pub fn validate_and_parse_ies(ies: &[u8]) -> Result<ParsedIes<'_>, IeParseError> {
    let mut parsed = ParsedIes::default();
    for item in IeIter::new(ies) {
        let ie = item?;
        parsed.element_count = parsed.element_count.saturating_add(1);
        match ie.id {
            IE_ID_SSID => {
                if ie.data.len() > MAX_SSID_LEN {
                    return Err(IeParseError::SsidTooLong { len: ie.data.len() });
                }
                if parsed.ssid.is_none() {
                    parsed.ssid = Some(ie.data);
                }
            }
            IE_ID_DS_PARAM_SET => {
                if ie.data.len() == 1 {
                    parsed.ds_channel = Some(ie.data[0]);
                }
            }
            IE_ID_COUNTRY => {
                if ie.data.len() >= 2 && neon_is_printable_ascii(&ie.data[..2]) {
                    parsed.country_code = Some([ie.data[0], ie.data[1]]);
                }
            }
            IE_ID_HT_CAPABILITIES => parsed.has_ht = true,
            IE_ID_RSN => parsed.has_rsn = true,
            IE_ID_VHT_CAPABILITIES => parsed.has_vht = true,
            IE_ID_VENDOR_SPECIFIC => {
                parsed.vendor_ie_count = parsed.vendor_ie_count.saturating_add(1);
            }
            IE_ID_EXTENSION => {
                if let Some(&ext_id) = ie.data.first() {
                    match ext_id {
                        IE_EXT_HE_CAPABILITIES => parsed.has_he = true,
                        IE_EXT_EHT_CAPABILITIES => parsed.has_eht = true,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Ok(parsed)
}
