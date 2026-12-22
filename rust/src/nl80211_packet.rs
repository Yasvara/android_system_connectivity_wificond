// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! 100% memory-safe, bounds-checked Netlink (`nlmsghdr` + `genlmsghdr`) and `nlattr` TLV
//! parser and builder for `nl80211`.
//!
//! All attribute walks enforce `nla_len >= 4`, `checked_add`, and 4-byte `NLA_ALIGN`
//! boundaries so malformed or truncated Netlink datagrams can never panic, loop infinitely,
//! or read out of bounds.

use std::collections::BTreeMap;

use crate::nl80211_consts::*;
use crate::simd_neon::neon_find_byte;

/// Aligns a Netlink attribute or message length up to the 4-byte boundary.
#[inline]
pub const fn nla_align(len: usize) -> usize {
    (len + NLA_ALIGNTO - 1) & !(NLA_ALIGNTO - 1)
}

/// Zero-copy borrowed Netlink attribute (`nlattr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NlaAttr<'a> {
    pub raw_type: u16,
    pub payload: &'a [u8],
}

impl<'a> NlaAttr<'a> {
    #[inline]
    pub fn attr_id(&self) -> u16 {
        self.raw_type & NLA_TYPE_MASK
    }

    #[inline]
    pub fn as_u8(&self) -> Option<u8> {
        self.payload.first().copied()
    }

    #[inline]
    pub fn as_i8(&self) -> Option<i8> {
        self.payload.first().map(|&b| b as i8)
    }

    #[inline]
    pub fn as_u16(&self) -> Option<u16> {
        let b: [u8; 2] = self.payload.get(..2)?.try_into().ok()?;
        Some(u16::from_ne_bytes(b))
    }

    #[inline]
    pub fn as_u32(&self) -> Option<u32> {
        let b: [u8; 4] = self.payload.get(..4)?.try_into().ok()?;
        Some(u32::from_ne_bytes(b))
    }

    #[inline]
    pub fn as_i32(&self) -> Option<i32> {
        let b: [u8; 4] = self.payload.get(..4)?.try_into().ok()?;
        Some(i32::from_ne_bytes(b))
    }

    #[inline]
    pub fn as_u64(&self) -> Option<u64> {
        let b: [u8; 8] = self.payload.get(..8)?.try_into().ok()?;
        Some(u64::from_ne_bytes(b))
    }

    #[inline]
    pub fn as_mac(&self) -> Option<[u8; 6]> {
        self.payload.get(..6)?.try_into().ok()
    }

    /// Reads a NUL-terminated or raw UTF-8 string attribute using NEON NUL scan.
    #[inline]
    pub fn as_string(&self) -> Option<String> {
        let end = neon_find_byte(self.payload, 0).unwrap_or(self.payload.len());
        std::str::from_utf8(&self.payload[..end])
            .ok()
            .map(ToOwned::to_owned)
    }

    #[inline]
    pub fn nested(&self) -> NlaSlice<'a> {
        NlaSlice::new(self.payload)
    }
}

/// Zero-copy bounds-checked view over a contiguous slice of `nlattr` TLVs.
#[derive(Debug, Clone, Copy)]
pub struct NlaSlice<'a> {
    buf: &'a [u8],
}

impl<'a> NlaSlice<'a> {
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    #[inline]
    pub fn iter(&self) -> NlaIter<'a> {
        NlaIter {
            buf: self.buf,
            offset: 0,
        }
    }

    #[inline]
    pub fn find(&self, attr_id: u16) -> Option<NlaAttr<'a>> {
        self.iter().find(|a| a.attr_id() == attr_id)
    }

    #[inline]
    pub fn has(&self, attr_id: u16) -> bool {
        self.find(attr_id).is_some()
    }

    #[inline]
    pub fn get_u8(&self, attr_id: u16) -> Option<u8> {
        self.find(attr_id)?.as_u8()
    }

    #[inline]
    pub fn get_i8(&self, attr_id: u16) -> Option<i8> {
        self.find(attr_id)?.as_i8()
    }

    #[inline]
    pub fn get_u16(&self, attr_id: u16) -> Option<u16> {
        self.find(attr_id)?.as_u16()
    }

    #[inline]
    pub fn get_u32(&self, attr_id: u16) -> Option<u32> {
        self.find(attr_id)?.as_u32()
    }

    #[inline]
    pub fn get_i32(&self, attr_id: u16) -> Option<i32> {
        self.find(attr_id)?.as_i32()
    }

    #[inline]
    pub fn get_u64(&self, attr_id: u16) -> Option<u64> {
        self.find(attr_id)?.as_u64()
    }

    #[inline]
    pub fn get_mac(&self, attr_id: u16) -> Option<[u8; 6]> {
        self.find(attr_id)?.as_mac()
    }

    #[inline]
    pub fn get_string(&self, attr_id: u16) -> Option<String> {
        self.find(attr_id)?.as_string()
    }

    #[inline]
    pub fn get_bytes(&self, attr_id: u16) -> Option<&'a [u8]> {
        Some(self.find(attr_id)?.payload)
    }

    #[inline]
    pub fn get_nested(&self, attr_id: u16) -> Option<NlaSlice<'a>> {
        Some(self.find(attr_id)?.nested())
    }
}

/// Bounds-checked iterator over `nlattr` records.
pub struct NlaIter<'a> {
    buf: &'a [u8],
    offset: usize,
}

impl<'a> Iterator for NlaIter<'a> {
    type Item = NlaAttr<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let remaining = self.buf.len().saturating_sub(self.offset);
        if remaining < NLA_HDRLEN {
            self.offset = self.buf.len();
            return None;
        }
        let nla_len =
            u16::from_ne_bytes([self.buf[self.offset], self.buf[self.offset + 1]]) as usize;
        let raw_type =
            u16::from_ne_bytes([self.buf[self.offset + 2], self.buf[self.offset + 3]]);

        // Reject zero/undersized or overflowing nla_len (prevents infinite loops and OOB reads).
        if nla_len < NLA_HDRLEN || nla_len > remaining {
            self.offset = self.buf.len();
            return None;
        }
        let payload_start = self.offset + NLA_HDRLEN;
        let payload_end = self.offset + nla_len;
        let step = nla_align(nla_len);
        self.offset = self.offset.saturating_add(step).min(self.buf.len());

        Some(NlaAttr {
            raw_type,
            payload: &self.buf[payload_start..payload_end],
        })
    }
}

/// Owned, validated Generic Netlink (`nl80211` or `nlctrl`) packet.
#[derive(Debug, Clone)]
pub struct NlPacket {
    pub msg_type: u16,
    pub flags: u16,
    pub seq: u32,
    pub pid: u32,
    pub cmd: u8,
    pub version: u8,
    pub error_code: i32,
    pub attrs: Vec<u8>,
}

impl NlPacket {
    /// Parses a single Netlink message from `buf`, returning `(packet, bytes_consumed)`.
    pub fn parse_one(buf: &[u8]) -> Option<(Self, usize)> {
        if buf.len() < NLMSG_HDRLEN {
            return None;
        }
        let nlmsg_len = u32::from_ne_bytes(buf[0..4].try_into().ok()?) as usize;
        let msg_type = u16::from_ne_bytes(buf[4..6].try_into().ok()?);
        let flags = u16::from_ne_bytes(buf[6..8].try_into().ok()?);
        let seq = u32::from_ne_bytes(buf[8..12].try_into().ok()?);
        let pid = u32::from_ne_bytes(buf[12..16].try_into().ok()?);

        if nlmsg_len < NLMSG_HDRLEN || nlmsg_len > buf.len() {
            return None;
        }
        let consumed = nla_align(nlmsg_len).min(buf.len());

        if msg_type == NLMSG_ERROR {
            let error_code = if nlmsg_len >= NLMSG_HDRLEN + 4 {
                let raw = i32::from_ne_bytes(buf[16..20].try_into().ok()?);
                raw.saturating_neg()
            } else {
                0
            };
            return Some((
                Self {
                    msg_type,
                    flags,
                    seq,
                    pid,
                    cmd: 0,
                    version: 0,
                    error_code,
                    attrs: Vec::new(),
                },
                consumed,
            ));
        }

        if msg_type == NLMSG_DONE || msg_type == NLMSG_NOOP || msg_type == NLMSG_OVERRUN {
            return Some((
                Self {
                    msg_type,
                    flags,
                    seq,
                    pid,
                    cmd: 0,
                    version: 0,
                    error_code: 0,
                    attrs: Vec::new(),
                },
                consumed,
            ));
        }

        if nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN {
            return None;
        }
        let cmd = buf[NLMSG_HDRLEN];
        let version = buf[NLMSG_HDRLEN + 1];
        let attrs = buf[NLMSG_HDRLEN + GENL_HDRLEN..nlmsg_len].to_vec();

        Some((
            Self {
                msg_type,
                flags,
                seq,
                pid,
                cmd,
                version,
                error_code: 0,
                attrs,
            },
            consumed,
        ))
    }

    /// Parses all Netlink messages packed into a single datagram buffer.
    pub fn parse_datagram(mut buf: &[u8]) -> Vec<Self> {
        let mut out = Vec::new();
        while let Some((pkt, consumed)) = Self::parse_one(buf) {
            out.push(pkt);
            if consumed == 0 || consumed >= buf.len() {
                break;
            }
            buf = &buf[consumed..];
        }
        out
    }

    #[inline]
    pub fn is_multi(&self) -> bool {
        (self.flags & NLM_F_MULTI) != 0
    }

    #[inline]
    pub fn attrs(&self) -> NlaSlice<'_> {
        NlaSlice::new(&self.attrs)
    }
}

/// Safe builder for Generic Netlink (`nlmsghdr` + `genlmsghdr` + `nlattr`s) packets.
pub struct NlPacketBuilder {
    buf: Vec<u8>,
}

impl NlPacketBuilder {
    pub fn new(msg_type: u16, cmd: u8, seq: u32, pid: u32, extra_flags: u16) -> Self {
        let mut buf = Vec::with_capacity(128);
        let flags = NLM_F_REQUEST | extra_flags;
        // nlmsghdr (16 bytes)
        buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len placeholder
        buf.extend_from_slice(&msg_type.to_ne_bytes());
        buf.extend_from_slice(&flags.to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&pid.to_ne_bytes());
        // genlmsghdr (4 bytes)
        buf.push(cmd);
        buf.push(1); // version = 1
        buf.extend_from_slice(&0u16.to_ne_bytes());
        Self { buf }
    }

    pub fn put_attr(&mut self, attr_type: u16, payload: &[u8]) {
        append_nla(&mut self.buf, attr_type, payload);
    }

    pub fn put_flag(&mut self, attr_type: u16) {
        append_nla(&mut self.buf, attr_type, &[]);
    }

    pub fn put_u32(&mut self, attr_type: u16, val: u32) {
        append_nla(&mut self.buf, attr_type, &val.to_ne_bytes());
    }

    pub fn put_i32(&mut self, attr_type: u16, val: i32) {
        append_nla(&mut self.buf, attr_type, &val.to_ne_bytes());
    }

    pub fn put_mac(&mut self, attr_type: u16, mac: &[u8; 6]) {
        append_nla(&mut self.buf, attr_type, mac);
    }

    pub fn put_cstr(&mut self, attr_type: u16, s: &str) {
        let mut bytes = Vec::with_capacity(s.len() + 1);
        bytes.extend_from_slice(s.as_bytes());
        bytes.push(0);
        append_nla(&mut self.buf, attr_type, &bytes);
    }

    pub fn put_nested<F: FnOnce(&mut NlaBuilder)>(&mut self, attr_type: u16, f: F) {
        let mut nested = NlaBuilder::new();
        f(&mut nested);
        append_nla(&mut self.buf, attr_type | NLA_F_NESTED, &nested.buf);
    }

    pub fn finish(mut self) -> Vec<u8> {
        let len = u32::try_from(self.buf.len()).unwrap_or(u32::MAX);
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf
    }
}

/// Helper for building nested `nlattr` payloads.
pub struct NlaBuilder {
    pub buf: Vec<u8>,
}

impl NlaBuilder {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(64),
        }
    }

    pub fn put_attr(&mut self, attr_type: u16, payload: &[u8]) {
        append_nla(&mut self.buf, attr_type, payload);
    }

    pub fn put_u32(&mut self, attr_type: u16, val: u32) {
        append_nla(&mut self.buf, attr_type, &val.to_ne_bytes());
    }

    pub fn put_i32(&mut self, attr_type: u16, val: i32) {
        append_nla(&mut self.buf, attr_type, &val.to_ne_bytes());
    }

    pub fn put_nested<F: FnOnce(&mut NlaBuilder)>(&mut self, attr_type: u16, f: F) {
        let mut child = NlaBuilder::new();
        f(&mut child);
        append_nla(&mut self.buf, attr_type | NLA_F_NESTED, &child.buf);
    }
}

impl Default for NlaBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Maximum payload bytes that fit in a single `nlattr` (`u16::MAX - NLA_HDRLEN`).
pub const MAX_NLA_PAYLOAD: usize = (u16::MAX as usize) - NLA_HDRLEN;

/// Appends a single 4-byte-aligned `nlattr` to `buf`.
///
/// Returns `false` and leaves `buf` unchanged if `payload.len() > MAX_NLA_PAYLOAD`
/// (prevents silent `u16` truncation/wraparound on untrusted or oversized payloads).
pub fn append_nla(buf: &mut Vec<u8>, attr_type: u16, payload: &[u8]) -> bool {
    let Some(total_len) = NLA_HDRLEN.checked_add(payload.len()) else {
        return false;
    };
    if total_len > u16::MAX as usize {
        return false;
    }
    let nla_len = total_len as u16;
    buf.extend_from_slice(&nla_len.to_ne_bytes());
    buf.extend_from_slice(&attr_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = nla_align(total_len) - total_len;
    for _ in 0..pad {
        buf.push(0);
    }
    true
}

/// Merges split `NL80211_CMD_NEW_WIPHY` dump messages per wiphy index, mirroring
/// `NetlinkUtils::MergePacketsForSplitWiphyDump`.
pub fn merge_split_wiphy_packets(packets: &[NlPacket]) -> Vec<NlPacket> {
    // wiphy_index -> (attr_id -> concatenated payload bytes)
    let mut per_wiphy: BTreeMap<u32, BTreeMap<u16, (u16, Vec<u8>)>> = BTreeMap::new();

    for pkt in packets {
        let Some(wiphy_idx) = pkt.attrs().get_u32(NL80211_ATTR_WIPHY) else {
            continue;
        };
        let entry = per_wiphy.entry(wiphy_idx).or_default();
        for attr in pkt.attrs().iter() {
            let id = attr.attr_id();
            if id == NL80211_ATTR_WIPHY || id == NL80211_ATTR_IFINDEX || id == NL80211_ATTR_WDEV {
                continue;
            }
            entry
                .entry(id)
                .and_modify(|(_, data)| {
                    if data.len().saturating_add(attr.payload.len()) <= MAX_NLA_PAYLOAD {
                        data.extend_from_slice(attr.payload);
                    }
                })
                .or_insert_with(|| {
                    let take = attr.payload.len().min(MAX_NLA_PAYLOAD);
                    (attr.raw_type, attr.payload[..take].to_vec())
                });
        }
    }

    let mut merged = Vec::with_capacity(per_wiphy.len());
    for (wiphy_idx, attrs_map) in per_wiphy {
        let mut attrs_buf = Vec::with_capacity(512);
        append_nla(&mut attrs_buf, NL80211_ATTR_WIPHY, &wiphy_idx.to_ne_bytes());
        for (_, (raw_type, payload)) in attrs_map {
            append_nla(&mut attrs_buf, raw_type, &payload);
        }
        merged.push(NlPacket {
            msg_type: 0,
            flags: 0,
            seq: 0,
            pid: 0,
            cmd: NL80211_CMD_NEW_WIPHY,
            version: 1,
            error_code: 0,
            attrs: attrs_buf,
        });
    }
    merged
}
