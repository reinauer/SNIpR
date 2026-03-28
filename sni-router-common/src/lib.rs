// SPDX-License-Identifier: BSD-2-Clause
//! Types shared between the eBPF kernel program and the userspace loader.
//!
//! Must compile in both `no_std` (eBPF) and `std` (userspace) environments.
//!
//! All IP address fields are `[u8; 16]`: IPv4 uses the first 4 bytes
//! (rest zeroed), IPv6 uses all 16.  A `family` field (4 or 6) indicates
//! which is in use.
#![cfg_attr(not(feature = "user"), no_std)]

/// Maximum SNI hostname length we store (RFC 6066 allows up to 255).
pub const MAX_SNI_LEN: usize = 253;

/// Fixed-size hostname buffer used as a BPF hash-map key.
pub const HOSTNAME_KEY_LEN: usize = 256;

/// AF_INET
pub const FAMILY_V4: u8 = 4;
/// AF_INET6
pub const FAMILY_V6: u8 = 6;

// ─── Perf event ──────────────────────────────────────────────────────────────

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SniEvent {
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub backend_ip: [u8; 16],
    pub src_port: u16,
    pub hostname_len: u16,
    pub backend_port: u16,
    pub family: u8,
    pub _pad: u8,
    pub hostname: [u8; HOSTNAME_KEY_LEN],
}
const _: () = assert!(core::mem::size_of::<SniEvent>() == 312);

impl SniEvent {
    #[inline]
    pub fn zeroed() -> Self {
        Self {
            src_ip: [0; 16],
            dst_ip: [0; 16],
            backend_ip: [0; 16],
            src_port: 0,
            hostname_len: 0,
            backend_port: 0,
            family: FAMILY_V4,
            _pad: 0,
            hostname: [0u8; HOSTNAME_KEY_LEN],
        }
    }
}

// ─── Route map types ─────────────────────────────────────────────────────────

/// Key for the `SNI_ROUTES` hash map — a zero-padded, lowercased hostname.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SniRouteKey {
    pub hostname: [u8; HOSTNAME_KEY_LEN],
}

/// Value for the `SNI_ROUTES` hash map — backend destination.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Backend {
    pub ip: [u8; 16],
    pub port: u16,
    pub family: u8,
    /// Whether to send a PROXY protocol v1 header for this backend (0=off, 1=on).
    pub proxy_protocol: u8,
}
const _: () = assert!(core::mem::size_of::<Backend>() == 20);

// ─── Connection tracking types ───────────────────────────────────────────────

/// Key for the `CONNTRACK` LRU hash map — TCP 4/6-tuple.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ConnTrackKey {
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
}
const _: () = assert!(core::mem::size_of::<ConnTrackKey>() == 36);

/// Value for the `CONNTRACK` LRU hash map.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ConnTrackEntry {
    pub orig_dst_ip: [u8; 16],
    pub backend_ip: [u8; 16],
    pub orig_dst_port: u16,
    pub backend_port: u16,
    pub family: u8,
    pub _pad: [u8; 3],
}
const _: () = assert!(core::mem::size_of::<ConnTrackEntry>() == 40);

// ─── Sockmap proxy types ─────────────────────────────────────────────────────

/// Key for the `PEER_LOOKUP` map — identifies a socket by its 4-tuple.
/// IPs stored as raw bytes (network byte order from the kernel).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockPeerKey {
    pub local_ip: [u8; 16],
    pub remote_ip: [u8; 16],
    pub local_port: u32,
    pub remote_port: u32,
    pub family: u32,
}
const _: () = assert!(core::mem::size_of::<SockPeerKey>() == 44);

// ─── Stats counter indices (BPF PerCpuArray) ────────────────────────────────

pub const STAT_PACKETS_SEEN: u32 = 0;
pub const STAT_CONNTRACK_HIT: u32 = 1;
pub const STAT_SNI_PARSED: u32 = 2;
pub const STAT_SNI_PARSE_FAIL: u32 = 3;
pub const STAT_ROUTE_MATCH: u32 = 4;
pub const STAT_ROUTE_MISS: u32 = 5;
pub const STAT_DNAT_DONE: u32 = 6;
pub const STAT_SNAT_DONE: u32 = 7;
pub const NUM_STATS: u32 = 8;

// ─── aya::Pod impls (userspace only) ─────────────────────────────────────────

#[cfg(feature = "user")]
mod pod_impls {
    use super::*;
    unsafe impl aya::Pod for SniEvent {}
    unsafe impl aya::Pod for SniRouteKey {}
    unsafe impl aya::Pod for Backend {}
    unsafe impl aya::Pod for SockPeerKey {}
}
