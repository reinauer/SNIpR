//! Types shared between the eBPF kernel program and the userspace loader.
//!
//! Must compile in both `no_std` (eBPF) and `std` (userspace) environments.
#![cfg_attr(not(feature = "user"), no_std)]

/// Maximum SNI hostname length we store (RFC 6066 allows up to 255).
pub const MAX_SNI_LEN: usize = 253;

/// Fixed-size hostname buffer used as a BPF hash-map key.
pub const HOSTNAME_KEY_LEN: usize = 256;

// ─── Perf event ──────────────────────────────────────────────────────────────

/// Event emitted via the perf ring buffer each time a TLS ClientHello with an
/// SNI extension is observed on port 443.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SniEvent {
    /// Source IPv4 address (host byte order).
    pub src_ip: u32,
    /// Destination IPv4 address (host byte order).
    pub dst_ip: u32,
    /// TCP source port (host byte order).
    pub src_port: u16,
    /// Number of valid bytes in `hostname`.
    pub hostname_len: u16,
    /// Backend IP the connection was routed to (0 if no route matched).
    pub backend_ip: u32,
    /// Backend port (0 if no route matched).
    pub backend_port: u16,
    pub _pad: u16,
    /// SNI hostname bytes (ASCII, not NUL-terminated).
    pub hostname: [u8; HOSTNAME_KEY_LEN],
}
const _: () = assert!(core::mem::size_of::<SniEvent>() == 276);

impl SniEvent {
    #[inline]
    pub fn zeroed() -> Self {
        Self {
            src_ip: 0,
            dst_ip: 0,
            src_port: 0,
            hostname_len: 0,
            backend_ip: 0,
            backend_port: 0,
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
    /// Destination IPv4 address (host byte order).
    pub ip: u32,
    /// Destination port (host byte order).
    pub port: u16,
    pub _pad: u16,
}
const _: () = assert!(core::mem::size_of::<Backend>() == 8);

// ─── Connection tracking types ───────────────────────────────────────────────

/// Key for the `CONNTRACK` LRU hash map — TCP 4-tuple.
/// Field order chosen to avoid padding: two u32 then two u16 = 12 bytes.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ConnTrackKey {
    pub src_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
}
const _: () = assert!(core::mem::size_of::<ConnTrackKey>() == 12);

/// Value for the `CONNTRACK` LRU hash map.
/// Stores the original destination (before DNAT) and the backend (after DNAT)
/// so that the egress SNAT program can reverse the rewrite.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ConnTrackEntry {
    pub orig_dst_ip: u32,
    pub orig_dst_port: u16,
    pub _pad1: u16,
    pub backend_ip: u32,
    pub backend_port: u16,
    pub _pad2: u16,
}
const _: () = assert!(core::mem::size_of::<ConnTrackEntry>() == 16);

// ─── Sockmap proxy types ─────────────────────────────────────────────────────

/// Key for the `PEER_LOOKUP` map — identifies a socket by its 4-tuple.
/// All fields are in **host byte order** (the BPF program normalizes from
/// `__sk_buff`'s mixed byte-order fields before lookup).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockPeerKey {
    pub local_ip: u32,
    pub remote_ip: u32,
    pub local_port: u32,
    pub remote_port: u32,
}
const _: () = assert!(core::mem::size_of::<SockPeerKey>() == 16);

// ─── aya::Pod impls (userspace only) ─────────────────────────────────────────

#[cfg(feature = "user")]
mod pod_impls {
    use super::*;
    unsafe impl aya::Pod for SniEvent {}
    unsafe impl aya::Pod for SniRouteKey {}
    unsafe impl aya::Pod for Backend {}
    unsafe impl aya::Pod for SockPeerKey {}
}
