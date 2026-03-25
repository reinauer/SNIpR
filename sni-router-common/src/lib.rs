//! Types shared between the eBPF kernel program and the userspace loader.
//!
//! Must compile in both `no_std` (eBPF) and `std` (userspace) environments.
#![cfg_attr(not(feature = "user"), no_std)]

/// Maximum SNI hostname length as per RFC 6066.
pub const MAX_SNI_LEN: usize = 253;

/// Event emitted by the BPF program via the perf ring buffer each time a
/// TLS ClientHello containing an SNI extension is observed on port 443.
///
/// Layout is `#[repr(C)]` so that the userspace side can safely cast the raw
/// perf-buffer bytes back to this struct with `ptr.read_unaligned()`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SniEvent {
    /// Source IPv4 address (host byte order)
    pub src_ip: u32,
    /// Destination IPv4 address (host byte order)
    pub dst_ip: u32,
    /// TCP source port (host byte order)
    pub src_port: u16,
    /// Number of valid bytes in `hostname`
    pub hostname_len: u16,
    /// SNI hostname bytes (ASCII/UTF-8, not NUL-terminated).
    /// Only the first `hostname_len` bytes are meaningful.
    pub hostname: [u8; 256],
}

impl SniEvent {
    /// Returns a zeroed instance; valid in `no_std`.
    #[inline]
    pub fn zeroed() -> Self {
        Self {
            src_ip: 0,
            dst_ip: 0,
            src_port: 0,
            hostname_len: 0,
            hostname: [0u8; 256],
        }
    }
}

// Size assertion — the compiler will catch if this changes accidentally.
const _: () = assert!(core::mem::size_of::<SniEvent>() == 268);
