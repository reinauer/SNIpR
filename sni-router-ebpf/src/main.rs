//! eBPF TC-ingress classifier — Phase 1: SNI observation.
//!
//! Attaches to a network interface's ingress qdisc.  For every TCP segment
//! arriving on port 443 that begins with a TLS ClientHello, the program
//! extracts the SNI hostname and writes an `SniEvent` to the perf ring buffer.
//! The packet is always returned with TC_ACT_OK (observer only, no drops).
//!
//! Kernel requirements: Linux 5.7+ (aya TC API), 5.15+ recommended.
//!
//! Build:
//!   cargo +nightly build --release -Z build-std=core \
//!         --target bpfel-unknown-none --package sni-router-ebpf

#![no_std]
#![no_main]

use aya_ebpf::{bindings::TC_ACT_OK, macros::{classifier, map}, maps::PerfEventArray, programs::TcContext};
use sni_router_common::{SniEvent, MAX_SNI_LEN};

// ─── Protocol constants ──────────────────────────────────────────────────────

const ETH_HDR_LEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;

const IPPROTO_TCP: u8 = 6;

const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
const TLS_HT_CLIENT_HELLO: u8 = 0x01;

const TLS_EXT_SNI: u16 = 0x0000;

const PORT_HTTPS: u16 = 443;

// Upper bounds used to keep the BPF verifier's range tracker happy.
const MAX_SESSION_ID_LEN: usize = 32;  // RFC 5246: 0–32
const MAX_CIPHER_SUITE_LEN: usize = 512;
const MAX_COMP_METHODS_LEN: usize = 8;
const MAX_EXTENSIONS: usize = 32;

// ─── BPF map ─────────────────────────────────────────────────────────────────

#[map(name = "SNI_EVENTS")]
static SNI_EVENTS: PerfEventArray<SniEvent> = PerfEventArray::new(0);

// ─── Entry point ─────────────────────────────────────────────────────────────

#[classifier]
pub fn sni_tc(ctx: TcContext) -> i32 {
    // We are purely an observer — always pass the packet on regardless of
    // whether we successfully parsed an SNI.
    let _ = try_parse_sni(&ctx);
    TC_ACT_OK as i32
}

// ─── Parser ──────────────────────────────────────────────────────────────────

/// Returns `Some(())` when an SNI was found and emitted.
/// Returns `None` for any parse error, non-matching traffic, etc.
///
/// All `ctx.load::<T>(offset)` calls map to `bpf_skb_load_bytes`, a kernel
/// helper that performs bounds checking at runtime.  The BPF verifier accepts
/// this helper unconditionally, so we don't need to prove statically that
/// offsets are in-bounds — we just propagate the `Err` through `?`.
///
/// The explicit sanity bounds on variable-length fields (session ID, cipher
/// suites, etc.) serve the verifier's *value range* tracker: without them the
/// verifier can't prove that the running offset stays within sane limits.
#[inline(always)]
fn try_parse_sni(ctx: &TcContext) -> Option<()> {

    // ── 1. Ethernet ──────────────────────────────────────────────────────────
    //
    // We only handle plain DIX Ethernet frames (no 802.1Q VLAN tags).
    // ether_type is at byte offset 12.
    let ether_type: u16 = u16::from_be(ctx.load(12).ok()?);
    if ether_type != ETH_P_IP {
        return None;
    }

    // ── 2. IPv4 ──────────────────────────────────────────────────────────────

    let ip_off = ETH_HDR_LEN; // 14
    // First byte of IPv4 header: version (high nibble) + IHL (low nibble).
    let ip_ver_ihl: u8 = ctx.load(ip_off).ok()?;
    let ip_hdr_len = ((ip_ver_ihl & 0x0f) as usize) * 4;
    if ip_hdr_len < 20 { return None; } // Malformed

    let ip_proto: u8 = ctx.load(ip_off + 9).ok()?;
    if ip_proto != IPPROTO_TCP {
        return None;
    }

    // Source and destination addresses (network byte order in packet → host
    // order in the event so userspace can pass directly to Ipv4Addr::from()).
    let src_ip: u32 = u32::from_be(ctx.load(ip_off + 12).ok()?);
    let dst_ip: u32 = u32::from_be(ctx.load(ip_off + 16).ok()?);

    // ── 3. TCP ───────────────────────────────────────────────────────────────

    let tcp_off = ip_off + ip_hdr_len;

    let src_port: u16 = u16::from_be(ctx.load(tcp_off).ok()?);
    let dst_port: u16 = u16::from_be(ctx.load(tcp_off + 2).ok()?);
    if dst_port != PORT_HTTPS {
        return None;
    }

    // Data offset is the high nibble of byte 12 of the TCP header.
    let tcp_doff_byte: u8 = ctx.load(tcp_off + 12).ok()?;
    let tcp_hdr_len = ((tcp_doff_byte >> 4) as usize) * 4;
    if tcp_hdr_len < 20 { return None; }

    // ── 4. TLS Record Layer ──────────────────────────────────────────────────
    //
    // We are looking at the very first application-layer bytes of the TCP
    // stream.  If this is the initial ClientHello the payload starts right
    // after the TCP header.  Fragmented ClientHellos are NOT handled here
    // (Phase 4 concern).

    let mut off = tcp_off + tcp_hdr_len;

    // Record header: content_type (1) | legacy_version (2) | length (2) = 5 B
    let content_type: u8 = ctx.load(off).ok()?;
    if content_type != TLS_CONTENT_HANDSHAKE {
        return None; // Not a TLS handshake record
    }
    off += 1;
    // Skip legacy_version (2 bytes) — we accept any TLS 1.x hello.
    off += 2;
    // Record length — not needed for parsing, skip.
    off += 2;

    // ── 5. TLS Handshake Header ──────────────────────────────────────────────
    //
    // handshake_type (1) | length (3) = 4 bytes

    let handshake_type: u8 = ctx.load(off).ok()?;
    if handshake_type != TLS_HT_CLIENT_HELLO {
        return None; // Could be ServerHello, CertificateRequest, etc.
    }
    off += 1;
    off += 3; // 24-bit handshake length (not needed for forward parsing)

    // ── 6. ClientHello Body ──────────────────────────────────────────────────
    //
    // client_version (2) | random (32) | session_id_length (1) | session_id
    // | cipher_suites_length (2) | cipher_suites
    // | compression_methods_length (1) | compression_methods
    // | extensions_length (2) | extensions

    off += 2;  // client_version
    off += 32; // random

    // Session ID: 0–32 bytes, length prefix is 1 byte.
    let sid_len: u8 = ctx.load(off).ok()?;
    off += 1;
    if sid_len as usize > MAX_SESSION_ID_LEN { return None; }
    off += sid_len as usize;

    // Cipher suites: length prefix is 2 bytes (byte count, not suite count).
    let cs_len: u16 = u16::from_be(ctx.load(off).ok()?);
    off += 2;
    if cs_len as usize > MAX_CIPHER_SUITE_LEN { return None; }
    off += cs_len as usize;

    // Compression methods: length prefix is 1 byte.
    let cm_len: u8 = ctx.load(off).ok()?;
    off += 1;
    if cm_len as usize > MAX_COMP_METHODS_LEN { return None; }
    off += cm_len as usize;

    // Extensions block: 2-byte total length prefix, then extension entries.
    // We don't use the total length for parsing; we rely on per-extension
    // lengths and the loop bound.
    off += 2; // skip extensions_length

    // ── 7. Walk TLS Extensions ───────────────────────────────────────────────
    //
    // Each extension:  type (2) | length (2) | data (length bytes)
    //
    // The loop is bounded by MAX_EXTENSIONS so the BPF verifier can
    // statically verify termination.

    for _ in 0..MAX_EXTENSIONS {
        let ext_type: u16 = u16::from_be(ctx.load(off).ok()?);
        off += 2;
        let ext_len: u16 = u16::from_be(ctx.load(off).ok()?);
        off += 2;

        if ext_type == TLS_EXT_SNI {
            return parse_sni_ext(ctx, off, src_ip, dst_ip, src_port);
        }

        // Not the SNI extension — skip its data.
        if ext_len > 4096 { return None; } // Sanity / verifier range hint
        off += ext_len as usize;
    }

    // ClientHello had no SNI extension (e.g. raw IP connection or old client).
    None
}

// ─── SNI Extension Parser ────────────────────────────────────────────────────

/// Parses the server_name extension payload starting at `off` and emits a
/// perf event.
///
/// Extension payload layout (RFC 6066 §3):
///   server_name_list_length (2)
///   name_type               (1)   — 0x00 = host_name
///   name_length             (2)
///   name                    (name_length bytes)
#[inline(always)]
fn parse_sni_ext(
    ctx: &TcContext,
    mut off: usize,
    src_ip: u32,
    dst_ip: u32,
    src_port: u16,
) -> Option<()> {
    off += 2; // server_name_list_length — not needed

    let name_type: u8 = ctx.load(off).ok()?;
    off += 1;
    if name_type != 0x00 {
        return None; // Only host_name (0) is defined by RFC 6066
    }

    let name_len_raw: u16 = u16::from_be(ctx.load(off).ok()?);
    off += 2;

    // Clamp to MAX_SNI_LEN so we never overflow the hostname array.
    let name_len = (name_len_raw as usize).min(MAX_SNI_LEN);
    if name_len == 0 { return None; }

    let mut event = SniEvent {
        src_ip,
        dst_ip,
        src_port,
        hostname_len: name_len as u16,
        hostname: [0u8; 256],
    };

    // Copy hostname bytes one at a time.  The bound (MAX_SNI_LEN iterations)
    // keeps the verifier happy; the `if i >= name_len { break; }` guard
    // ensures we stop early.
    for i in 0..MAX_SNI_LEN {
        if i >= name_len {
            break;
        }
        event.hostname[i] = ctx.load::<u8>(off + i).ok()?;
    }

    SNI_EVENTS.output(ctx, &event, 0);

    Some(())
}

// ─── Panic handler (required for no_std) ─────────────────────────────────────

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
