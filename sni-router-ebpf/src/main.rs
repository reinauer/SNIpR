// SPDX-License-Identifier: BSD-2-Clause
//! eBPF TC classifier — dual-stack SNI-based DNAT routing.
//!
//! Supports both IPv4 and IPv6.  All IP addresses are stored as [u8; 16]
//! in network byte order (IPv4 uses first 4 bytes, rest zeroed).

#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::TC_ACT_OK,
    macros::{classifier, map, stream_parser, stream_verdict},
    maps::{HashMap, LruHashMap, PerCpuArray, PerfEventArray, SockHash},
    programs::{SkBuffContext, TcContext},
};
use sni_router_common::*;

// ─── Protocol constants ──────────────────────────────────────────────────────

const ETH_HDR_LEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86DD;
const IPPROTO_TCP: u8 = 6;
const IPV6_HDR_LEN: usize = 40;

const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
const TLS_HT_CLIENT_HELLO: u8 = 0x01;
const TLS_EXT_SNI: u16 = 0x0000;
const PORT_HTTPS: u16 = 443;

const MAX_WILDCARD_DEPTH: usize = 5;
const MAX_SESSION_ID_LEN: usize = 32;
const MAX_CIPHER_SUITE_LEN: usize = 512;
const MAX_COMP_METHODS_LEN: usize = 8;
const MAX_EXTENSIONS: usize = 32;

// ─── BPF maps ────────────────────────────────────────────────────────────────

#[map(name = "SNI_EVENTS")]
static SNI_EVENTS: PerfEventArray<SniEvent> = PerfEventArray::new(0);

/// Scratch buffer for SniEvent (312 bytes — too large for the 512-byte BPF stack).
#[map(name = "SCRATCH")]
static SCRATCH: PerCpuArray<SniEvent> = PerCpuArray::with_max_entries(1, 0);

#[map(name = "SNI_ROUTES")]
static SNI_ROUTES: HashMap<SniRouteKey, Backend> = HashMap::pinned(256, 0);

#[map(name = "CONNTRACK")]
static CONNTRACK: LruHashMap<ConnTrackKey, ConnTrackEntry> =
    LruHashMap::with_max_entries(65536, 0);

#[map(name = "SOCK_PAIR")]
static SOCK_PAIR: SockHash<u32> = SockHash::with_max_entries(65536, 0);

#[map(name = "PEER_LOOKUP")]
static PEER_LOOKUP: HashMap<SockPeerKey, u32> = HashMap::with_max_entries(65536, 0);

/// Scratch buffer for wildcard route key (avoids 256 bytes on the BPF stack).
#[map(name = "WC_SCRATCH")]
static WC_SCRATCH: PerCpuArray<SniRouteKey> = PerCpuArray::with_max_entries(1, 0);

/// Per-CPU counters for observability. Pinned so `snipr stats` can read them.
#[map(name = "STATS")]
static STATS: PerCpuArray<u64> = PerCpuArray::pinned(NUM_STATS, 0);

#[inline(always)]
fn stat_inc(idx: u32) {
    if let Some(v) = STATS.get_ptr_mut(idx) {
        unsafe { *v += 1 };
    }
}

// ─── Parsed header info ─────────────────────────────────────────────────────

struct Hdr {
    ip_off: usize,
    tcp_off: usize,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    src_port: u16,
    dst_port: u16,
    family: u8,
}

/// Parse Ethernet + IP + TCP headers.  Returns None for non-TCP or non-IP.
#[inline(always)]
fn parse_headers(ctx: &TcContext) -> Option<Hdr> {
    let ether_type: u16 = u16::from_be(ctx.load(12).ok()?);
    let ip_off = ETH_HDR_LEN;

    let (tcp_off, family, src_ip, dst_ip) = match ether_type {
        ETH_P_IP => {
            let ver_ihl: u8 = ctx.load(ip_off).ok()?;
            let ihl = ((ver_ihl & 0x0f) as usize) * 4;
            if ihl < 20 { return None; }
            let proto: u8 = ctx.load(ip_off + 9).ok()?;
            if proto != IPPROTO_TCP { return None; }
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            // Read 4-byte IPs (network byte order) into first 4 bytes.
            ctx.load_bytes(ip_off + 12, &mut src[..4]).ok()?;
            ctx.load_bytes(ip_off + 16, &mut dst[..4]).ok()?;
            (ip_off + ihl, FAMILY_V4, src, dst)
        }
        ETH_P_IPV6 => {
            // next_header at offset 6 of IPv6 header.
            let next_hdr: u8 = ctx.load(ip_off + 6).ok()?;
            if next_hdr != IPPROTO_TCP { return None; } // skip extension headers
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            ctx.load_bytes(ip_off + 8, &mut src).ok()?;
            ctx.load_bytes(ip_off + 24, &mut dst).ok()?;
            (ip_off + IPV6_HDR_LEN, FAMILY_V6, src, dst)
        }
        _ => return None,
    };

    let src_port: u16 = u16::from_be(ctx.load(tcp_off).ok()?);
    let dst_port: u16 = u16::from_be(ctx.load(tcp_off + 2).ok()?);

    Some(Hdr { ip_off, tcp_off, src_ip, dst_ip, src_port, dst_port, family })
}

// ─── Ingress entry point ─────────────────────────────────────────────────────

#[classifier]
pub fn sni_tc(mut ctx: TcContext) -> i32 {
    let _ = handle_ingress(&mut ctx);
    TC_ACT_OK as i32
}

#[inline(always)]
fn handle_ingress(ctx: &mut TcContext) -> Option<()> {
    let hdr = parse_headers(ctx)?;
    if hdr.dst_port != PORT_HTTPS { return None; }
    stat_inc(STAT_PACKETS_SEEN);

    // ── Conntrack fast path ──────────────────────────────────────────────
    let ct_key = ConnTrackKey {
        src_ip: hdr.src_ip,
        dst_ip: hdr.dst_ip,
        src_port: hdr.src_port,
        dst_port: hdr.dst_port,
    };

    if let Some(ct_ptr) = CONNTRACK.get_ptr(&ct_key) {
        let ct = unsafe { &*ct_ptr };
        if ct.backend_ip != [0u8; 16] {
            stat_inc(STAT_CONNTRACK_HIT);
            stat_inc(STAT_DNAT_DONE);
            do_dnat(ctx, &hdr, &ct.backend_ip, ct.backend_port, ct.family);
            return Some(());
        }
    }

    // ── Slow path: parse ClientHello for SNI ─────────────────────────────
    let tcp_doff: u8 = ctx.load(hdr.tcp_off + 12).ok()?;
    let tcp_hdr_len = ((tcp_doff >> 4) as usize) * 4;
    if tcp_hdr_len < 20 { return None; }
    let tls_off = hdr.tcp_off + tcp_hdr_len;

    let event = unsafe { &mut *SCRATCH.get_ptr_mut(0)? };
    *event = SniEvent::zeroed();
    event.src_ip = hdr.src_ip;
    event.dst_ip = hdr.dst_ip;
    event.src_port = hdr.src_port;
    event.family = hdr.family;

    if extract_sni(ctx, tls_off, event).is_none() {
        stat_inc(STAT_SNI_PARSE_FAIL);
        return None;
    }
    stat_inc(STAT_SNI_PARSED);

    // ── Route lookup: exact match, then wildcard ────────────────────────
    let route_key = unsafe { &*(event.hostname.as_ptr() as *const SniRouteKey) };
    let backend_ptr = SNI_ROUTES.get_ptr(route_key)
        .or_else(|| wildcard_lookup(event));

    if let Some(bp) = backend_ptr {
        let backend = unsafe { &*bp };

        event.backend_ip = backend.ip;
        event.backend_port = backend.port;

        let fwd_entry = ConnTrackEntry {
            orig_dst_ip: hdr.dst_ip,
            backend_ip: backend.ip,
            orig_dst_port: hdr.dst_port,
            backend_port: backend.port,
            family: backend.family,
            _pad: [0; 3],
        };
        let _ = CONNTRACK.insert(&ct_key, &fwd_entry, 0);

        let rev_key = ConnTrackKey {
            src_ip: backend.ip,
            dst_ip: hdr.src_ip,
            src_port: backend.port,
            dst_port: hdr.src_port,
        };
        let _ = CONNTRACK.insert(&rev_key, &fwd_entry, 0);

        stat_inc(STAT_ROUTE_MATCH);
        stat_inc(STAT_DNAT_DONE);
        do_dnat(ctx, &hdr, &backend.ip, backend.port, backend.family);
    } else {
        stat_inc(STAT_ROUTE_MISS);
    }

    SNI_EVENTS.output(ctx, event, 0);
    Some(())
}

/// Try `*.suffix` for each dot position in the hostname.
/// E.g. for `foo.bar.example.com`, tries `*.bar.example.com`, `*.example.com`, `*.com`.
#[inline(always)]
fn wildcard_lookup(event: &SniEvent) -> Option<*const Backend> {
    let wc_key = unsafe { &mut *WC_SCRATCH.get_ptr_mut(0)? };
    let hn_len = (event.hostname_len as usize).min(MAX_SNI_LEN);
    let mut search_from: usize = 0;

    for _ in 0..MAX_WILDCARD_DEPTH {
        // Find next dot.
        let mut dot_pos: usize = 0;
        let mut found = false;
        for j in 0..MAX_SNI_LEN {
            let pos = search_from + j;
            if pos >= hn_len {
                break;
            }
            if event.hostname[pos] == b'.' {
                dot_pos = pos;
                found = true;
                break;
            }
        }
        if !found {
            break;
        }

        // Build key: "*" + hostname[dot_pos..hn_len]
        wc_key.hostname = [0u8; HOSTNAME_KEY_LEN];
        wc_key.hostname[0] = b'*';
        let suffix_len = hn_len - dot_pos;
        for k in 0..MAX_SNI_LEN {
            if k >= suffix_len {
                break;
            }
            wc_key.hostname[1 + k] = event.hostname[dot_pos + k];
        }

        if let Some(ptr) = SNI_ROUTES.get_ptr(wc_key) {
            return Some(ptr);
        }

        search_from = dot_pos + 1;
    }
    None
}

// ─── Egress entry point ──────────────────────────────────────────────────────

#[classifier]
pub fn sni_egress_tc(mut ctx: TcContext) -> i32 {
    let _ = handle_egress(&mut ctx);
    TC_ACT_OK as i32
}

#[inline(always)]
fn handle_egress(ctx: &mut TcContext) -> Option<()> {
    let hdr = parse_headers(ctx)?;

    let ct_key = ConnTrackKey {
        src_ip: hdr.src_ip,
        dst_ip: hdr.dst_ip,
        src_port: hdr.src_port,
        dst_port: hdr.dst_port,
    };

    if let Some(ct_ptr) = CONNTRACK.get_ptr(&ct_key) {
        let ct = unsafe { &*ct_ptr };
        stat_inc(STAT_SNAT_DONE);
        do_snat(ctx, &hdr, &ct.orig_dst_ip, ct.orig_dst_port, ct.family);
    }

    Some(())
}

// ─── DNAT / SNAT helpers ─────────────────────────────────────────────────────

#[inline(always)]
fn do_dnat(ctx: &mut TcContext, hdr: &Hdr, new_ip: &[u8; 16], new_port: u16, family: u8) {
    let _ = rewrite_dst(ctx, hdr, new_ip, new_port, family);
}

#[inline(always)]
fn do_snat(ctx: &mut TcContext, hdr: &Hdr, new_ip: &[u8; 16], new_port: u16, family: u8) {
    let _ = rewrite_src(ctx, hdr, new_ip, new_port, family);
}

/// Rewrite destination IP + port.
#[inline(always)]
fn rewrite_dst(ctx: &mut TcContext, hdr: &Hdr, new_ip: &[u8; 16], new_port: u16, family: u8) -> Option<()> {
    if family == FAMILY_V4 {
        // IPv4: dst IP at ip_off+16 (4 bytes), header checksum at ip_off+10.
        let old4 = u32::from_ne_bytes([hdr.dst_ip[0], hdr.dst_ip[1], hdr.dst_ip[2], hdr.dst_ip[3]]);
        let new4 = u32::from_ne_bytes([new_ip[0], new_ip[1], new_ip[2], new_ip[3]]);
        let new_bytes: [u8; 4] = [new_ip[0], new_ip[1], new_ip[2], new_ip[3]];
        ctx.store(hdr.ip_off + 16, &new_bytes, 0).ok()?;
        ctx.l3_csum_replace(hdr.ip_off + 10, old4 as u64, new4 as u64, 4).ok()?;
        ctx.l4_csum_replace(hdr.tcp_off + 16, old4 as u64, new4 as u64, 0x10 | 4).ok()?;
    } else {
        // IPv6: dst IP at ip_off+24 (16 bytes), no header checksum.
        let new_bytes: [u8; 16] = *new_ip;
        ctx.store(hdr.ip_off + 24, &new_bytes, 0).ok()?;
        // Update TCP checksum 4 bytes at a time.
        for i in 0..4u32 {
            let o = (i as usize) * 4;
            let old_chunk = u32::from_ne_bytes([hdr.dst_ip[o], hdr.dst_ip[o+1], hdr.dst_ip[o+2], hdr.dst_ip[o+3]]);
            let new_chunk = u32::from_ne_bytes([new_ip[o], new_ip[o+1], new_ip[o+2], new_ip[o+3]]);
            if old_chunk != new_chunk {
                ctx.l4_csum_replace(hdr.tcp_off + 16, old_chunk as u64, new_chunk as u64, 0x10 | 4).ok()?;
            }
        }
    }

    // Port rewrite (same offset in TCP for both v4/v6).
    if hdr.dst_port != new_port {
        let old_port_be = hdr.dst_port.to_be();
        let new_port_be = new_port.to_be();
        ctx.store(hdr.tcp_off + 2, &new_port_be, 0).ok()?;
        ctx.l4_csum_replace(hdr.tcp_off + 16, old_port_be as u64, new_port_be as u64, 2).ok()?;
    }
    Some(())
}

/// Rewrite source IP + port.
#[inline(always)]
fn rewrite_src(ctx: &mut TcContext, hdr: &Hdr, new_ip: &[u8; 16], new_port: u16, family: u8) -> Option<()> {
    if family == FAMILY_V4 {
        let old4 = u32::from_ne_bytes([hdr.src_ip[0], hdr.src_ip[1], hdr.src_ip[2], hdr.src_ip[3]]);
        let new4 = u32::from_ne_bytes([new_ip[0], new_ip[1], new_ip[2], new_ip[3]]);
        let new_bytes: [u8; 4] = [new_ip[0], new_ip[1], new_ip[2], new_ip[3]];
        ctx.store(hdr.ip_off + 12, &new_bytes, 0).ok()?;
        ctx.l3_csum_replace(hdr.ip_off + 10, old4 as u64, new4 as u64, 4).ok()?;
        ctx.l4_csum_replace(hdr.tcp_off + 16, old4 as u64, new4 as u64, 0x10 | 4).ok()?;
    } else {
        let new_bytes: [u8; 16] = *new_ip;
        ctx.store(hdr.ip_off + 8, &new_bytes, 0).ok()?;
        for i in 0..4u32 {
            let o = (i as usize) * 4;
            let old_chunk = u32::from_ne_bytes([hdr.src_ip[o], hdr.src_ip[o+1], hdr.src_ip[o+2], hdr.src_ip[o+3]]);
            let new_chunk = u32::from_ne_bytes([new_ip[o], new_ip[o+1], new_ip[o+2], new_ip[o+3]]);
            if old_chunk != new_chunk {
                ctx.l4_csum_replace(hdr.tcp_off + 16, old_chunk as u64, new_chunk as u64, 0x10 | 4).ok()?;
            }
        }
    }

    if hdr.src_port != new_port {
        let old_port_be = hdr.src_port.to_be();
        let new_port_be = new_port.to_be();
        ctx.store(hdr.tcp_off, &new_port_be, 0).ok()?;
        ctx.l4_csum_replace(hdr.tcp_off + 16, old_port_be as u64, new_port_be as u64, 2).ok()?;
    }
    Some(())
}

// ─── TLS SNI extraction (unchanged — IP-version agnostic) ────────────────────

#[inline(always)]
fn extract_sni(ctx: &TcContext, mut off: usize, event: &mut SniEvent) -> Option<()> {
    let tls_start = off;
    let content_type: u8 = ctx.load(off).ok()?;
    if content_type != TLS_CONTENT_HANDSHAKE { return None; }

    let record_len: u16 = u16::from_be(ctx.load(off + 3).ok()?);
    if record_len < 38 || record_len > 16384 { return None; }
    let record_end = tls_start + 5 + record_len as usize;
    off += 5;

    let hs_type: u8 = ctx.load(off).ok()?;
    if hs_type != TLS_HT_CLIENT_HELLO { return None; }
    off += 4;
    off += 34; // client_version + random

    let sid_len: u8 = ctx.load(off).ok()?;
    off += 1;
    if sid_len as usize > MAX_SESSION_ID_LEN { return None; }
    off += sid_len as usize;

    let cs_len: u16 = u16::from_be(ctx.load(off).ok()?);
    off += 2;
    if cs_len as usize > MAX_CIPHER_SUITE_LEN { return None; }
    off += cs_len as usize;

    let cm_len: u8 = ctx.load(off).ok()?;
    off += 1;
    if cm_len as usize > MAX_COMP_METHODS_LEN { return None; }
    off += cm_len as usize;

    let ext_total: u16 = u16::from_be(ctx.load(off).ok()?);
    off += 2;
    if ext_total as usize > 8192 { return None; }
    let ext_end = off + ext_total as usize;
    let ext_end = if ext_end > record_end { record_end } else { ext_end };

    for _ in 0..MAX_EXTENSIONS {
        if off + 4 > ext_end { break; }
        let ext_type: u16 = u16::from_be(ctx.load(off).ok()?);
        let ext_len: u16 = u16::from_be(ctx.load(off + 2).ok()?);
        off += 4;

        if ext_type == TLS_EXT_SNI {
            return parse_sni_payload(ctx, off, event);
        }
        off += ext_len as usize;
    }
    None
}

#[inline(always)]
fn parse_sni_payload(ctx: &TcContext, mut off: usize, event: &mut SniEvent) -> Option<()> {
    off += 2;
    let name_type: u8 = ctx.load(off).ok()?;
    off += 1;
    if name_type != 0x00 { return None; }

    let name_len_raw: u16 = u16::from_be(ctx.load(off).ok()?);
    off += 2;
    let name_len = (name_len_raw as usize).min(MAX_SNI_LEN);
    if name_len == 0 { return None; }

    event.hostname_len = name_len as u16;
    for i in 0..MAX_SNI_LEN {
        if i >= name_len { break; }
        let mut b: u8 = ctx.load(off + i).ok()?;
        if b >= b'A' && b <= b'Z' { b += 32; }
        event.hostname[i] = b;
    }
    Some(())
}

// ─── Sockmap proxy programs ──────────────────────────────────────────────────

#[stream_parser]
fn snipr_stream_parser(ctx: SkBuffContext) -> u32 {
    ctx.len()
}

#[stream_verdict]
fn snipr_stream_verdict(ctx: SkBuffContext) -> u32 {
    let _ = try_redirect(&ctx);
    1
}

#[inline(always)]
fn try_redirect(ctx: &SkBuffContext) -> Option<()> {
    let family = ctx.skb.family();
    let mut key = SockPeerKey {
        local_ip: [0u8; 16],
        remote_ip: [0u8; 16],
        local_port: ctx.skb.local_port(),
        remote_port: u32::from_be(ctx.skb.remote_port()),
        family: family,
    };

    if family == 2 {
        // AF_INET — pack IPv4 into first 4 bytes (network byte order).
        let lip = ctx.skb.local_ipv4().to_be_bytes();
        let rip = ctx.skb.remote_ipv4().to_be_bytes();
        key.local_ip[..4].copy_from_slice(&lip);
        key.remote_ip[..4].copy_from_slice(&rip);
    } else {
        // AF_INET6 — 4 x u32 in network byte order.
        let lip = ctx.skb.local_ipv6();
        let rip = ctx.skb.remote_ipv6();
        for i in 0..4 {
            let lb = lip[i].to_be_bytes();
            let rb = rip[i].to_be_bytes();
            key.local_ip[i*4..i*4+4].copy_from_slice(&lb);
            key.remote_ip[i*4..i*4+4].copy_from_slice(&rb);
        }
    }

    let peer_key_ptr = PEER_LOOKUP.get_ptr(&key)?;
    let mut peer_key = unsafe { *peer_key_ptr };
    SOCK_PAIR.redirect_skb(ctx, &mut peer_key, 0);
    Some(())
}

// ─── Panic handler ───────────────────────────────────────────────────────────

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
