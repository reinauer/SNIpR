//! eBPF TC classifier — Phase 2: SNI-based DNAT routing.
//!
//! Two programs in one object:
//!
//! - **sni_tc** (ingress): For TCP port-443 traffic, checks the conntrack map
//!   for an existing DNAT decision.  On a miss, parses the TLS ClientHello to
//!   extract the SNI hostname, looks it up in the route map, inserts conntrack
//!   entries (forward + reverse), and rewrites the destination IP/port.
//!
//! - **sni_egress_tc** (egress): Performs reverse SNAT on return traffic from
//!   backend containers, rewriting the source back to the original destination
//!   the client connected to.
//!
//! **Known limitation (TCP SYN gap):** The SYN packet arrives before the
//! ClientHello, so it cannot be DNATed.  For connections where the SYN must
//! reach the backend, a userspace shim or sk_lookup program (Phase 4) is
//! required for the initial handshake.  Post-handshake packets are handled
//! entirely in kernel via the conntrack map.

#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::TC_ACT_OK,
    macros::{classifier, map, stream_parser, stream_verdict},
    maps::{HashMap, LruHashMap, PerfEventArray, SockHash},
    programs::{SkBuffContext, TcContext},
};
use sni_router_common::*;

// ─── Protocol constants ──────────────────────────────────────────────────────

const ETH_HDR_LEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const IPPROTO_TCP: u8 = 6;

const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
const TLS_HT_CLIENT_HELLO: u8 = 0x01;
const TLS_EXT_SNI: u16 = 0x0000;

const PORT_HTTPS: u16 = 443;

const MAX_SESSION_ID_LEN: usize = 32;
const MAX_CIPHER_SUITE_LEN: usize = 512;
const MAX_COMP_METHODS_LEN: usize = 8;
const MAX_EXTENSIONS: usize = 32;

/// BPF_F_PSEUDO_HDR (0x10) — tell l4_csum_replace that the changed field is
/// part of the TCP/UDP pseudo-header (i.e. an IP address).
const F_PSEUDO_HDR_4: u64 = 0x10 | 4;

// ─── BPF maps ────────────────────────────────────────────────────────────────

#[map(name = "SNI_EVENTS")]
static SNI_EVENTS: PerfEventArray<SniEvent> = PerfEventArray::new(0);

/// Hostname → backend mapping, populated by userspace.
#[map(name = "SNI_ROUTES")]
static SNI_ROUTES: HashMap<SniRouteKey, Backend> = HashMap::with_max_entries(256, 0);

/// Connection-tracking table (TC DNAT mode).
#[map(name = "CONNTRACK")]
static CONNTRACK: LruHashMap<ConnTrackKey, ConnTrackEntry> =
    LruHashMap::with_max_entries(65536, 0);

/// Sockmap storing paired sockets (proxy mode).  Key = connection_id * 2
/// (client) or connection_id * 2 + 1 (backend).  Userspace inserts both
/// sockets; sk_skb programs redirect data between them.
#[map(name = "SOCK_PAIR")]
static SOCK_PAIR: SockHash<u32> = SockHash::with_max_entries(65536, 0);

/// Maps a socket's 4-tuple → the peer socket's SOCK_PAIR key.
/// All fields in host byte order (BPF normalizes before lookup).
#[map(name = "PEER_LOOKUP")]
static PEER_LOOKUP: HashMap<SockPeerKey, u32> = HashMap::with_max_entries(65536, 0);

// ─── Ingress entry point ─────────────────────────────────────────────────────

#[classifier]
pub fn sni_tc(mut ctx: TcContext) -> i32 {
    let _ = handle_ingress(&mut ctx);
    TC_ACT_OK as i32
}

#[inline(always)]
fn handle_ingress(ctx: &mut TcContext) -> Option<()> {
    // ── Parse Ethernet / IPv4 / TCP ──────────────────────────────────────
    let ether_type: u16 = u16::from_be(ctx.load(12).ok()?);
    if ether_type != ETH_P_IP {
        return None;
    }

    let ip_off = ETH_HDR_LEN;
    let ip_ver_ihl: u8 = ctx.load(ip_off).ok()?;
    let ip_hdr_len = ((ip_ver_ihl & 0x0f) as usize) * 4;
    if ip_hdr_len < 20 {
        return None;
    }

    let ip_proto: u8 = ctx.load(ip_off + 9).ok()?;
    if ip_proto != IPPROTO_TCP {
        return None;
    }

    let src_ip: u32 = u32::from_be(ctx.load(ip_off + 12).ok()?);
    let dst_ip: u32 = u32::from_be(ctx.load(ip_off + 16).ok()?);

    let tcp_off = ip_off + ip_hdr_len;
    let src_port: u16 = u16::from_be(ctx.load(tcp_off).ok()?);
    let dst_port: u16 = u16::from_be(ctx.load(tcp_off + 2).ok()?);

    if dst_port != PORT_HTTPS {
        return None;
    }

    // ── Conntrack lookup (fast path for established flows) ───────────────
    let ct_key = ConnTrackKey {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
    };

    if let Some(ct_ptr) = CONNTRACK.get_ptr(&ct_key) {
        let ct = unsafe { &*ct_ptr };
        if ct.backend_ip != 0 {
            do_dnat(ctx, ip_off, tcp_off, dst_ip, dst_port, ct.backend_ip, ct.backend_port);
            return Some(());
        }
    }

    // ── Slow path: parse TLS ClientHello for SNI ─────────────────────────
    let tcp_doff_byte: u8 = ctx.load(tcp_off + 12).ok()?;
    let tcp_hdr_len = ((tcp_doff_byte >> 4) as usize) * 4;
    if tcp_hdr_len < 20 {
        return None;
    }

    let tls_off = tcp_off + tcp_hdr_len;

    let mut event = SniEvent::zeroed();
    event.src_ip = src_ip;
    event.dst_ip = dst_ip;
    event.src_port = src_port;

    if extract_sni(ctx, tls_off, &mut event).is_none() {
        return None; // Not a ClientHello or parse error — pass through silently
    }

    // ── Route lookup ─────────────────────────────────────────────────────
    // Reinterpret the event's hostname buffer as a SniRouteKey (same layout).
    let route_key = unsafe { &*(event.hostname.as_ptr() as *const SniRouteKey) };

    if let Some(backend_ptr) = SNI_ROUTES.get_ptr(route_key) {
        let backend = unsafe { &*backend_ptr };

        event.backend_ip = backend.ip;
        event.backend_port = backend.port;

        // Insert forward conntrack entry (for subsequent ingress packets).
        let fwd_entry = ConnTrackEntry {
            orig_dst_ip: dst_ip,
            orig_dst_port: dst_port,
            backend_ip: backend.ip,
            backend_port: backend.port,
            _pad1: 0,
            _pad2: 0,
        };
        let _ = CONNTRACK.insert(&ct_key, &fwd_entry, 0);

        // Insert reverse conntrack entry (for egress SNAT).
        let rev_key = ConnTrackKey {
            src_ip: backend.ip,
            dst_ip: src_ip,
            src_port: backend.port,
            dst_port: src_port,
        };
        let _ = CONNTRACK.insert(&rev_key, &fwd_entry, 0);

        // DNAT this packet.
        do_dnat(ctx, ip_off, tcp_off, dst_ip, dst_port, backend.ip, backend.port);
    }

    // Emit perf event (with or without route match).
    SNI_EVENTS.output(ctx, &event, 0);

    Some(())
}

// ─── Egress entry point ──────────────────────────────────────────────────────

#[classifier]
pub fn sni_egress_tc(mut ctx: TcContext) -> i32 {
    let _ = handle_egress(&mut ctx);
    TC_ACT_OK as i32
}

#[inline(always)]
fn handle_egress(ctx: &mut TcContext) -> Option<()> {
    let ether_type: u16 = u16::from_be(ctx.load(12).ok()?);
    if ether_type != ETH_P_IP {
        return None;
    }

    let ip_off = ETH_HDR_LEN;
    let ip_ver_ihl: u8 = ctx.load(ip_off).ok()?;
    let ip_hdr_len = ((ip_ver_ihl & 0x0f) as usize) * 4;
    if ip_hdr_len < 20 {
        return None;
    }

    let ip_proto: u8 = ctx.load(ip_off + 9).ok()?;
    if ip_proto != IPPROTO_TCP {
        return None;
    }

    let src_ip: u32 = u32::from_be(ctx.load(ip_off + 12).ok()?);
    let dst_ip: u32 = u32::from_be(ctx.load(ip_off + 16).ok()?);

    let tcp_off = ip_off + ip_hdr_len;
    let src_port: u16 = u16::from_be(ctx.load(tcp_off).ok()?);
    let dst_port: u16 = u16::from_be(ctx.load(tcp_off + 2).ok()?);

    // Reverse conntrack lookup: is this a return packet from a DNATed backend?
    let ct_key = ConnTrackKey {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
    };

    if let Some(ct_ptr) = CONNTRACK.get_ptr(&ct_key) {
        let ct = unsafe { &*ct_ptr };
        // SNAT: rewrite source from backend to the original destination the
        // client connected to.
        do_snat(ctx, ip_off, tcp_off, src_ip, src_port, ct.orig_dst_ip, ct.orig_dst_port);
    }

    Some(())
}

// ─── DNAT / SNAT helpers ─────────────────────────────────────────────────────

/// Rewrite destination IP + port and fix checksums (IP header + TCP).
#[inline(always)]
fn do_dnat(
    ctx: &mut TcContext,
    ip_off: usize,
    tcp_off: usize,
    old_ip: u32,
    old_port: u16,
    new_ip: u32,
    new_port: u16,
) {
    let _ = do_dnat_inner(ctx, ip_off, tcp_off, old_ip, old_port, new_ip, new_port);
}

#[inline(always)]
fn do_dnat_inner(
    ctx: &mut TcContext,
    ip_off: usize,
    tcp_off: usize,
    old_ip: u32,
    old_port: u16,
    new_ip: u32,
    new_port: u16,
) -> Option<()> {
    let old_ip_be = old_ip.to_be();
    let new_ip_be = new_ip.to_be();

    // Rewrite destination IP (offset 16 in IPv4 header).
    ctx.store(ip_off + 16, &new_ip_be, 0).ok()?;
    ctx.l3_csum_replace(ip_off + 10, old_ip_be as u64, new_ip_be as u64, 4).ok()?;
    ctx.l4_csum_replace(tcp_off + 16, old_ip_be as u64, new_ip_be as u64, F_PSEUDO_HDR_4)
        .ok()?;

    // Rewrite destination port (offset 2 in TCP header).
    if old_port != new_port {
        let old_port_be = old_port.to_be();
        let new_port_be = new_port.to_be();
        ctx.store(tcp_off + 2, &new_port_be, 0).ok()?;
        ctx.l4_csum_replace(tcp_off + 16, old_port_be as u64, new_port_be as u64, 2).ok()?;
    }

    Some(())
}

/// Rewrite source IP + port and fix checksums (reverse of DNAT).
#[inline(always)]
fn do_snat(
    ctx: &mut TcContext,
    ip_off: usize,
    tcp_off: usize,
    old_ip: u32,
    old_port: u16,
    new_ip: u32,
    new_port: u16,
) {
    let _ = do_snat_inner(ctx, ip_off, tcp_off, old_ip, old_port, new_ip, new_port);
}

#[inline(always)]
fn do_snat_inner(
    ctx: &mut TcContext,
    ip_off: usize,
    tcp_off: usize,
    old_ip: u32,
    old_port: u16,
    new_ip: u32,
    new_port: u16,
) -> Option<()> {
    let old_ip_be = old_ip.to_be();
    let new_ip_be = new_ip.to_be();

    // Rewrite source IP (offset 12 in IPv4 header).
    ctx.store(ip_off + 12, &new_ip_be, 0).ok()?;
    ctx.l3_csum_replace(ip_off + 10, old_ip_be as u64, new_ip_be as u64, 4).ok()?;
    ctx.l4_csum_replace(tcp_off + 16, old_ip_be as u64, new_ip_be as u64, F_PSEUDO_HDR_4)
        .ok()?;

    // Rewrite source port (offset 0 in TCP header).
    if old_port != new_port {
        let old_port_be = old_port.to_be();
        let new_port_be = new_port.to_be();
        ctx.store(tcp_off, &new_port_be, 0).ok()?;
        ctx.l4_csum_replace(tcp_off + 16, old_port_be as u64, new_port_be as u64, 2).ok()?;
    }

    Some(())
}

// ─── TLS SNI extraction ─────────────────────────────────────────────────────

/// Parse TLS ClientHello starting at `tls_off` and fill `event.hostname` +
/// `event.hostname_len`.  Returns `Some(())` on success.
#[inline(always)]
fn extract_sni(ctx: &TcContext, mut off: usize, event: &mut SniEvent) -> Option<()> {
    let tls_start = off;

    // TLS Record Layer: content_type (1) | version (2) | length (2)
    let content_type: u8 = ctx.load(off).ok()?;
    if content_type != TLS_CONTENT_HANDSHAKE {
        return None;
    }

    // Validate TLS record length.
    let record_len: u16 = u16::from_be(ctx.load(off + 3).ok()?);
    if record_len < 38 || record_len > 16384 {
        return None;
    }
    let record_end = tls_start + 5 + record_len as usize;
    off += 5;

    // Handshake header: type (1) | length (3)
    let hs_type: u8 = ctx.load(off).ok()?;
    if hs_type != TLS_HT_CLIENT_HELLO {
        return None;
    }
    off += 4;

    // ClientHello: client_version (2) + random (32) = 34
    off += 34;

    // Session ID (1-byte length prefix, 0-32 bytes)
    let sid_len: u8 = ctx.load(off).ok()?;
    off += 1;
    if sid_len as usize > MAX_SESSION_ID_LEN {
        return None;
    }
    off += sid_len as usize;

    // Cipher suites (2-byte length prefix)
    let cs_len: u16 = u16::from_be(ctx.load(off).ok()?);
    off += 2;
    if cs_len as usize > MAX_CIPHER_SUITE_LEN {
        return None;
    }
    off += cs_len as usize;

    // Compression methods (1-byte length prefix)
    let cm_len: u8 = ctx.load(off).ok()?;
    off += 1;
    if cm_len as usize > MAX_COMP_METHODS_LEN {
        return None;
    }
    off += cm_len as usize;

    // Extensions total length — use as upper bound for the walk.
    let ext_total: u16 = u16::from_be(ctx.load(off).ok()?);
    off += 2;
    if ext_total as usize > 8192 {
        return None; // Sanity / verifier range hint
    }
    let ext_end = off + ext_total as usize;
    // Also clamp to the TLS record boundary.
    let ext_end = if ext_end > record_end { record_end } else { ext_end };

    // Walk extensions looking for SNI (type 0x0000).
    for _ in 0..MAX_EXTENSIONS {
        if off + 4 > ext_end {
            break;
        }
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

/// Parse the server_name extension payload and copy the hostname into `event`.
/// Also lowercases the hostname for case-insensitive route lookup.
#[inline(always)]
fn parse_sni_payload(ctx: &TcContext, mut off: usize, event: &mut SniEvent) -> Option<()> {
    off += 2; // server_name_list_length

    let name_type: u8 = ctx.load(off).ok()?;
    off += 1;
    if name_type != 0x00 {
        return None;
    }

    let name_len_raw: u16 = u16::from_be(ctx.load(off).ok()?);
    off += 2;

    let name_len = (name_len_raw as usize).min(MAX_SNI_LEN);
    if name_len == 0 {
        return None;
    }

    event.hostname_len = name_len as u16;

    // Copy hostname bytes, lowercasing ASCII A-Z → a-z.
    for i in 0..MAX_SNI_LEN {
        if i >= name_len {
            break;
        }
        let mut b: u8 = ctx.load(off + i).ok()?;
        if b >= b'A' && b <= b'Z' {
            b += 32;
        }
        event.hostname[i] = b;
    }

    Some(())
}

// ─── Sockmap proxy programs ───────────────────────────────────────────────────

/// Stream parser: accept all available data as a single message.
/// Required by the kernel before stream_verdict can fire.
#[stream_parser]
fn snipr_stream_parser(ctx: SkBuffContext) -> u32 {
    ctx.len()
}

/// Stream verdict: redirect received data to the paired socket.
/// If the peer lookup fails, returns SK_PASS (1) so data falls through
/// to the userspace socket (graceful degradation).
#[stream_verdict]
fn snipr_stream_verdict(ctx: SkBuffContext) -> u32 {
    let _ = try_redirect(&ctx);
    1 // SK_PASS — redirect if helper succeeded, else deliver to userspace
}

#[inline(always)]
fn try_redirect(ctx: &SkBuffContext) -> Option<()> {
    let key = SockPeerKey {
        local_ip: u32::from_be(ctx.skb.local_ipv4()),
        remote_ip: u32::from_be(ctx.skb.remote_ipv4()),
        local_port: ctx.skb.local_port(),
        remote_port: u32::from_be(ctx.skb.remote_port()),
    };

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
