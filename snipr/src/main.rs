//! snipr — eBPF-based SNI router with sockmap-accelerated proxy.
//!
//! Usage:
//!   sudo ./snipr --iface eth0 \
//!       --route example.com=172.17.0.2:443 \
//!       --route other.org=172.17.0.3:8443 \
//!       --proxy

use std::{
    collections::HashMap as StdHashMap,
    mem,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    os::fd::AsFd,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use anyhow::{bail, Context, Result};
use aya::{
    maps::{AsyncPerfEventArray, HashMap as AyaHashMap, SockHash},
    programs::{tc, SchedClassifier, SkSkb, TcAttachType},
    util::online_cpus,
    Ebpf,
};
use aya_log::EbpfLogger;
use bytes::BytesMut;
use clap::Parser;
use log::{info, warn};
use sni_router_common::{Backend, SniEvent, SniRouteKey, SockPeerKey, HOSTNAME_KEY_LEN};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    signal,
    sync::{Mutex, Semaphore},
    time::timeout,
};

// ─── Constants ───────────────────────────────────────────────────────────────

const HELLO_READ_TIMEOUT: Duration = Duration::from_secs(5);
const BACKEND_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_MAX_CONNECTIONS: usize = 8192;

// ─── CLI ─────────────────────────────────────────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "snipr",
    about = "snipr — kernel-resident SNI router: eBPF-based TLS connection routing",
    version
)]
struct Args {
    /// Network interface to attach to (e.g. eth0, enp3s0, docker0).
    #[arg(short, long, default_value = "eth0")]
    iface: String,

    /// Path to the compiled eBPF object file.
    #[arg(short, long, default_value = "sni-router-ebpf/target/bpfel-unknown-none/release/libsni_router_ebpf.so")]
    bpf: PathBuf,

    /// Add an SNI route: HOSTNAME=IP:PORT (e.g. example.com=172.17.0.2:443).
    /// Can be specified multiple times.
    #[arg(short = 'r', long = "route", value_name = "HOST=IP:PORT")]
    routes: Vec<String>,

    /// Enable sockmap-accelerated proxy mode.
    #[arg(long)]
    proxy: bool,

    /// Listen address for proxy mode.
    #[arg(long, default_value = "0.0.0.0:443")]
    listen: SocketAddr,

    /// Default backend for connections with no matching route (IP:PORT).
    #[arg(long, value_name = "IP:PORT")]
    default_route: Option<String>,

    /// Maximum concurrent proxy connections.
    #[arg(long, default_value_t = DEFAULT_MAX_CONNECTIONS)]
    max_connections: usize,

    /// Only show SNI matching this hostname (substring match).
    #[arg(short, long)]
    filter: Option<String>,
}

// ─── Route parsing ───────────────────────────────────────────────────────────

fn parse_route(s: &str) -> Result<(String, Ipv4Addr, u16)> {
    let (hostname, addr) = s
        .split_once('=')
        .with_context(|| format!("invalid route format: {s:?} (expected HOST=IP:PORT)"))?;

    let (ip_str, port_str) = addr
        .rsplit_once(':')
        .with_context(|| format!("invalid backend address: {addr:?} (expected IP:PORT)"))?;

    let ip: Ipv4Addr = ip_str.parse().with_context(|| format!("invalid IP: {ip_str:?}"))?;
    let port: u16 = port_str.parse().with_context(|| format!("invalid port: {port_str:?}"))?;

    if hostname.is_empty() || hostname.len() > HOSTNAME_KEY_LEN {
        bail!("hostname too long or empty: {hostname:?}");
    }

    Ok((hostname.to_ascii_lowercase(), ip, port))
}

fn parse_backend_addr(s: &str) -> Result<(Ipv4Addr, u16)> {
    let (ip_str, port_str) = s
        .rsplit_once(':')
        .with_context(|| format!("invalid address: {s:?} (expected IP:PORT)"))?;
    let ip: Ipv4Addr = ip_str.parse()?;
    let port: u16 = port_str.parse()?;
    Ok((ip, port))
}

fn make_route_key(hostname: &str) -> SniRouteKey {
    let mut key = SniRouteKey {
        hostname: [0u8; HOSTNAME_KEY_LEN],
    };
    for (i, b) in hostname.bytes().enumerate() {
        key.hostname[i] = b.to_ascii_lowercase();
    }
    key
}

// ─── Userspace SNI parser ────────────────────────────────────────────────────

/// Parse the SNI hostname from a TLS ClientHello byte buffer.
fn parse_sni_from_bytes(data: &[u8]) -> Option<String> {
    if data.len() < 43 || data[0] != 0x16 {
        return None;
    }

    // Validate TLS record length.
    let record_len = u16::from_be_bytes([*data.get(3)?, *data.get(4)?]) as usize;
    if record_len < 38 || data.len() < 5 + record_len {
        return None;
    }
    let record = &data[5..5 + record_len];

    if *record.get(0)? != 0x01 {
        return None; // not ClientHello
    }
    let mut off = 4; // handshake type + length

    off += 34; // client version + random

    // Session ID (0-32 bytes)
    let sid_len = *record.get(off)? as usize;
    if sid_len > 32 {
        return None;
    }
    off += 1 + sid_len;

    // Cipher suites
    let cs_len = u16::from_be_bytes([*record.get(off)?, *record.get(off + 1)?]) as usize;
    off += 2 + cs_len;

    // Compression methods
    let cm_len = *record.get(off)? as usize;
    off += 1 + cm_len;

    // Extensions total length — use as loop bound.
    let ext_total = u16::from_be_bytes([*record.get(off)?, *record.get(off + 1)?]) as usize;
    off += 2;
    let ext_end = (off + ext_total).min(record.len());

    // Walk extensions
    while off + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([record[off], record[off + 1]]);
        let ext_len = u16::from_be_bytes([record[off + 2], record[off + 3]]) as usize;
        off += 4;

        if ext_type == 0x0000 && ext_len >= 5 {
            // SNI: list_len(2) + name_type(1) + name_len(2) + name
            let name_type = *record.get(off + 2)?;
            if name_type != 0x00 {
                return None; // not host_name
            }
            let name_len =
                u16::from_be_bytes([*record.get(off + 3)?, *record.get(off + 4)?]) as usize;
            let name_start = off + 5;
            let name = record.get(name_start..name_start + name_len)?;
            return String::from_utf8(name.to_vec())
                .ok()
                .map(|s| s.to_lowercase());
        }

        off += ext_len;
    }

    None
}

/// Read the full TLS record from the client.  Handles the case where the
/// ClientHello spans multiple TCP segments.
async fn read_client_hello(client: &mut TcpStream) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; 16384];

    // Read at least the 5-byte TLS record header.
    let mut total = 0usize;
    while total < 5 {
        let n = client.read(&mut buf[total..]).await?;
        if n == 0 {
            bail!("client closed before sending TLS record header");
        }
        total += n;
    }

    // Validate and extract record length.
    if buf[0] != 0x16 {
        bail!("not a TLS handshake (content_type=0x{:02x})", buf[0]);
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let needed = 5 + record_len;
    if needed > buf.len() {
        buf.resize(needed, 0);
    }

    // Read remaining bytes of the TLS record.
    while total < needed {
        let n = client.read(&mut buf[total..needed]).await?;
        if n == 0 {
            bail!("client closed mid-ClientHello ({total}/{needed} bytes)");
        }
        total += n;
    }

    buf.truncate(needed);
    Ok(buf)
}

// ─── Sockmap peer key helper ─────────────────────────────────────────────────

fn sock_peer_key(local: SocketAddr, remote: SocketAddr) -> SockPeerKey {
    let (lip, lport) = match local {
        SocketAddr::V4(a) => (u32::from(*a.ip()), a.port()),
        _ => (0, 0),
    };
    let (rip, rport) = match remote {
        SocketAddr::V4(a) => (u32::from(*a.ip()), a.port()),
        _ => (0, 0),
    };
    SockPeerKey {
        local_ip: lip,
        remote_ip: rip,
        local_port: lport as u32,
        remote_port: rport as u32,
    }
}

// ─── Shared proxy state ──────────────────────────────────────────────────────

struct ProxyMaps {
    sock_pair: Mutex<SockHash<aya::maps::MapData, u32>>,
    peer_lookup: Mutex<AyaHashMap<aya::maps::MapData, SockPeerKey, u32>>,
}

static CONN_ID: AtomicU64 = AtomicU64::new(0);

/// RAII guard that removes sockmap entries on drop (covers early returns,
/// panics, and task cancellation).
struct MapGuard<'a> {
    maps: &'a ProxyMaps,
    client_key: u32,
    backend_key: u32,
    client_peer: SockPeerKey,
    backend_peer: SockPeerKey,
}

impl<'a> MapGuard<'a> {
    fn new(
        maps: &'a ProxyMaps,
        client_key: u32,
        backend_key: u32,
        client_peer: SockPeerKey,
        backend_peer: SockPeerKey,
    ) -> Self {
        Self {
            maps,
            client_key,
            backend_key,
            client_peer,
            backend_peer,
        }
    }
}

impl Drop for MapGuard<'_> {
    fn drop(&mut self) {
        // Use try_lock to avoid deadlock if we're in a panic during a lock.
        if let Ok(mut sp) = self.maps.sock_pair.try_lock() {
            let _ = sp.remove(&self.client_key);
            let _ = sp.remove(&self.backend_key);
        }
        if let Ok(mut pl) = self.maps.peer_lookup.try_lock() {
            let _ = pl.remove(&self.client_peer);
            let _ = pl.remove(&self.backend_peer);
        }
    }
}

// ─── Connection handler ──────────────────────────────────────────────────────

async fn handle_connection(
    mut client: TcpStream,
    client_addr: SocketAddr,
    routes: &StdHashMap<String, (Ipv4Addr, u16)>,
    default_route: Option<(Ipv4Addr, u16)>,
    maps: &ProxyMaps,
) -> Result<()> {
    // 1. Read ClientHello with timeout.
    let hello = timeout(HELLO_READ_TIMEOUT, read_client_hello(&mut client))
        .await
        .map_err(|_| anyhow::anyhow!("timeout reading ClientHello"))??;

    // 2. Parse SNI.
    let sni = parse_sni_from_bytes(&hello);

    // 3. Look up route (with default fallback).
    let (backend_ip, backend_port) = if let Some(ref sni) = sni {
        if let Some(&backend) = routes.get(sni) {
            backend
        } else if let Some(default) = default_route {
            default
        } else {
            bail!("no route for {sni}");
        }
    } else if let Some(default) = default_route {
        default
    } else {
        bail!("no SNI in ClientHello and no default route");
    };

    // 4. Connect to backend with timeout.
    let backend_addr = SocketAddrV4::new(backend_ip, backend_port);
    let mut backend = timeout(
        BACKEND_CONNECT_TIMEOUT,
        TcpStream::connect(backend_addr),
    )
    .await
    .map_err(|_| anyhow::anyhow!("timeout connecting to backend {backend_addr}"))?
    .with_context(|| format!("connect to backend {backend_addr}"))?;

    // 5. Insert both sockets into sockmap BEFORE writing ClientHello.
    let client_local = client.local_addr()?;
    let backend_local = backend.local_addr()?;
    let backend_remote = backend.peer_addr()?;

    let conn_id = (CONN_ID.fetch_add(1, Ordering::Relaxed) % (u32::MAX as u64 / 2)) as u32;
    let client_key = conn_id * 2;
    let backend_key = conn_id * 2 + 1;

    let client_peer = sock_peer_key(client_local, client_addr);
    let backend_peer = sock_peer_key(backend_local, backend_remote);

    {
        let mut sp = maps.sock_pair.lock().await;
        sp.insert(client_key, client.as_fd(), 0)
            .context("insert client into SOCK_PAIR")?;
        sp.insert(backend_key, backend.as_fd(), 0)
            .context("insert backend into SOCK_PAIR")?;
    }
    {
        let mut pl = maps.peer_lookup.lock().await;
        pl.insert(client_peer, backend_key, 0)
            .context("insert client peer lookup")?;
        pl.insert(backend_peer, client_key, 0)
            .context("insert backend peer lookup")?;
    }

    // RAII guard ensures map cleanup on all exit paths.
    let _guard = MapGuard::new(maps, client_key, backend_key, client_peer, backend_peer);

    // 6. Forward the ClientHello to the backend.
    backend.write_all(&hello).await?;

    let sni_display = sni.as_deref().unwrap_or("<no SNI>");
    println!(
        "  {:<45}  {:<40}  -> {}:{}",
        format!("{} -> {}", client_addr, client_local),
        sni_display,
        backend_ip,
        backend_port,
    );

    // 7. Park until one side closes.  All data flows through BPF.
    let mut d1 = [0u8; 1];
    let mut d2 = [0u8; 1];
    tokio::select! {
        _ = client.read(&mut d1) => {},
        _ = backend.read(&mut d2) => {},
    }

    // _guard drops here, cleaning up maps.
    Ok(())
}

// ─── Main ────────────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::init();
    let args = Args::parse();

    // ── Parse default route ──────────────────────────────────────────────
    let default_route = args
        .default_route
        .as_deref()
        .map(parse_backend_addr)
        .transpose()
        .context("invalid --default-route")?;

    // ── Load BPF object ──────────────────────────────────────────────────
    let bpf_bytes = std::fs::read(&args.bpf)
        .with_context(|| format!("Failed to read BPF object: {}", args.bpf.display()))?;

    let mut bpf = Ebpf::load(&bpf_bytes).context("Failed to load BPF program")?;

    if let Err(e) = EbpfLogger::init(&mut bpf) {
        warn!("Failed to initialise BPF logger (non-fatal): {e}");
    }

    // ── Parse routes ─────────────────────────────────────────────────────
    let mut route_table: StdHashMap<String, (Ipv4Addr, u16)> = StdHashMap::new();

    if !args.routes.is_empty() {
        let mut sni_routes: AyaHashMap<_, SniRouteKey, Backend> = AyaHashMap::try_from(
            bpf.map_mut("SNI_ROUTES")
                .context("Map 'SNI_ROUTES' not found")?,
        )?;

        for route_str in &args.routes {
            let (hostname, ip, port) = parse_route(route_str)?;
            info!("Route: {} -> {}:{}", hostname, ip, port);
            let key = make_route_key(&hostname);
            let backend = Backend {
                ip: u32::from(ip),
                port,
                _pad: 0,
            };
            sni_routes.insert(key, backend, 0)?;
            route_table.insert(hostname, (ip, port));
        }
    }

    if let Some((ip, port)) = default_route {
        info!("Default route: -> {}:{}", ip, port);
    }

    // ── Attach TC classifiers (monitoring) ────────────────────────────────
    let _ = tc::qdisc_add_clsact(&args.iface);

    let ingress: &mut SchedClassifier = bpf
        .program_mut("sni_tc")
        .context("BPF program 'sni_tc' not found")?
        .try_into()?;
    ingress
        .load()
        .context("Failed to verify/load ingress BPF program")?;
    let _ingress_link = ingress
        .attach(&args.iface, TcAttachType::Ingress)
        .with_context(|| format!("Failed to attach ingress to {}", args.iface))?;

    let egress: &mut SchedClassifier = bpf
        .program_mut("sni_egress_tc")
        .context("BPF program 'sni_egress_tc' not found")?
        .try_into()?;
    egress
        .load()
        .context("Failed to verify/load egress BPF program")?;
    let _egress_link = egress
        .attach(&args.iface, TcAttachType::Egress)
        .with_context(|| format!("Failed to attach egress to {}", args.iface))?;

    info!("Attached TC classifiers to {}", args.iface);

    // ── Proxy mode: attach sockmap programs + start listener ─────────────
    let proxy_maps = if args.proxy {
        let sock_pair_map = bpf
            .take_map("SOCK_PAIR")
            .context("Map 'SOCK_PAIR' not found")?;
        let sock_pair: SockHash<_, u32> = SockHash::try_from(sock_pair_map)?;
        let map_fd = sock_pair.fd().try_clone()?;

        let peer_map = bpf
            .take_map("PEER_LOOKUP")
            .context("Map 'PEER_LOOKUP' not found")?;
        let peer_lookup: AyaHashMap<_, SockPeerKey, u32> = AyaHashMap::try_from(peer_map)?;

        let parser: &mut SkSkb = bpf
            .program_mut("snipr_stream_parser")
            .context("BPF program 'snipr_stream_parser' not found")?
            .try_into()?;
        parser.load().context("Failed to load stream_parser")?;
        let _parser_link = parser.attach(&map_fd)?;

        let verdict: &mut SkSkb = bpf
            .program_mut("snipr_stream_verdict")
            .context("BPF program 'snipr_stream_verdict' not found")?
            .try_into()?;
        verdict.load().context("Failed to load stream_verdict")?;
        let _verdict_link = verdict.attach(&map_fd)?;

        info!("Attached sockmap programs (stream_parser + stream_verdict)");

        Some(Arc::new(ProxyMaps {
            sock_pair: Mutex::new(sock_pair),
            peer_lookup: Mutex::new(peer_lookup),
        }))
    } else {
        None
    };

    // ── Open perf event array ────────────────────────────────────────────
    let perf_map = bpf
        .take_map("SNI_EVENTS")
        .context("Map 'SNI_EVENTS' not found")?;
    let mut perf_array = AsyncPerfEventArray::try_from(perf_map)?;

    let filter = args.filter.clone();

    // Print header
    println!();
    println!(
        "  {:<45}  {:<40}  {}",
        "CONNECTION", "SNI", "BACKEND"
    );
    println!("  {}", "─".repeat(95));

    // ── Spawn per-CPU perf readers ───────────────────────────────────────
    let cpus = online_cpus().map_err(|(msg, err)| anyhow::anyhow!("{msg}: {err}"))?;

    for cpu_id in cpus {
        let mut buf = perf_array
            .open(cpu_id, Some(256))
            .with_context(|| format!("Failed to open perf buffer for CPU {cpu_id}"))?;

        let filter = filter.clone();

        tokio::spawn(async move {
            let event_size = mem::size_of::<SniEvent>() + 4;
            let mut buffers: Vec<BytesMut> =
                (0..32).map(|_| BytesMut::with_capacity(event_size)).collect();

            loop {
                let events = match buf.read_events(&mut buffers).await {
                    Ok(e) => e,
                    Err(e) => {
                        warn!("CPU {cpu_id} perf read error: {e}");
                        break;
                    }
                };

                if events.lost > 0 {
                    warn!("CPU {cpu_id}: lost {} perf events", events.lost);
                }

                for i in 0..events.read {
                    let raw = &buffers[i];
                    if raw.len() < mem::size_of::<SniEvent>() {
                        continue;
                    }

                    let event: SniEvent =
                        unsafe { (raw.as_ptr() as *const SniEvent).read_unaligned() };

                    let sni_len = event.hostname_len as usize;
                    if sni_len == 0 || sni_len > HOSTNAME_KEY_LEN {
                        continue;
                    }

                    let sni = match std::str::from_utf8(&event.hostname[..sni_len]) {
                        Ok(s) => s,
                        Err(_) => "<invalid utf-8>",
                    };

                    if let Some(ref f) = filter {
                        if !sni.contains(f.as_str()) {
                            continue;
                        }
                    }

                    let src = Ipv4Addr::from(event.src_ip);
                    let dst = Ipv4Addr::from(event.dst_ip);

                    let backend_str = if event.backend_ip != 0 {
                        format!(
                            "-> {}:{}",
                            Ipv4Addr::from(event.backend_ip),
                            event.backend_port
                        )
                    } else {
                        "(no route)".to_string()
                    };

                    let conn = format!("{}:{} -> {}:{}", src, event.src_port, dst, 443);
                    println!("  {:<45}  {:<40}  {}", conn, sni, backend_str);
                }
            }
        });
    }

    // ── Proxy listener ───────────────────────────────────────────────────
    if let Some(maps) = proxy_maps {
        let route_table = Arc::new(route_table);
        let semaphore = Arc::new(Semaphore::new(args.max_connections));
        let listener = TcpListener::bind(args.listen)
            .await
            .with_context(|| format!("bind proxy listener on {}", args.listen))?;
        info!(
            "Proxy listening on {} (max {} connections)",
            args.listen, args.max_connections
        );

        tokio::spawn(async move {
            loop {
                let (stream, addr) = match listener.accept().await {
                    Ok(v) => v,
                    Err(e) => {
                        warn!("accept error: {e}");
                        continue;
                    }
                };

                let permit = match semaphore.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        warn!("connection limit reached, rejecting {addr}");
                        drop(stream);
                        continue;
                    }
                };

                let routes = route_table.clone();
                let maps = maps.clone();

                tokio::spawn(async move {
                    if let Err(e) =
                        handle_connection(stream, addr, &routes, default_route, &maps).await
                    {
                        warn!("{addr}: {e}");
                    }
                    drop(permit); // release connection slot
                });
            }
        });
    }

    // ── Wait for Ctrl-C ──────────────────────────────────────────────────
    signal::ctrl_c().await?;
    println!("\nShutting down — detaching BPF programs.");

    Ok(())
}
