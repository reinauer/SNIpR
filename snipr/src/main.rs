// SPDX-License-Identifier: BSD-2-Clause
//! snipr — eBPF-based SNI router with sockmap-accelerated proxy.
//!
//! Usage:
//!   sudo snipr run --iface lo --proxy --listen 127.0.0.1:443 \
//!       --config /etc/snipr/config.toml
//!   snipr route add other.org 172.17.0.3:8443
//!   snipr route del other.org
//!   snipr route list

use std::{
    collections::HashMap as StdHashMap,
    mem,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::AsFd,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use anyhow::{bail, Context, Result};
use aya::{
    maps::{AsyncPerfEventArray, HashMap as AyaHashMap, MapData, PerCpuArray, PerCpuValues, SockHash},
    programs::{tc, SchedClassifier, SkSkb, TcAttachType},
    util::online_cpus,
    EbpfLoader,
};
use aya_log::EbpfLogger;
use bollard::{
    container::{InspectContainerOptions, ListContainersOptions},
    system::EventsOptions,
    Docker,
};
use bytes::BytesMut;
use clap::{Parser, Subcommand};
use futures_util::StreamExt;
use log::{info, warn};
use sni_router_common::{
    Backend, SniEvent, SniRouteKey, SockPeerKey, FAMILY_V4, FAMILY_V6, HOSTNAME_KEY_LEN,
    NUM_STATS,
};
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
const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_MAX_CONNECTIONS: usize = 8192;

// ─── CLI ─────────────────────────────────────────────────────────────────────

#[derive(Parser)]
#[command(
    name = "snipr",
    about = "snipr — kernel-resident SNI router: eBPF-based TLS connection routing",
    version
)]
struct Cli {
    /// BPF map pin directory (maps persist here across restarts).
    #[arg(long, default_value = "/sys/fs/bpf/snipr", global = true)]
    pin_path: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Load BPF programs, attach to interface, and start monitoring/proxy.
    Run(RunArgs),
    /// Manage SNI routes at runtime (maps must be pinned by a running instance).
    #[command(subcommand)]
    Route(RouteCmd),
    /// Show BPF and proxy statistics.
    Stats,
}

#[derive(clap::Args, Debug)]
struct RunArgs {
    /// Network interface to attach to.
    #[arg(short, long, default_value = "eth0")]
    iface: String,

    /// Path to the compiled eBPF object file.
    #[arg(short, long, default_value = "sni-router-ebpf/target/bpfel-unknown-none/release/libsni_router_ebpf.so")]
    bpf: PathBuf,

    /// Config file (TOML).  See example config for format.
    #[arg(short, long, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Add an SNI route: HOSTNAME=IP:PORT.  Can be specified multiple times.
    /// Routes from --config and --route are merged (--route wins on conflict).
    #[arg(short = 'r', long = "route", value_name = "HOST=IP:PORT")]
    routes: Vec<String>,

    /// Enable sockmap-accelerated proxy mode.
    #[arg(long)]
    proxy: bool,

    /// Listen address for proxy mode.
    #[arg(long, default_value = "0.0.0.0:443")]
    listen: SocketAddr,

    /// Send PROXY protocol v1 header to backends so they see the real
    /// client IP.  Backends must be configured to accept PROXY protocol.
    #[arg(long)]
    proxy_protocol: bool,

    /// Watch Docker for containers with a `snipr.hostname` label and
    /// automatically add/remove routes.  Optional `snipr.port` label
    /// overrides the default backend port (443).
    #[arg(long)]
    docker: bool,

    /// Default backend for unmatched routes or missing SNI (IP:PORT).
    #[arg(long, value_name = "IP:PORT")]
    default_route: Option<String>,

    /// Maximum concurrent proxy connections.
    #[arg(long, default_value_t = DEFAULT_MAX_CONNECTIONS)]
    max_connections: usize,

    /// Only show SNI matching this hostname (substring match).
    #[arg(short, long)]
    filter: Option<String>,
}

// ─── Config file ─────────────────────────────────────────────────────────────

/// Per-route value: either a simple "IP:PORT" string or an extended table
/// with optional `proxy_protocol` override.
///
/// ```toml
/// [routes]
/// "example.com" = "172.17.0.2:443"
/// "other.org" = { backend = "172.17.0.3:8443", proxy_protocol = true }
/// ```
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum RouteValue {
    Simple(String),
    Extended {
        backend: String,
        #[serde(default)]
        proxy_protocol: bool,
    },
}

impl RouteValue {
    fn backend_str(&self) -> &str {
        match self {
            RouteValue::Simple(s) => s,
            RouteValue::Extended { backend, .. } => backend,
        }
    }

    /// Resolve per-route proxy_protocol: explicit setting wins, otherwise
    /// fall back to the global default.
    fn proxy_protocol(&self, global_default: bool) -> bool {
        match self {
            RouteValue::Simple(_) => global_default,
            RouteValue::Extended { proxy_protocol, .. } => *proxy_protocol,
        }
    }
}

/// TOML config file format:
///
/// ```toml
/// default_route = "172.17.0.2:443"
///
/// [routes]
/// "example.com" = "172.17.0.2:443"
/// "other.org" = { backend = "172.17.0.3:8443", proxy_protocol = true }
/// ```
#[derive(serde::Deserialize, Default)]
struct ConfigFile {
    default_route: Option<String>,
    #[serde(default)]
    routes: StdHashMap<String, RouteValue>,
}

#[derive(Subcommand)]
enum RouteCmd {
    /// Add or update an SNI route.
    Add {
        /// Hostname (e.g. example.com).
        hostname: String,
        /// Backend address (e.g. 172.17.0.2:443).
        backend: String,
        /// Send PROXY protocol v1 header for this route.
        #[arg(long)]
        proxy_protocol: bool,
    },
    /// Remove an SNI route.
    Del {
        /// Hostname to remove.
        hostname: String,
    },
    /// List all configured SNI routes.
    List,
}

// ─── IP helpers ──────────────────────────────────────────────────────────

fn ip_to_bytes(ip: IpAddr) -> ([u8; 16], u8) {
    match ip {
        IpAddr::V4(v4) => {
            let mut b = [0u8; 16];
            b[..4].copy_from_slice(&v4.octets());
            (b, FAMILY_V4)
        }
        IpAddr::V6(v6) => (v6.octets(), FAMILY_V6),
    }
}

fn ip_from_bytes(bytes: &[u8; 16], family: u8) -> IpAddr {
    if family == FAMILY_V4 {
        IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
    } else {
        IpAddr::V6(Ipv6Addr::from(*bytes))
    }
}

// ─── Route helpers ───────────────────────────────────────────────────────────

fn parse_route_flag(s: &str) -> Result<(String, IpAddr, u16)> {
    let (hostname, addr) = s
        .split_once('=')
        .with_context(|| format!("invalid route: {s:?} (expected HOST=IP:PORT)"))?;
    let (ip, port) = parse_backend_addr(addr)?;
    if hostname.is_empty() || hostname.len() > HOSTNAME_KEY_LEN {
        bail!("hostname too long or empty: {hostname:?}");
    }
    Ok((hostname.to_ascii_lowercase(), ip, port))
}

/// Parse "IP:PORT" (IPv4) or "[IPv6]:PORT".
fn parse_backend_addr(s: &str) -> Result<(IpAddr, u16)> {
    let addr: SocketAddr = s
        .parse()
        .with_context(|| format!("invalid address: {s:?} (expected IP:PORT or [IPv6]:PORT)"))?;
    Ok((addr.ip(), addr.port()))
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

fn hostname_from_key(key: &SniRouteKey) -> &str {
    let len = key
        .hostname
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(HOSTNAME_KEY_LEN);
    std::str::from_utf8(&key.hostname[..len]).unwrap_or("?")
}

/// Look up a route by exact match, then wildcard (*.suffix).
/// Returns (ip, port, proxy_protocol).
fn lookup_route(
    routes: &AyaHashMap<MapData, SniRouteKey, Backend>,
    sni: &str,
) -> Option<(IpAddr, u16, bool)> {
    // Exact match.
    let key = make_route_key(sni);
    if let Ok(b) = routes.get(&key, 0) {
        return Some((ip_from_bytes(&b.ip, b.family), b.port, b.proxy_protocol != 0));
    }
    // Wildcard: try *.suffix for each dot position.
    let mut hostname = sni;
    for _ in 0..5 {
        let dot_pos = hostname.find('.')?;
        let wildcard = format!("*{}", &hostname[dot_pos..]);
        let key = make_route_key(&wildcard);
        if let Ok(b) = routes.get(&key, 0) {
            return Some((ip_from_bytes(&b.ip, b.family), b.port, b.proxy_protocol != 0));
        }
        hostname = &hostname[dot_pos + 1..];
    }
    None
}

// ─── Route subcommands (operate on pinned maps) ─────────────────────────────

fn open_pinned_routes(pin_path: &Path) -> Result<AyaHashMap<MapData, SniRouteKey, Backend>> {
    let map_path = pin_path.join("SNI_ROUTES");
    let map_data = MapData::from_pin(&map_path)
        .with_context(|| format!("open pinned map at {} (is `snipr run` active?)", map_path.display()))?;
    // MapData → Map::HashMap → AyaHashMap
    Ok(AyaHashMap::try_from(aya::maps::Map::HashMap(map_data))?)
}

fn cmd_route_add(pin_path: &Path, hostname: &str, backend_str: &str, proxy_protocol: bool) -> Result<()> {
    let (ip, port) = parse_backend_addr(backend_str)?;
    let mut routes = open_pinned_routes(pin_path)?;
    let key = make_route_key(&hostname.to_ascii_lowercase());
    let (ip_bytes, family) = ip_to_bytes(ip);
    let backend = Backend { ip: ip_bytes, port, family, proxy_protocol: u8::from(proxy_protocol) };
    routes.insert(key, backend, 0)?;
    println!(
        "added: {} -> {}:{}{}",
        hostname.to_ascii_lowercase(), ip, port,
        if proxy_protocol { " [proxy-protocol]" } else { "" },
    );
    Ok(())
}

fn cmd_route_del(pin_path: &Path, hostname: &str) -> Result<()> {
    let mut routes = open_pinned_routes(pin_path)?;
    let key = make_route_key(&hostname.to_ascii_lowercase());
    routes.remove(&key).context("route not found")?;
    println!("removed: {}", hostname.to_ascii_lowercase());
    Ok(())
}

fn cmd_route_list(pin_path: &Path) -> Result<()> {
    let routes = open_pinned_routes(pin_path)?;
    let mut count = 0;
    for result in routes.iter() {
        let (key, backend) = result?;
        let ip = ip_from_bytes(&backend.ip, backend.family);
        let pp = if backend.proxy_protocol != 0 { " [proxy-protocol]" } else { "" };
        println!("  {} -> {}:{}{}", hostname_from_key(&key), ip, backend.port, pp);
        count += 1;
    }
    if count == 0 {
        println!("  (no routes)");
    }
    Ok(())
}

// ─── Stats subcommand ────────────────────────────────────────────────────────

const STAT_NAMES: [&str; NUM_STATS as usize] = [
    "packets_seen",
    "conntrack_hit",
    "sni_parsed",
    "sni_parse_fail",
    "route_match",
    "route_miss",
    "dnat_done",
    "snat_done",
];

fn cmd_stats(pin_path: &Path) -> Result<()> {
    // BPF counters (per-CPU, sum across CPUs).
    let stats_path = pin_path.join("STATS");
    if let Ok(map_data) = MapData::from_pin(&stats_path) {
        let stats: PerCpuArray<_, u64> =
            PerCpuArray::try_from(aya::maps::Map::PerCpuArray(map_data))?;

        println!("BPF counters:");
        for idx in 0..NUM_STATS {
            let values: PerCpuValues<u64> = stats.get(&idx, 0)?;
            let total: u64 = values.iter().sum();
            println!("  {:<20} {}", STAT_NAMES[idx as usize], total);
        }
    } else {
        println!("BPF counters: (not available — is `snipr run` active?)");
    }

    // Routes
    println!();
    println!("Routes:");
    match open_pinned_routes(pin_path) {
        Ok(routes) => {
            let mut count = 0u32;
            for result in routes.iter() {
                let (key, backend) = result?;
                let ip = ip_from_bytes(&backend.ip, backend.family);
                println!("  {} -> {}:{}", hostname_from_key(&key), ip, backend.port);
                count += 1;
            }
            println!("  ({count} routes)");
        }
        Err(_) => println!("  (not available)"),
    }

    Ok(())
}

// ─── Userspace SNI parser ────────────────────────────────────────────────────

fn parse_sni_from_bytes(data: &[u8]) -> Option<String> {
    if data.len() < 43 || data[0] != 0x16 {
        return None;
    }

    let record_len = u16::from_be_bytes([*data.get(3)?, *data.get(4)?]) as usize;
    if record_len < 38 || data.len() < 5 + record_len {
        return None;
    }
    let record = &data[5..5 + record_len];

    if *record.get(0)? != 0x01 {
        return None;
    }
    let mut off = 4;
    off += 34;

    let sid_len = *record.get(off)? as usize;
    if sid_len > 32 {
        return None;
    }
    off += 1 + sid_len;

    let cs_len = u16::from_be_bytes([*record.get(off)?, *record.get(off + 1)?]) as usize;
    off += 2 + cs_len;

    let cm_len = *record.get(off)? as usize;
    off += 1 + cm_len;

    let ext_total = u16::from_be_bytes([*record.get(off)?, *record.get(off + 1)?]) as usize;
    off += 2;
    let ext_end = (off + ext_total).min(record.len());

    while off + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([record[off], record[off + 1]]);
        let ext_len = u16::from_be_bytes([record[off + 2], record[off + 3]]) as usize;
        off += 4;

        if ext_type == 0x0000 && ext_len >= 5 {
            let name_type = *record.get(off + 2)?;
            if name_type != 0x00 {
                return None;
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

async fn read_client_hello(client: &mut TcpStream) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; 16384];
    let mut total = 0usize;

    while total < 5 {
        let n = client.read(&mut buf[total..]).await?;
        if n == 0 {
            bail!("client closed before sending TLS record header");
        }
        total += n;
    }

    if buf[0] != 0x16 {
        bail!("not a TLS handshake (content_type=0x{:02x})", buf[0]);
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let needed = 5 + record_len;
    if needed > buf.len() {
        buf.resize(needed, 0);
    }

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

// ─── Sockmap helpers ─────────────────────────────────────────────────────────

fn sock_peer_key(local: SocketAddr, remote: SocketAddr) -> SockPeerKey {
    let mut key = SockPeerKey {
        local_ip: [0u8; 16],
        remote_ip: [0u8; 16],
        local_port: local.port() as u32,
        remote_port: remote.port() as u32,
        family: if local.is_ipv4() { 2 } else { 10 },
    };
    match local.ip() {
        IpAddr::V4(v4) => key.local_ip[..4].copy_from_slice(&v4.octets()),
        IpAddr::V6(v6) => key.local_ip = v6.octets(),
    }
    match remote.ip() {
        IpAddr::V4(v4) => key.remote_ip[..4].copy_from_slice(&v4.octets()),
        IpAddr::V6(v6) => key.remote_ip = v6.octets(),
    }
    key
}

struct ProxyMaps {
    sock_pair: Mutex<SockHash<MapData, u32>>,
    peer_lookup: Mutex<AyaHashMap<MapData, SockPeerKey, u32>>,
}

static CONN_ID: AtomicU64 = AtomicU64::new(0);
static ACTIVE_CONNS: AtomicU64 = AtomicU64::new(0);
static TOTAL_CONNS: AtomicU64 = AtomicU64::new(0);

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
        Self { maps, client_key, backend_key, client_peer, backend_peer }
    }
}

impl Drop for MapGuard<'_> {
    fn drop(&mut self) {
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

// ─── Proxy connection handler ────────────────────────────────────────────────

async fn handle_connection(
    mut client: TcpStream,
    client_addr: SocketAddr,
    routes: &AyaHashMap<MapData, SniRouteKey, Backend>,
    default_route: Option<(IpAddr, u16)>,
    global_proxy_protocol: bool,
    maps: &ProxyMaps,
) -> Result<()> {
    ACTIVE_CONNS.fetch_add(1, Ordering::Relaxed);
    TOTAL_CONNS.fetch_add(1, Ordering::Relaxed);

    let hello = timeout(HELLO_READ_TIMEOUT, read_client_hello(&mut client))
        .await
        .map_err(|_| anyhow::anyhow!("timeout reading ClientHello"))??;

    let sni = parse_sni_from_bytes(&hello);

    // Route lookup: exact match, then wildcard (*.suffix), then default.
    // Per-route proxy_protocol overrides the global flag; default_route
    // uses the global flag.
    let (backend_ip, backend_port, proxy_protocol) = if let Some(ref sni) = sni {
        match lookup_route(routes, sni) {
            Some((ip, port, pp)) => (ip, port, pp),
            None => {
                let (ip, port) = default_route
                    .with_context(|| format!("no route for {sni}"))?;
                (ip, port, global_proxy_protocol)
            }
        }
    } else {
        let (ip, port) = default_route.context("no SNI in ClientHello and no default route")?;
        (ip, port, global_proxy_protocol)
    };

    let backend_addr = SocketAddr::new(backend_ip, backend_port);
    let mut backend = timeout(BACKEND_CONNECT_TIMEOUT, TcpStream::connect(backend_addr))
        .await
        .map_err(|_| anyhow::anyhow!("timeout connecting to {backend_addr}"))?
        .with_context(|| format!("connect to {backend_addr}"))?;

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
        pl.insert(client_peer, backend_key, 0)?;
        pl.insert(backend_peer, client_key, 0)?;
    }

    let _guard = MapGuard::new(maps, client_key, backend_key, client_peer, backend_peer);

    // Send PROXY protocol v1 header so the backend sees the real client IP.
    if proxy_protocol {
        let proto = if client_addr.is_ipv4() { "TCP4" } else { "TCP6" };
        let header = format!(
            "PROXY {} {} {} {} {}\r\n",
            proto,
            client_addr.ip(),
            client_local.ip(),
            client_addr.port(),
            client_local.port(),
        );
        backend.write_all(header.as_bytes()).await?;
    }

    backend.write_all(&hello).await?;

    let sni_display = sni.as_deref().unwrap_or("<no SNI>");
    println!(
        "  {:<45}  {:<40}  -> {}:{}",
        format!("{} -> {}", client_addr, client_local),
        sni_display,
        backend_ip,
        backend_port,
    );

    let mut d1 = [0u8; 1];
    let mut d2 = [0u8; 1];
    tokio::select! {
        _ = client.read(&mut d1) => {},
        _ = backend.read(&mut d2) => {},
    }

    ACTIVE_CONNS.fetch_sub(1, Ordering::Relaxed);
    Ok(())
}

// ─── Run subcommand ──────────────────────────────────────────────────────────

async fn cmd_run(args: RunArgs, pin_path: &Path) -> Result<()> {
    // ── Load config file (if any) ────────────────────────────────────────
    let cfg = if let Some(ref path) = args.config {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read config file {}", path.display()))?;
        toml::from_str::<ConfigFile>(&text)
            .with_context(|| format!("parse config file {}", path.display()))?
    } else {
        ConfigFile::default()
    };

    // CLI --default-route wins over config file.
    let default_route = args
        .default_route
        .as_deref()
        .or(cfg.default_route.as_deref())
        .map(parse_backend_addr)
        .transpose()
        .context("invalid default_route")?;

    let bpf_bytes = std::fs::read(&args.bpf)
        .with_context(|| format!("Failed to read BPF object: {}", args.bpf.display()))?;

    std::fs::create_dir_all(pin_path)
        .with_context(|| format!("create pin dir {}", pin_path.display()))?;

    let mut bpf = EbpfLoader::new()
        .map_pin_path(pin_path)
        .load(&bpf_bytes)
        .context("Failed to load BPF program")?;

    if let Err(e) = EbpfLogger::init(&mut bpf) {
        warn!("Failed to initialise BPF logger (non-fatal): {e}");
    }

    // ── Populate routes: config file first, then CLI flags (override) ────
    {
        let mut sni_routes: AyaHashMap<_, SniRouteKey, Backend> = AyaHashMap::try_from(
            bpf.map_mut("SNI_ROUTES")
                .context("Map 'SNI_ROUTES' not found")?,
        )?;

        // Routes from config file.
        for (hostname, route_val) in &cfg.routes {
            let (ip, port) = parse_backend_addr(route_val.backend_str())
                .with_context(|| format!("config: invalid backend for {hostname}"))?;
            let pp = route_val.proxy_protocol(args.proxy_protocol);
            let host = hostname.to_ascii_lowercase();
            info!("Route (config): {host} -> {ip}:{port}{}", if pp { " [PP]" } else { "" });
            let key = make_route_key(&host);
            let (ip_bytes, family) = ip_to_bytes(ip);
            let backend = Backend { ip: ip_bytes, port, family, proxy_protocol: u8::from(pp) };
            sni_routes.insert(key, backend, 0)?;
        }

        // Routes from CLI flags (override config on conflict).
        let pp_byte = u8::from(args.proxy_protocol);
        for route_str in &args.routes {
            let (hostname, ip, port) = parse_route_flag(route_str)?;
            info!("Route (cli): {hostname} -> {ip}:{port}{}", if args.proxy_protocol { " [PP]" } else { "" });
            let key = make_route_key(&hostname);
            let (ip_bytes, family) = ip_to_bytes(ip);
            let backend = Backend { ip: ip_bytes, port, family, proxy_protocol: pp_byte };
            sni_routes.insert(key, backend, 0)?;
        }
    }

    if let Some((ip, port)) = default_route {
        info!("Default route: -> {}:{}", ip, port);
    }

    // ── Attach TC classifiers ────────────────────────────────────────────
    let _ = tc::qdisc_add_clsact(&args.iface);

    let ingress: &mut SchedClassifier = bpf
        .program_mut("sni_tc")
        .context("BPF program 'sni_tc' not found")?
        .try_into()?;
    ingress.load().context("Failed to load ingress program")?;
    let _ingress_link = ingress
        .attach(&args.iface, TcAttachType::Ingress)
        .with_context(|| format!("attach ingress to {}", args.iface))?;

    let egress: &mut SchedClassifier = bpf
        .program_mut("sni_egress_tc")
        .context("BPF program 'sni_egress_tc' not found")?
        .try_into()?;
    egress.load().context("Failed to load egress program")?;
    let _egress_link = egress
        .attach(&args.iface, TcAttachType::Egress)
        .with_context(|| format!("attach egress to {}", args.iface))?;

    info!("Attached TC classifiers to {}", args.iface);

    // ── Proxy mode ───────────────────────────────────────────────────────
    let proxy_maps = if args.proxy {
        let sock_pair_map = bpf.take_map("SOCK_PAIR").context("Map 'SOCK_PAIR' not found")?;
        let sock_pair: SockHash<_, u32> = SockHash::try_from(sock_pair_map)?;
        let map_fd = sock_pair.fd().try_clone()?;

        let peer_map = bpf.take_map("PEER_LOOKUP").context("Map 'PEER_LOOKUP' not found")?;
        let peer_lookup: AyaHashMap<_, SockPeerKey, u32> = AyaHashMap::try_from(peer_map)?;

        let parser: &mut SkSkb = bpf
            .program_mut("snipr_stream_parser")
            .context("BPF program 'snipr_stream_parser' not found")?
            .try_into()?;
        parser.load()?;
        let _parser_link = parser.attach(&map_fd)?;

        let verdict: &mut SkSkb = bpf
            .program_mut("snipr_stream_verdict")
            .context("BPF program 'snipr_stream_verdict' not found")?
            .try_into()?;
        verdict.load()?;
        let _verdict_link = verdict.attach(&map_fd)?;

        info!("Attached sockmap programs");

        Some(Arc::new(ProxyMaps {
            sock_pair: Mutex::new(sock_pair),
            peer_lookup: Mutex::new(peer_lookup),
        }))
    } else {
        None
    };

    // ── Open route map for proxy lookups (read-only handle) ──────────────
    let routes_for_proxy = if args.proxy {
        let map = bpf.take_map("SNI_ROUTES").context("Map 'SNI_ROUTES' not found")?;
        Some(Arc::new(AyaHashMap::<_, SniRouteKey, Backend>::try_from(map)?))
    } else {
        None
    };

    // ── Perf event readers ───────────────────────────────────────────────
    let perf_map = bpf.take_map("SNI_EVENTS").context("Map 'SNI_EVENTS' not found")?;
    let mut perf_array = AsyncPerfEventArray::try_from(perf_map)?;
    let filter = args.filter.clone();

    println!();
    println!("  {:<45}  {:<40}  {}", "CONNECTION", "SNI", "BACKEND");
    println!("  {}", "─".repeat(95));

    let cpus = online_cpus().map_err(|(msg, err)| anyhow::anyhow!("{msg}: {err}"))?;
    for cpu_id in cpus {
        let mut buf = perf_array
            .open(cpu_id, Some(256))
            .with_context(|| format!("open perf buffer for CPU {cpu_id}"))?;
        let filter = filter.clone();

        tokio::spawn(async move {
            let event_size = mem::size_of::<SniEvent>() + 4;
            let mut buffers: Vec<BytesMut> =
                (0..32).map(|_| BytesMut::with_capacity(event_size)).collect();

            loop {
                let events = match buf.read_events(&mut buffers).await {
                    Ok(e) => e,
                    Err(e) => { warn!("CPU {cpu_id} perf read: {e}"); break; }
                };
                if events.lost > 0 {
                    warn!("CPU {cpu_id}: lost {} perf events", events.lost);
                }
                for i in 0..events.read {
                    let raw = &buffers[i];
                    if raw.len() < mem::size_of::<SniEvent>() { continue; }
                    let event: SniEvent =
                        unsafe { (raw.as_ptr() as *const SniEvent).read_unaligned() };
                    let sni_len = event.hostname_len as usize;
                    if sni_len == 0 || sni_len > HOSTNAME_KEY_LEN { continue; }
                    let sni = std::str::from_utf8(&event.hostname[..sni_len]).unwrap_or("?");
                    if let Some(ref f) = filter {
                        if !sni.contains(f.as_str()) { continue; }
                    }
                    let backend_str = if event.backend_ip != [0u8; 16] {
                        format!("-> {}:{}", ip_from_bytes(&event.backend_ip, event.family), event.backend_port)
                    } else {
                        "(no route)".to_string()
                    };
                    let src = ip_from_bytes(&event.src_ip, event.family);
                    let dst = ip_from_bytes(&event.dst_ip, event.family);
                    let conn = format!("{}:{} -> {}:{}", src, event.src_port, dst, 443);
                    println!("  {:<45}  {:<40}  {}", conn, sni, backend_str);
                }
            }
        });
    }

    // ── Docker integration ──────────────────────────────────────────────
    if args.docker {
        let pin = pin_path.to_path_buf();
        tokio::spawn(async move {
            if let Err(e) = docker_watcher(&pin).await {
                warn!("Docker watcher exited: {e}");
            }
        });
    }

    // ── Proxy listener ───────────────────────────────────────────────────
    let proxy_protocol = args.proxy_protocol;
    if let (Some(maps), Some(routes_map)) = (proxy_maps, routes_for_proxy) {
        let semaphore = Arc::new(Semaphore::new(args.max_connections));
        let listener = TcpListener::bind(args.listen).await
            .with_context(|| format!("bind {}", args.listen))?;
        info!("Proxy listening on {} (max {} conns)", args.listen, args.max_connections);

        // Accept loop runs until Ctrl-C.
        tokio::spawn(async move {
            loop {
                let stream_result = tokio::select! {
                    r = listener.accept() => r,
                    _ = signal::ctrl_c() => break,
                };
                let (stream, addr) = match stream_result {
                    Ok(v) => v,
                    Err(e) => { warn!("accept: {e}"); continue; }
                };
                let permit = match semaphore.clone().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => { warn!("connection limit, rejecting {addr}"); drop(stream); continue; }
                };
                let routes = routes_map.clone();
                let maps = maps.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_connection(
                        stream, addr, &routes, default_route, proxy_protocol, &maps,
                    ).await {
                        warn!("{addr}: {e}");
                    }
                    drop(permit);
                });
            }
            // Accept loop exited — listener is dropped, no new connections.
        });
    }

    signal::ctrl_c().await?;

    let active = ACTIVE_CONNS.load(Ordering::Relaxed);
    if active > 0 {
        println!(
            "\nShutting down — draining {active} active connection(s) ({}s timeout)...",
            DRAIN_TIMEOUT.as_secs()
        );
        let deadline = tokio::time::Instant::now() + DRAIN_TIMEOUT;
        loop {
            let n = ACTIVE_CONNS.load(Ordering::Relaxed);
            if n == 0 {
                println!("All connections drained.");
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                println!("Drain timeout — {n} connection(s) still active, exiting.");
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    } else {
        println!("\nShutting down.");
    }

    Ok(())
}

// ─── Docker integration ──────────────────────────────────────────────────────

/// Watch Docker for containers with `snipr.hostname` labels and automatically
/// add/remove routes.  Optional `snipr.port` label overrides backend port
/// (default 443).
async fn docker_watcher(pin_path: &Path) -> Result<()> {
    let docker = Docker::connect_with_local_defaults()
        .context("connect to Docker daemon")?;

    // Initial scan of running containers.
    let containers = docker
        .list_containers(Some(ListContainersOptions::<String> {
            all: false,
            ..Default::default()
        }))
        .await
        .context("list Docker containers")?;

    for c in &containers {
        if let Some(id) = c.id.as_deref() {
            sync_container_route(&docker, pin_path, id, true).await;
        }
    }

    // Watch for start/die events.
    let mut filters = StdHashMap::new();
    filters.insert("type".to_string(), vec!["container".to_string()]);
    filters.insert(
        "event".to_string(),
        vec!["start".to_string(), "die".to_string()],
    );

    let mut events = docker.events(Some(EventsOptions {
        filters,
        ..Default::default()
    }));

    while let Some(event) = events.next().await {
        let event = match event {
            Ok(e) => e,
            Err(e) => {
                warn!("Docker event error: {e}");
                continue;
            }
        };

        let action = event.action.as_deref().unwrap_or("");
        let id = match event.actor.as_ref().and_then(|a| a.id.as_deref()) {
            Some(id) => id,
            None => continue,
        };

        match action {
            "start" => sync_container_route(&docker, pin_path, id, true).await,
            "die" => {
                // On die, read hostname from event attributes (container is gone).
                if let Some(hostname) = event
                    .actor
                    .as_ref()
                    .and_then(|a| a.attributes.as_ref())
                    .and_then(|attrs| attrs.get("snipr.hostname"))
                {
                    for host in hostname.split(',') {
                        let host = host.trim().to_ascii_lowercase();
                        if host.is_empty() {
                            continue;
                        }
                        if let Ok(mut routes) = open_pinned_routes(pin_path) {
                            let key = make_route_key(&host);
                            let _ = routes.remove(&key);
                            println!("  [docker] removed route: {host}");
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Ok(())
}

/// Inspect a container and add/remove its route based on `snipr.hostname` label.
async fn sync_container_route(docker: &Docker, pin_path: &Path, id: &str, add: bool) {
    let info = match docker
        .inspect_container(id, None::<InspectContainerOptions>)
        .await
    {
        Ok(info) => info,
        Err(e) => {
            warn!("inspect container {}: {e}", &id[..12.min(id.len())]);
            return;
        }
    };

    let labels = match info.config.as_ref().and_then(|c| c.labels.as_ref()) {
        Some(l) => l,
        None => return,
    };

    let hostname_label = match labels.get("snipr.hostname") {
        Some(h) => h.clone(),
        None => return,
    };

    let port: u16 = labels
        .get("snipr.port")
        .and_then(|p| p.parse().ok())
        .unwrap_or(443);

    let proxy_protocol: bool = labels
        .get("snipr.proxy_protocol")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);

    // Find the container's first IPv4 address.
    let ip_str = info
        .network_settings
        .as_ref()
        .and_then(|ns| ns.networks.as_ref())
        .and_then(|nets| {
            nets.values()
                .find_map(|n| n.ip_address.as_ref().filter(|ip| !ip.is_empty()))
        });

    let ip_str = match ip_str {
        Some(ip) => ip.clone(),
        None => {
            warn!(
                "container {} has snipr.hostname but no IP",
                &id[..12.min(id.len())]
            );
            return;
        }
    };

    let ip: IpAddr = match ip_str.parse() {
        Ok(ip) => ip,
        Err(_) => {
            warn!("container {} has invalid IP: {ip_str}", &id[..12.min(id.len())]);
            return;
        }
    };

    let mut routes = match open_pinned_routes(pin_path) {
        Ok(r) => r,
        Err(e) => {
            warn!("open pinned routes: {e}");
            return;
        }
    };

    for host in hostname_label.split(',') {
        let host = host.trim().to_ascii_lowercase();
        if host.is_empty() {
            continue;
        }
        let key = make_route_key(&host);
        if add {
            let (ip_bytes, family) = ip_to_bytes(IpAddr::from(ip));
            let backend = Backend {
                ip: ip_bytes,
                port,
                family,
                proxy_protocol: u8::from(proxy_protocol),
            };
            if routes.insert(key, backend, 0).is_ok() {
                println!("  [docker] route: {host} -> {ip}:{port}");
            }
        } else {
            let _ = routes.remove(&key);
            println!("  [docker] removed route: {host}");
        }
    }
}

// ─── Main ────────────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::init();
    let cli = Cli::parse();

    match cli.command {
        Commands::Run(args) => cmd_run(args, &cli.pin_path).await,
        Commands::Route(RouteCmd::Add { hostname, backend, proxy_protocol }) => {
            cmd_route_add(&cli.pin_path, &hostname, &backend, proxy_protocol)
        }
        Commands::Route(RouteCmd::Del { hostname }) => {
            cmd_route_del(&cli.pin_path, &hostname)
        }
        Commands::Route(RouteCmd::List) => {
            cmd_route_list(&cli.pin_path)
        }
        Commands::Stats => {
            cmd_stats(&cli.pin_path)
        }
    }
}
