//! snipr — Phase 2 userspace loader, SNI event monitor, and route manager.
//!
//! Usage:
//!   sudo ./snipr --iface eth0 \
//!       --route example.com=172.17.0.2:443 \
//!       --route other.org=172.17.0.3:8443

use std::{mem, net::Ipv4Addr, path::PathBuf};

use anyhow::{bail, Context, Result};
use aya::{
    maps::{AsyncPerfEventArray, HashMap as AyaHashMap},
    programs::{tc, SchedClassifier, TcAttachType},
    util::online_cpus,
    Ebpf,
};
use aya_log::EbpfLogger;
use bytes::BytesMut;
use clap::Parser;
use log::{info, warn};
use sni_router_common::{Backend, SniEvent, SniRouteKey, HOSTNAME_KEY_LEN};
use tokio::signal;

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

    /// Only show SNI matching this hostname (substring match).
    #[arg(short, long)]
    filter: Option<String>,
}

// ─── Route parsing ───────────────────────────────────────────────────────────

fn parse_route(s: &str) -> Result<(SniRouteKey, Backend)> {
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

    let mut key = SniRouteKey {
        hostname: [0u8; HOSTNAME_KEY_LEN],
    };
    // Lowercase the hostname (SNI is case-insensitive; BPF also lowercases).
    for (i, b) in hostname.bytes().enumerate() {
        key.hostname[i] = b.to_ascii_lowercase();
    }

    let backend = Backend {
        ip: u32::from_be_bytes(ip.octets()),
        port,
        _pad: 0,
    };

    Ok((key, backend))
}

// ─── Main ────────────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::init();
    let args = Args::parse();

    // ── Load BPF object ──────────────────────────────────────────────────
    let bpf_bytes = std::fs::read(&args.bpf)
        .with_context(|| format!("Failed to read BPF object: {}", args.bpf.display()))?;

    let mut bpf = Ebpf::load(&bpf_bytes).context("Failed to load BPF program")?;

    if let Err(e) = EbpfLogger::init(&mut bpf) {
        warn!("Failed to initialise BPF logger (non-fatal): {e}");
    }

    // ── Populate SNI_ROUTES map ──────────────────────────────────────────
    if !args.routes.is_empty() {
        let mut sni_routes: AyaHashMap<_, SniRouteKey, Backend> = AyaHashMap::try_from(
            bpf.map_mut("SNI_ROUTES")
                .context("Map 'SNI_ROUTES' not found")?,
        )?;

        for route_str in &args.routes {
            let (key, backend) = parse_route(route_str)?;
            let hostname = std::str::from_utf8(
                &key.hostname[..key.hostname.iter().position(|&b| b == 0).unwrap_or(HOSTNAME_KEY_LEN)],
            )
            .unwrap_or("?");
            let ip = Ipv4Addr::from(backend.ip);
            info!("Route: {} → {}:{}", hostname, ip, backend.port);
            sni_routes.insert(key, backend, 0)?;
        }
    }

    // ── Attach TC classifiers ────────────────────────────────────────────
    let _ = tc::qdisc_add_clsact(&args.iface);

    // Ingress
    let ingress: &mut SchedClassifier = bpf
        .program_mut("sni_tc")
        .context("BPF program 'sni_tc' not found")?
        .try_into()?;
    ingress.load().context("Failed to verify/load ingress BPF program")?;
    let _ingress_link = ingress
        .attach(&args.iface, TcAttachType::Ingress)
        .with_context(|| format!("Failed to attach ingress to {}", args.iface))?;

    // Egress
    let egress: &mut SchedClassifier = bpf
        .program_mut("sni_egress_tc")
        .context("BPF program 'sni_egress_tc' not found")?
        .try_into()?;
    egress.load().context("Failed to verify/load egress BPF program")?;
    let _egress_link = egress
        .attach(&args.iface, TcAttachType::Egress)
        .with_context(|| format!("Failed to attach egress to {}", args.iface))?;

    info!(
        "Attached sni_tc (ingress) + sni_egress_tc (egress) to {}",
        args.iface
    );

    // ── Open perf event array ────────────────────────────────────────────
    let perf_map = bpf
        .take_map("SNI_EVENTS")
        .context("Map 'SNI_EVENTS' not found")?;
    let mut perf_array = AsyncPerfEventArray::try_from(perf_map)?;

    let filter = args.filter.clone();

    // Print header
    println!();
    println!("  {:<45}  {:<40}  {}", "CONNECTION", "SNI", "BACKEND");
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
                            "→ {}:{}",
                            Ipv4Addr::from(event.backend_ip),
                            event.backend_port
                        )
                    } else {
                        "(no route)".to_string()
                    };

                    let conn = format!("{}:{} → {}:{}", src, event.src_port, dst, 443);
                    println!("  {:<45}  {:<40}  {}", conn, sni, backend_str);
                }
            }
        });
    }

    // ── Wait for Ctrl-C ──────────────────────────────────────────────────
    signal::ctrl_c().await?;
    println!("\nShutting down — detaching BPF programs.");

    Ok(())
}
