//! snipr — Phase 1 userspace loader and SNI event monitor.
//!
//! Usage:
//!   sudo ./snipr --iface eth0 --bpf sni-router-ebpf/target/bpfel-unknown-none/release/sni_router_ebpf.o
//!
//! What it does:
//!   1. Loads the compiled BPF object from disk.
//!   2. Attaches the `sni_tc` TC-ingress classifier to the specified interface.
//!   3. Reads `SniEvent` records from the perf ring buffer and pretty-prints them.
//!   4. On Ctrl-C, detaches the program cleanly (aya's Drop impl).

use std::{mem, net::Ipv4Addr, path::PathBuf};

use anyhow::{Context, Result};
use aya::{
    maps::AsyncPerfEventArray,
    programs::{tc, SchedClassifier, TcAttachType},
    util::online_cpus,
    Ebpf,
};
use aya_log::EbpfLogger;
use bytes::BytesMut;
use clap::Parser;
use log::{info, warn};
use sni_router_common::SniEvent;
use tokio::signal;

// ─── CLI ─────────────────────────────────────────────────────────────────────

#[derive(Parser, Debug)]
#[command(
    name = "snipr",
    about = "snipr — kernel-resident SNI router: zero-userspace TLS connection routing via eBPF",
    version
)]
struct Args {
    /// Network interface to attach to (e.g. eth0, enp3s0, docker0).
    #[arg(short, long, default_value = "eth0")]
    iface: String,

    /// Path to the compiled eBPF object file (sni_router_ebpf.o).
    #[arg(short, long, default_value = "sni-router-ebpf/target/bpfel-unknown-none/release/libsni_router_ebpf.so")]
    bpf: PathBuf,

    /// Only show SNI matching this hostname (substring match).  Omit to show all.
    #[arg(short, long)]
    filter: Option<String>,
}

// ─── Main ────────────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::init();
    let args = Args::parse();

    // ── Load BPF object ──────────────────────────────────────────────────────
    let bpf_bytes = std::fs::read(&args.bpf)
        .with_context(|| format!("Failed to read BPF object: {}", args.bpf.display()))?;

    let mut bpf = Ebpf::load(&bpf_bytes)
        .context("Failed to load BPF program")?;

    // Forward any bpf_printk() / aya-log-ebpf messages to the env_logger.
    if let Err(e) = EbpfLogger::init(&mut bpf) {
        warn!("Failed to initialise BPF logger (non-fatal): {e}");
    }

    // ── Attach TC classifier ─────────────────────────────────────────────────
    let _ = tc::qdisc_add_clsact(&args.iface);

    let program: &mut SchedClassifier = bpf
        .program_mut("sni_tc")
        .context("BPF program 'sni_tc' not found in object")?
        .try_into()
        .context("Expected SchedClassifier")?;

    program.load().context("Failed to verify/load BPF program")?;

    let _link_id = program
        .attach(&args.iface, TcAttachType::Ingress)
        .with_context(|| format!("Failed to attach to {} ingress", args.iface))?;

    info!("Attached sni_tc to {} ingress", args.iface);

    // ── Open perf event array ────────────────────────────────────────────────
    //
    // `take_map` gives us an owned `Map`, so the resulting
    // `AsyncPerfEventArray<MapData>` (and its per-CPU buffers via Arc) are
    // 'static + Send — safe to move into tokio tasks.
    let perf_map = bpf
        .take_map("SNI_EVENTS")
        .context("Map 'SNI_EVENTS' not found in BPF object")?;
    let mut perf_array = AsyncPerfEventArray::try_from(perf_map)?;

    let filter = args.filter.clone();

    // Print header
    println!();
    println!(
        "{:<22} {:<18} {:<8}  {}",
        "SRC IP", "DST IP", "SRC PORT", "SNI HOSTNAME"
    );
    println!("{}", "─".repeat(72));

    // ── Spawn one reader task per online CPU ─────────────────────────────────
    let cpus = online_cpus()
        .map_err(|(msg, err)| anyhow::anyhow!("{msg}: {err}"))?;

    for cpu_id in cpus {
        let mut buf = perf_array
            .open(cpu_id, Some(256)) // 256-page ring per CPU
            .with_context(|| format!("Failed to open perf buffer for CPU {cpu_id}"))?;

        let filter = filter.clone();

        tokio::spawn(async move {
            let event_size = mem::size_of::<SniEvent>() + 4;
            let mut buffers: Vec<BytesMut> = (0..32)
                .map(|_| BytesMut::with_capacity(event_size))
                .collect();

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

                    // SAFETY: SniEvent is repr(C), and the kernel wrote
                    // exactly `size_of::<SniEvent>()` bytes.
                    let event: SniEvent =
                        unsafe { (raw.as_ptr() as *const SniEvent).read_unaligned() };

                    let sni_len = event.hostname_len as usize;
                    if sni_len == 0 || sni_len > 256 {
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

                    println!(
                        "{:<22} {:<18} {:<8}  {}",
                        src, dst, event.src_port, sni,
                    );
                }
            }
        });
    }

    // ── Wait for Ctrl-C ──────────────────────────────────────────────────────
    signal::ctrl_c().await?;
    println!("\nShutting down — detaching BPF program.");

    // `bpf` drops here, which detaches the TC program and cleans up.
    Ok(())
}
