//! The Rust test executable of the sync integration test (PL-025, design § Integration test).
//!
//! Loads a fixture into the log of the device it plays. Without `--listen` or `--dial` that's all
//! (step 3). With one of them it then syncs, over loopback only, with another executable playing
//! a device of the same fixture (step 4): the listener writes its address to `--addr-file`, and the
//! dialer reads it there and connects, once per round. Either way it writes, to `--dir`,
//! `log.json` (every held event with its signature) and `result.json` (what the driver checks).
//!
//! `--on-diverged` is the merge action a user would choose (step 5). With `adopt-remote`, a round
//! that leaves the log diverged is followed by a resolution adopting the peer's state, stamped a
//! second after the latest event held, so every implementation seals the same one.
//! The Kotlin test executable takes the same arguments and writes the same files.

use broadcast::envelope::DeviceId;
use broadcast::fixture::{Fixture, Loaded, NodeResult, RoundReport, SyncErrorReport, comparison_name};
use broadcast::session::{self, Options, PROTOCOL_VERSION};
use broadcast::sync_log::SyncLog;
use clap::{Parser, ValueEnum};
use iroh::endpoint::{RelayMode, presets};
use iroh::{Endpoint, EndpointAddr, TransportAddr};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;
use std::time::Duration;

#[derive(Parser)]
#[command(about = "Loads a sync fixture into one device's log, optionally syncs it, and reports on it")]
struct Args {
    /// Where the log and the result are written. Created if missing.
    #[arg(long)]
    dir: PathBuf,
    /// The fixture file.
    #[arg(long)]
    fixture: PathBuf,
    /// Which of the fixture's devices this process plays, by name.
    #[arg(long)]
    device: String,
    /// Wait for the other executable to dial, and write this endpoint's address to `--addr-file`.
    #[arg(long, conflicts_with = "dial", requires = "addr_file")]
    listen: bool,
    /// Dial the executable whose address `--addr-file` holds.
    #[arg(long, requires = "addr_file")]
    dial: bool,
    /// Where the listener's address is written and the dialer reads it.
    #[arg(long)]
    addr_file: Option<PathBuf>,
    /// How many exchanges to run, each on a fresh connection.
    #[arg(long, default_value_t = 1)]
    rounds: usize,
    /// What to do when a round leaves the log diverged: wait for the user, or make this device
    /// look like the peer.
    #[arg(long, value_enum, default_value_t = OnDiverged::Hold)]
    on_diverged: OnDiverged,
    /// Fault: in the first round, close the connection after sending this many events.
    #[arg(long)]
    drop_after: Option<usize>,
    /// Fault: never send this event, given as `<device name>:<sequence>`. Repeatable.
    #[arg(long, value_parser = parse_skip)]
    skip: Vec<(String, u64)>,
    /// Fault: speak this protocol version instead of the real one.
    #[arg(long, default_value_t = PROTOCOL_VERSION)]
    protocol_version: u32,
    /// Give up on a round, or on waiting for the listener's address, after this long.
    #[arg(long, default_value_t = 20_000)]
    timeout_ms: u64,
}

#[derive(Clone, Copy, ValueEnum)]
enum OnDiverged {
    Hold,
    AdoptRemote,
}

fn parse_skip(text: &str) -> Result<(String, u64), String> {
    let (device, sequence) = text.split_once(':').ok_or("expected <device name>:<sequence>")?;
    Ok((device.into(), sequence.parse().map_err(|_| "the sequence isn't a number")?))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LoggedEvent<'a> {
    envelope: &'a broadcast::envelope::EventEnvelope,
    signature: String,
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Args::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("sync-test-node: {error}");
            ExitCode::from(2)
        }
    }
}

async fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(&args.fixture).map_err(|e| format!("{}: {e}", args.fixture.display()))?;
    let fixture: Fixture = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", args.fixture.display()))?;
    let loaded = fixture.load(&args.device)?;
    std::fs::create_dir_all(&args.dir)?;

    let (loaded, rounds) = if args.listen || args.dial {
        let skip = args
            .skip
            .iter()
            .map(|(device, sequence)| Ok((fixture.device_id(device)?, *sequence)))
            .collect::<Result<Vec<(DeviceId, u64)>, broadcast::fixture::FixtureError>>()?;
        let options = Options { version: args.protocol_version, drop_after: args.drop_after, skip };
        let key = fixture.secret(&args.device)?;
        let Loaded { name, log, errors } = loaded;
        let log = Mutex::new(log);
        let rounds = sync(&args, key, &log, options).await?;
        (Loaded { name, log: log.into_inner().unwrap(), errors }, rounds)
    } else {
        (loaded, Vec::new())
    };

    let events: Vec<LoggedEvent> = loaded
        .events()
        .into_iter()
        .map(|signed| LoggedEvent {
            envelope: &signed.envelope,
            signature: data_encoding::HEXLOWER.encode(&signed.signature.to_bytes()),
        })
        .collect();
    std::fs::write(args.dir.join("log.json"), serde_json::to_string_pretty(&events)? + "\n")?;
    let result = NodeResult { rounds, ..loaded.result() };
    std::fs::write(args.dir.join("result.json"), serde_json::to_string_pretty(&result)? + "\n")?;
    Ok(())
}

/// Binds a loopback-only endpoint with the device's key and runs every round.
async fn sync(
    args: &Args,
    key: iroh::SecretKey,
    log: &Mutex<SyncLog>,
    options: Options,
) -> Result<Vec<RoundReport>, Box<dyn std::error::Error>> {
    let endpoint = Endpoint::builder(presets::Minimal)
        .secret_key(key)
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")?
        .alpns(vec![session::ALPN.to_vec()])
        .bind()
        .await?;
    let addr_file = args.addr_file.as_deref().expect("clap requires it");
    let timeout = Duration::from_millis(args.timeout_ms);
    if args.listen {
        let addr = EndpointAddr::from_parts(endpoint.id(), endpoint.bound_sockets().into_iter().map(TransportAddr::Ip));
        let partial = addr_file.with_extension("partial");
        std::fs::write(&partial, serde_json::to_string(&addr)?)?;
        std::fs::rename(&partial, addr_file)?;
    }
    let peer = if args.dial { Some(read_addr(addr_file, timeout).await?) } else { None };

    let mut rounds = Vec::new();
    for round in 0..args.rounds {
        let options = Options { drop_after: if round == 0 { options.drop_after } else { None }, ..options.clone() };
        let (report, peer_device) = match tokio::time::timeout(timeout, one_round(&endpoint, peer.as_ref(), log, &options)).await {
            Ok(Ok(exchange)) => (
                RoundReport {
                    round,
                    comparison: exchange.comparison.as_ref().map(|c| comparison_name(c).to_string()),
                    received: exchange.received,
                    sent: exchange.sent,
                    error: exchange.error.as_ref().map(SyncErrorReport::new),
                    diverged: false,
                    resolution: None,
                },
                exchange.peer,
            ),
            Ok(Err(error)) => (failed(round, "connect", Some(error.to_string())), None),
            Err(_) => (failed(round, "timeout", None), None),
        };
        let mut log = log.lock().unwrap();
        let mut report = RoundReport { diverged: log.is_diverged(), ..report };
        if let (OnDiverged::AdoptRemote, true, None, Some(peer)) = (args.on_diverged, report.diverged, &report.error, peer_device) {
            let at = latest_timestamp(&log) + 1000;
            match log.resolve(&peer, at) {
                Ok(resolution) => report.resolution = Some(resolution.envelope.hash),
                Err(error) => report.error = Some(SyncErrorReport::kind("resolve", Some(format!("{error:?}")))),
            }
        }
        rounds.push(report);
    }
    endpoint.close().await;
    Ok(rounds)
}

fn failed(round: usize, kind: &str, detail: Option<String>) -> RoundReport {
    RoundReport {
        round,
        comparison: None,
        received: 0,
        sent: 0,
        error: Some(SyncErrorReport::kind(kind, detail)),
        diverged: false,
        resolution: None,
    }
}

/// The latest timestamp of any event held.
fn latest_timestamp(log: &SyncLog) -> u64 {
    let vector = log.vector();
    vector.0.keys().flat_map(|device| log.events_since(device, 0)).map(|s| s.envelope.timestamp_epoch_millis).max().unwrap_or(0)
}

/// Dials the peer (or accepts its connection) and runs one exchange on it.
async fn one_round(
    endpoint: &Endpoint,
    peer: Option<&EndpointAddr>,
    log: &Mutex<SyncLog>,
    options: &Options,
) -> Result<session::Exchange, Box<dyn std::error::Error>> {
    let connection = match peer {
        Some(addr) => endpoint.connect(addr.clone(), session::ALPN).await?,
        None => {
            let incoming = endpoint.accept().await.ok_or("the endpoint closed")?;
            incoming.await?
        }
    };
    let exchange = session::exchange(&connection, peer.is_some(), log, options).await;
    if peer.is_some() {
        connection.close(0u32.into(), b"done");
    } else {
        // The dialer closes once it's done; don't cut it off first.
        let _ = tokio::time::timeout(Duration::from_secs(2), connection.closed()).await;
    }
    Ok(exchange)
}

async fn read_addr(path: &Path, timeout: Duration) -> Result<EndpointAddr, Box<dyn std::error::Error>> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(text) = std::fs::read_to_string(path) {
            return Ok(serde_json::from_str(&text)?);
        }
        if tokio::time::Instant::now() > deadline {
            return Err(format!("no listener address at {} after {timeout:?}", path.display()).into());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
