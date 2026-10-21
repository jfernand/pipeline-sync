//! The Rust test executable of the sync integration test (PL-025, design § Integration test).
//!
//! Loads a fixture into the log of the device it plays and writes, to `--dir`, `log.json` (every
//! held event with its signature) and `result.json` (what the driver checks). The Kotlin test
//! executable takes the same arguments and writes the same files.
//!
//! Step 3 of the design: no network yet. The sync arguments (`--listen`, `--dial`, `--rounds`,
//! `--on-diverged`, …) arrive with step 4.

use broadcast::fixture::Fixture;
use clap::Parser;
use serde::Serialize;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(about = "Loads a sync fixture into one device's log and reports on it")]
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
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LoggedEvent<'a> {
    envelope: &'a broadcast::envelope::EventEnvelope,
    signature: String,
}

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("sync-test-node: {error}");
            ExitCode::from(2)
        }
    }
}

fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(&args.fixture).map_err(|e| format!("{}: {e}", args.fixture.display()))?;
    let fixture: Fixture = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", args.fixture.display()))?;
    let loaded = fixture.load(&args.device)?;

    std::fs::create_dir_all(&args.dir)?;
    let events: Vec<LoggedEvent> = loaded
        .events()
        .into_iter()
        .map(|signed| LoggedEvent {
            envelope: &signed.envelope,
            signature: data_encoding::HEXLOWER.encode(&signed.signature.to_bytes()),
        })
        .collect();
    std::fs::write(args.dir.join("log.json"), serde_json::to_string_pretty(&events)? + "\n")?;
    std::fs::write(args.dir.join("result.json"), serde_json::to_string_pretty(&loaded.result())? + "\n")?;
    Ok(())
}
