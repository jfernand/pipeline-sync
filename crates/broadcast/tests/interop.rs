//! The driver of the sync integration test (PL-025, design § Integration test). It runs a test
//! executable on every fixture in `interop/fixtures`, once for each of the fixture's devices, and
//! checks what it reports against the fixture's expectations and against the golden copy in
//! `interop/expected`; then the same over generated histories (step 3). A fixture with a `sync`
//! block is also run over loopback, by two executables that sync, once with each of the pair
//! dialing (step 4).
//!
//! The executable is this crate's `sync-test-node` unless `INTEROP_NODE` names another command
//! (split on whitespace), which is how the app's Kotlin executable is held to the same results.
//! After a deliberate change, rewrite the golden copies with
//! `BLESS=1 cargo test -p broadcast --test interop`.

use broadcast::envelope::{DeviceId, Hash};
use broadcast::fixture::{Expectation, Fixture, NodeResult, comparison_name};
use broadcast::sync_log::compare;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

fn interop() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../interop")
}

fn node() -> Vec<String> {
    match std::env::var("INTEROP_NODE") {
        Ok(command) => command.split_whitespace().map(String::from).collect(),
        Err(_) => vec![env!("CARGO_BIN_EXE_sync-test-node").into()],
    }
}

fn blessing() -> bool {
    std::env::var_os("BLESS").is_some()
}

/// Runs the executable for `device` of the fixture at `path`, in a fresh folder of its own.
fn run(path: &Path, name: &str, device: &str) -> (NodeResult, String) {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("interop").join(name).join(device);
    let _ = std::fs::remove_dir_all(&dir);
    let command = node();
    let output = Command::new(&command[0])
        .args(&command[1..])
        .arg("--dir")
        .arg(&dir)
        .arg("--fixture")
        .arg(path)
        .arg("--device")
        .arg(device)
        .output()
        .expect("the test executable runs");
    assert!(
        output.status.success(),
        "{name} as {device}: exit {}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let text = std::fs::read_to_string(dir.join("result.json")).expect("result.json");
    (serde_json::from_str(&text).unwrap_or_else(|e| panic!("{name} as {device}: result.json: {e}")), text)
}

/// Checks one device's result against what its fixture expects of it.
fn check(fixture: &Fixture, name: &str, device: &str, result: &NodeResult, expectation: &Expectation) {
    let at = format!("{name} as {device}");
    assert_eq!(result.device, device, "{at}");
    assert_eq!(result.device_id, fixture.device_id(device).unwrap(), "{at}");
    if let Some(sequences) = &expectation.sequences {
        let actual: BTreeMap<&String, Option<u64>> = sequences
            .keys()
            .map(|owner| {
                let id: DeviceId = fixture.device_id(owner).unwrap();
                (owner, result.vector.0.get(&id).map(|entry| entry.sequence))
            })
            .collect();
        let wanted: BTreeMap<&String, Option<u64>> = sequences.iter().map(|(k, v)| (k, *v)).collect();
        assert_eq!(actual, wanted, "{at}: sequences");
    }
    if let Some(diverged) = expectation.diverged {
        assert_eq!(result.diverged, diverged, "{at}: diverged");
    }
    let kinds: Vec<&str> = result.errors.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, expectation.errors.iter().map(String::as_str).collect::<Vec<_>>(), "{at}: errors");
    if let Some(rounds) = &expectation.rounds {
        assert_eq!(result.rounds.len(), rounds.len(), "{at}: rounds");
        for (index, (actual, wanted)) in result.rounds.iter().zip(rounds).enumerate() {
            let at = format!("{at}, round {index}");
            if let Some(comparison) = &wanted.comparison {
                assert_eq!(actual.comparison.as_ref(), Some(comparison), "{at}: comparison");
            }
            if let Some(received) = wanted.received {
                assert_eq!(actual.received, received, "{at}: received");
            }
            if let Some(sent) = wanted.sent {
                assert_eq!(actual.sent, sent, "{at}: sent");
            }
            if let Some(error) = &wanted.error {
                assert_eq!(actual.error.as_ref().map(|e| &e.kind), error.as_ref(), "{at}: error {:?}", actual.error);
            }
            if let Some(resolved) = wanted.resolved {
                assert_eq!(actual.resolution.is_some(), resolved, "{at}: resolved");
            }
        }
    }
    // Every superseded event is held: superseding never deletes.
    let held: BTreeMap<&Hash, (&DeviceId, u64)> = result
        .chains
        .iter()
        .flat_map(|(owner, hashes)| hashes.iter().enumerate().map(move |(sequence, hash)| (hash, (owner, sequence as u64))))
        .collect();
    let mut superseded: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for hash in &result.superseded {
        let (owner, sequence) = held.get(hash).unwrap_or_else(|| panic!("{at}: superseded {hash} isn't held"));
        let name = fixture.devices.iter().find(|(_, d)| d.id == owner.as_str()).map(|(name, _)| name.clone()).unwrap();
        superseded.entry(name).or_default().push(*sequence);
    }
    if let Some(wanted) = &expectation.superseded {
        assert_eq!(&superseded, wanted, "{at}: superseded");
    }
    for (owner, hashes) in &result.chains {
        assert_eq!(hashes.last(), result.vector.0.get(owner).map(|entry| &entry.hash), "{at}: the vector names each chain's last event");
    }
}

/// Runs and checks every device of one fixture; returns their results by device name.
fn run_fixture(path: &Path, name: &str, fixture: &Fixture) -> BTreeMap<String, (NodeResult, String)> {
    let results: BTreeMap<String, (NodeResult, String)> =
        fixture.devices.keys().map(|device| (device.clone(), run(path, name, device))).collect();
    for (device, (result, _)) in &results {
        check(fixture, name, device, result, &fixture.expect.get(device).cloned().unwrap_or_default());
    }
    for (local, remote, wanted) in &fixture.comparisons {
        let actual = compare(&results[local].0.vector, &results[remote].0.vector);
        assert_eq!(comparison_name(&actual), wanted, "{name}: {local} against {remote}");
    }
    results
}

#[test]
fn every_fixture_loads_as_it_expects_and_as_it_did() {
    let mut fixtures: Vec<PathBuf> = std::fs::read_dir(interop().join("fixtures"))
        .expect("interop/fixtures")
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    fixtures.sort();
    assert!(!fixtures.is_empty());
    let mut stale = Vec::new();
    for path in &fixtures {
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        let fixture: Fixture = serde_json::from_str(&std::fs::read_to_string(path).unwrap())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(!fixture.description.is_empty(), "{name}: say what the fixture sets up");
        for (device, (_, text)) in run_fixture(path, &name, &fixture) {
            let golden = interop().join("expected").join(&name).join(format!("{device}.json"));
            if blessing() {
                std::fs::create_dir_all(golden.parent().unwrap()).unwrap();
                std::fs::write(&golden, &text).unwrap();
            }
            match std::fs::read_to_string(&golden) {
                Ok(expected) if expected == text => {}
                _ => stale.push(format!("{name}/{device}")),
            }
        }
    }
    assert!(stale.is_empty(), "results differ from interop/expected (regenerate with BLESS=1 if deliberate): {stale:?}");
}

/// A history of `base` writes in turns, each seen by the other device before the next, then
/// `a_unseen` writes by `a` and `b_unseen` by `b`, and, if `exchange`, one exchange at the end.
fn history(base: usize, a_unseen: usize, b_unseen: usize, exchange: bool) -> serde_json::Value {
    let mut steps = Vec::new();
    for turn in 0..base {
        steps.push(json!({"write": {"device": if turn % 2 == 0 { "a" } else { "b" }}}));
        steps.push(json!({"exchange": {"devices": ["a", "b"]}}));
    }
    steps.extend((0..a_unseen).map(|_| json!({"write": {"device": "a"}})));
    steps.extend((0..b_unseen).map(|_| json!({"write": {"device": "b"}})));
    if exchange {
        steps.push(json!({"exchange": {"devices": ["a", "b"]}}));
    }
    let fixture: Fixture = serde_json::from_str(&std::fs::read_to_string(interop().join("fixtures/identical.json")).unwrap()).unwrap();
    json!({
        "description": format!("base {base}, a {a_unseen} unseen, b {b_unseen} unseen, exchange {exchange}"),
        "devices": fixture.devices,
        "steps": steps,
    })
}

#[test]
fn generated_histories_compare_as_their_writes_say() {
    let last = |count: usize| count.checked_sub(1).map(|n| n as u64);
    for base in [0, 1, 3] {
        for a_unseen in [0, 1, 3] {
            for b_unseen in [0, 1, 3] {
                for exchange in [false, true] {
                    let name = format!("generated-{base}-{a_unseen}-{b_unseen}-{exchange}");
                    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}.json"));
                    std::fs::write(&path, history(base, a_unseen, b_unseen, exchange).to_string()).unwrap();
                    let fixture: Fixture = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
                    let results = run_fixture(&path, &name, &fixture);
                    let (a, b) = (&results["a"].0, &results["b"].0);

                    let (base_a, base_b) = (base.div_ceil(2), base / 2);
                    let a_sees_b = if exchange { base_b + b_unseen } else { base_b };
                    let b_sees_a = if exchange { base_a + a_unseen } else { base_a };
                    let sequences = |result: &NodeResult| {
                        ["a", "b"].map(|owner| result.vector.0.get(&fixture.device_id(owner).unwrap()).map(|e| e.sequence))
                    };
                    assert_eq!(sequences(a), [last(base_a + a_unseen), last(a_sees_b)], "{name}: a");
                    assert_eq!(sequences(b), [last(b_sees_a), last(base_b + b_unseen)], "{name}: b");

                    let wanted = match (exchange, a_unseen > 0, b_unseen > 0) {
                        (true, _, _) | (false, false, false) => "InSync",
                        (false, true, false) => "Ahead",
                        (false, false, true) => "Behind",
                        (false, true, true) => "Diverged",
                    };
                    assert_eq!(comparison_name(&compare(&a.vector, &b.vector)), wanted, "{name}");
                    let apart = exchange && a_unseen > 0 && b_unseen > 0;
                    assert_eq!((a.diverged, b.diverged), (apart, apart), "{name}: diverged");
                    if exchange {
                        assert_eq!(a.chains, b.chains, "{name}: both hold the same events");
                    }
                }
            }
        }
    }
}

fn fixtures() -> Vec<(String, PathBuf, Fixture)> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(interop().join("fixtures"))
        .expect("interop/fixtures")
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    paths.sort();
    paths
        .into_iter()
        .map(|path| {
            let name = path.file_stem().unwrap().to_string_lossy().into_owned();
            let fixture = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap_or_else(|e| panic!("{name}: {e}"));
            (name, path, fixture)
        })
        .collect()
}

/// Two executables, `listener` waiting and `dialer` connecting, syncing over loopback; returns
/// both results by device name.
fn sync_pair(path: &Path, name: &str, fixture: &Fixture, dialer: &str, listener: &str) -> BTreeMap<String, (NodeResult, String)> {
    let run = fixture.sync.as_ref().unwrap();
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("interop-sync").join(name).join(format!("{dialer}-dials"));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let addr_file = base.join("addr.json");
    let spawn = |device: &str, role: &str| {
        let command = node();
        let mut process = Command::new(&command[0]);
        process
            .args(&command[1..])
            .arg("--dir")
            .arg(base.join(device))
            .arg("--fixture")
            .arg(path)
            .arg("--device")
            .arg(device)
            .arg(role)
            .arg("--addr-file")
            .arg(&addr_file)
            .arg("--rounds")
            .arg(run.rounds.to_string())
            .args(run.args.get(device).into_iter().flatten())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        process.spawn().expect("the test executable starts")
    };
    let listening = spawn(listener, "--listen");
    let dialing = spawn(dialer, "--dial");
    for (device, process) in [(dialer, dialing), (listener, listening)] {
        let output = process.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{name}, {dialer} dialing, as {device}: exit {}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    [dialer, listener]
        .into_iter()
        .map(|device| {
            let text = std::fs::read_to_string(base.join(device).join("result.json")).expect("result.json");
            let result = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{name} as {device}: {e}"));
            (device.to_string(), (result, text))
        })
        .collect()
}

#[test]
fn every_sync_fixture_syncs_as_it_expects_with_either_side_dialing() {
    let mut stale = Vec::new();
    let mut ran = 0;
    for (name, path, fixture) in fixtures() {
        let Some(run) = &fixture.sync else { continue };
        let (first, second) = (&run.pair.0, &run.pair.1);
        let one_way = sync_pair(&path, &name, &fixture, first, second);
        let other_way = sync_pair(&path, &name, &fixture, second, first);
        // Converged sides fold the same: the same events, the same ones superseded.
        let sides: Vec<&NodeResult> = one_way.values().map(|(result, _)| result).collect();
        if sides[0].chains == sides[1].chains {
            assert_eq!(sides[0].superseded, sides[1].superseded, "{name}: converged, so the same events are superseded");
        }
        for (device, (result, text)) in &one_way {
            let expectation = run.expect.get(device).cloned().unwrap_or_default();
            check(&fixture, &format!("{name} after syncing"), device, result, &expectation);
            assert_eq!(result.rounds.len(), run.rounds, "{name} as {device}: rounds run");
            let (_, other_text) = &other_way[device];
            assert_eq!(text, other_text, "{name} as {device}: which side dials makes no difference");
            let golden = interop().join("expected").join(&name).join(format!("sync-{device}.json"));
            if blessing() {
                std::fs::create_dir_all(golden.parent().unwrap()).unwrap();
                std::fs::write(&golden, text).unwrap();
            }
            match std::fs::read_to_string(&golden) {
                Ok(expected) if &expected == text => {}
                _ => stale.push(format!("{name}/sync-{device}")),
            }
        }
        ran += 1;
    }
    assert!(ran > 0, "no fixture has a sync block");
    assert!(stale.is_empty(), "results differ from interop/expected (regenerate with BLESS=1 if deliberate): {stale:?}");
}
