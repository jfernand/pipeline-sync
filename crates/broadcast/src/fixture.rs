//! Fixtures for the sync integration test (PL-025, design § Integration test, step 3): a file
//! that sets up every device's log, and what a test executable reports about the one it plays.
//!
//! A fixture names its devices, each with a fixed id and key, and a script of steps run in order
//! against all of them in memory: writes, sends from one device to another, and faults. Every input
//! is fixed — ids, keys, payloads, timestamps — and ed25519 signatures are deterministic, so any
//! implementation that loads a fixture holds byte-identical envelopes. The test executable loads it
//! and keeps the log of the one device it plays.
//!
//! A send runs the same checks a sync over the network does, so a fault followed by a send makes
//! the receiver report the error, here, without a network. Without the send, the faulty data stays
//! with its holder for a sync to deliver (step 4).

use crate::envelope::{DeviceId, EventEnvelope, Hash};
use crate::sync_log::{AppendError, SignedEnvelope, SyncLog, VersionVector};
use iroh::SecretKey;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The timestamp of step 0 when a write doesn't give one; each later step is a second on.
pub const DEFAULT_START_MILLIS: u64 = 1_760_000_000_000;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Fixture {
    #[serde(default)]
    pub description: String,
    /// By the name the steps use, e.g. `a` and `b`.
    pub devices: BTreeMap<String, FixtureDevice>,
    #[serde(default)]
    pub steps: Vec<Step>,
    /// What each device's loaded log must look like, by device name. Checked by the driver.
    #[serde(default)]
    pub expect: BTreeMap<String, Expectation>,
    /// How pairs of loaded logs compare: `[local, remote, comparison]`, the comparison as
    /// [`Comparison`](crate::sync_log::Comparison)'s variant name.
    #[serde(default)]
    pub comparisons: Vec<(String, String, String)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FixtureDevice {
    pub id: String,
    /// The ed25519 secret key, 64 hex digits.
    pub secret: String,
    /// The devices, by name, whose events it accepts. Every other device when left out.
    #[serde(default)]
    pub paired_with: Option<Vec<String>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum Step {
    /// The device appends an event of its own.
    Write {
        device: String,
        #[serde(default)]
        payload: Option<String>,
        #[serde(default)]
        at: Option<u64>,
    },
    /// Everything `from` holds that `to` doesn't, except `skip`'s `(device, sequence)` events.
    Send {
        from: String,
        to: String,
        #[serde(default)]
        skip: Vec<(String, u64)>,
    },
    /// A send each way: the first device's to the second, then back.
    Exchange { devices: (String, String) },
    /// Fault: `holder`'s copy of `device`'s event `sequence` gets this payload, its hash and
    /// signature left as they were.
    Tamper { holder: String, device: String, sequence: u64, payload: String },
    /// Fault: `holder`'s copy of `device`'s event `sequence` is re-sealed with no parents and
    /// re-signed with `device`'s key: sound on its own, but not a continuation of its chain.
    BreakParent { holder: String, device: String, sequence: u64 },
    /// Fault: `holder`'s copy of `device`'s event `sequence` is re-signed with `signer`'s key, its
    /// contents left sound.
    ForgeSignature { holder: String, device: String, sequence: u64, signer: String },
    /// Fault: `device` loses its own events from `sequence` on, as from an old backup, and writes
    /// a new one there — forking its own chain.
    Fork {
        device: String,
        sequence: u64,
        #[serde(default)]
        payload: Option<String>,
        #[serde(default)]
        at: Option<u64>,
    },
}

/// What a device's loaded log must look like.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Expectation {
    /// The last sequence held of each device's chain, by name; `null` for none.
    #[serde(default)]
    pub sequences: Option<BTreeMap<String, Option<u64>>>,
    #[serde(default)]
    pub diverged: Option<bool>,
    /// The kinds of the errors its sends reported, in order. None when left out.
    #[serde(default)]
    pub errors: Vec<String>,
}

/// What a test executable reports about the log it holds, written to `result.json`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeResult {
    pub device: String,
    pub device_id: DeviceId,
    pub vector: VersionVector,
    /// Every held event's hash, by device, in chain order.
    pub chains: BTreeMap<DeviceId, Vec<Hash>>,
    pub diverged: bool,
    pub frontier: Vec<Hash>,
    pub errors: Vec<ReportedError>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportedError {
    /// The fixture step whose send it came from.
    pub step: usize,
    /// `contents`, `unknown-device`, `signature`, `forked`, `not-a-continuation` or `missing`.
    pub kind: String,
    pub device: Option<DeviceId>,
    pub sequence: Option<u64>,
    pub hash: Option<Hash>,
}

impl ReportedError {
    pub fn new(step: usize, error: &AppendError) -> Self {
        let (kind, device, sequence, hash) = match error {
            AppendError::Contents { hash } => ("contents", None, None, Some(hash.clone())),
            AppendError::UnknownDevice { device } => ("unknown-device", Some(device.clone()), None, None),
            AppendError::Signature { hash } => ("signature", None, None, Some(hash.clone())),
            AppendError::Forked { device, sequence } => ("forked", Some(device.clone()), Some(*sequence), None),
            AppendError::NotAContinuation { device, sequence } => {
                ("not-a-continuation", Some(device.clone()), Some(*sequence), None)
            }
            AppendError::Missing { device, sequence } => ("missing", Some(device.clone()), Some(*sequence), None),
        };
        Self { step, kind: kind.into(), device, sequence, hash }
    }
}

/// A fixture loaded for one device: its log, and the errors the sends it received reported.
pub struct Loaded {
    pub name: String,
    pub log: SyncLog,
    pub errors: Vec<ReportedError>,
}

#[derive(Debug)]
pub struct FixtureError(pub String);

impl std::fmt::Display for FixtureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for FixtureError {}

fn invalid<T>(message: impl Into<String>) -> Result<T, FixtureError> {
    Err(FixtureError(message.into()))
}

impl Fixture {
    pub fn device_id(&self, name: &str) -> Result<DeviceId, FixtureError> {
        match self.devices.get(name) {
            Some(device) => Ok(DeviceId::new(device.id.clone())),
            None => invalid(format!("no device named {name}")),
        }
    }

    fn secret(&self, name: &str) -> Result<SecretKey, FixtureError> {
        let device = self.devices.get(name).ok_or_else(|| FixtureError(format!("no device named {name}")))?;
        let bytes = data_encoding::HEXLOWER
            .decode(device.secret.as_bytes())
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .ok_or_else(|| FixtureError(format!("{name}'s secret isn't 64 lowercase hex digits")))?;
        Ok(SecretKey::from_bytes(&bytes))
    }

    /// Runs the script against every device and returns `name`'s log.
    pub fn load(&self, name: &str) -> Result<Loaded, FixtureError> {
        if !self.devices.contains_key(name) {
            return invalid(format!("no device named {name}"));
        }
        let mut logs = BTreeMap::new();
        for (device, spec) in &self.devices {
            let paired: Vec<&String> = match &spec.paired_with {
                Some(names) => names.iter().collect(),
                None => self.devices.keys().filter(|other| *other != device).collect(),
            };
            let mut peers = Vec::new();
            for peer in paired {
                peers.push((self.device_id(peer)?, self.secret(peer)?.public()));
            }
            logs.insert(device.clone(), SyncLog::new(self.device_id(device)?, self.secret(device)?, peers));
        }
        let mut errors: BTreeMap<String, Vec<ReportedError>> = BTreeMap::new();
        let log = |logs: &mut BTreeMap<String, SyncLog>, name: &str| -> Result<(), FixtureError> {
            if logs.contains_key(name) { Ok(()) } else { invalid(format!("no device named {name}")) }
        };

        for (index, step) in self.steps.iter().enumerate() {
            let default_at = DEFAULT_START_MILLIS + index as u64 * 1000;
            let default_payload = || format!(r#"{{"step":{index}}}"#);
            match step {
                Step::Write { device, payload, at } => {
                    log(&mut logs, device)?;
                    let payload = payload.clone().unwrap_or_else(default_payload);
                    logs.get_mut(device).unwrap().append_local(payload, at.unwrap_or(default_at));
                }
                Step::Send { from, to, skip } => {
                    let skip = skip
                        .iter()
                        .map(|(device, sequence)| Ok((self.device_id(device)?, *sequence)))
                        .collect::<Result<Vec<_>, FixtureError>>()?;
                    self.send(&mut logs, &mut errors, index, from, to, &skip)?;
                }
                Step::Exchange { devices: (first, second) } => {
                    self.send(&mut logs, &mut errors, index, first, second, &[])?;
                    self.send(&mut logs, &mut errors, index, second, first, &[])?;
                }
                Step::Tamper { holder, device, sequence, payload } => {
                    log(&mut logs, holder)?;
                    let mut signed = held(&logs[holder], &self.device_id(device)?, *sequence)?;
                    signed.envelope.payload = payload.clone();
                    logs.get_mut(holder).unwrap().fault_replace(signed);
                }
                Step::BreakParent { holder, device, sequence } => {
                    log(&mut logs, holder)?;
                    let original = held(&logs[holder], &self.device_id(device)?, *sequence)?.envelope;
                    let envelope = EventEnvelope::seal(
                        original.device_id,
                        original.sequence,
                        original.timestamp_epoch_millis,
                        vec![],
                        original.payload,
                    );
                    let signature = envelope.sign(&self.secret(device)?).expect("sealed");
                    logs.get_mut(holder).unwrap().fault_replace(SignedEnvelope { envelope, signature });
                }
                Step::ForgeSignature { holder, device, sequence, signer } => {
                    log(&mut logs, holder)?;
                    let mut signed = held(&logs[holder], &self.device_id(device)?, *sequence)?;
                    signed.signature = signed.envelope.sign(&self.secret(signer)?).expect("sealed");
                    logs.get_mut(holder).unwrap().fault_replace(signed);
                }
                Step::Fork { device, sequence, payload, at } => {
                    log(&mut logs, device)?;
                    let id = self.device_id(device)?;
                    let forked = logs.get_mut(device).unwrap();
                    if forked.events_since(&id, 0).len() as u64 <= *sequence {
                        return invalid(format!("step {index}: {device} has no event {sequence} to fork at"));
                    }
                    forked.fault_truncate(&id, *sequence);
                    forked.append_local(payload.clone().unwrap_or_else(default_payload), at.unwrap_or(default_at));
                }
            }
        }

        let log = logs.remove(name).unwrap();
        Ok(Loaded { name: name.into(), log, errors: errors.remove(name).unwrap_or_default() })
    }

    fn send(
        &self,
        logs: &mut BTreeMap<String, SyncLog>,
        errors: &mut BTreeMap<String, Vec<ReportedError>>,
        step: usize,
        from: &str,
        to: &str,
        skip: &[(DeviceId, u64)],
    ) -> Result<(), FixtureError> {
        let (Some(sender), Some(receiver)) = (logs.get(from), logs.get(to)) else {
            return invalid(format!("step {step}: no device named {from} or {to}"));
        };
        let theirs = receiver.vector();
        let batch: Vec<SignedEnvelope> = sender
            .vector()
            .0
            .keys()
            .flat_map(|device| {
                let from_sequence = theirs.0.get(device).map_or(0, |entry| entry.sequence + 1);
                sender.events_since(device, from_sequence).iter().cloned()
            })
            .filter(|signed| !skip.contains(&(signed.envelope.device_id.clone(), signed.envelope.sequence)))
            .collect();
        if let Err(error) = logs.get_mut(to).unwrap().append_remote(batch) {
            errors.entry(to.into()).or_default().push(ReportedError::new(step, &error));
        }
        Ok(())
    }
}

fn held(log: &SyncLog, device: &DeviceId, sequence: u64) -> Result<SignedEnvelope, FixtureError> {
    log.events_since(device, sequence)
        .first()
        .cloned()
        .ok_or_else(|| FixtureError(format!("{} holds no event {sequence} of {device:?}", log.device().as_str())))
}

impl Loaded {
    pub fn result(&self) -> NodeResult {
        let vector = self.log.vector();
        let chains = vector
            .0
            .keys()
            .map(|device| {
                let hashes = self.log.events_since(device, 0).iter().map(|s| s.envelope.hash.clone()).collect();
                (device.clone(), hashes)
            })
            .collect();
        NodeResult {
            device: self.name.clone(),
            device_id: self.log.device().clone(),
            vector,
            chains,
            diverged: self.log.is_diverged(),
            frontier: self.log.frontier().into_iter().map(|e| e.hash.clone()).collect(),
            errors: self.errors.clone(),
        }
    }

    /// Every held event with its signature, by device in chain order: the log the executable
    /// writes beside its result.
    pub fn events(&self) -> Vec<&SignedEnvelope> {
        self.log.vector().0.keys().flat_map(|device| self.log.events_since(device, 0)).collect()
    }
}
