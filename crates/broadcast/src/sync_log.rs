//! One append-only chain per device, and the version vector that says how far each has got
//! (PL-025, design step 2). It replaces [`EventChain`](crate::chain::EventChain)'s single shared
//! DAG, which step 8 removes.
//!
//! Only a chain's own device writes to it, so a chain can't fork unless its device does — and
//! sequences, which start at 0 as in the app, name every position. Comparing two vectors entry by
//! entry ([`compare`]) says what each side has to fetch. Whether two sides have *diverged* is a
//! property of what's held, not of the vectors: once both have fetched each other's events their
//! vectors are equal, but the writes are still concurrent. [`SyncLog::is_diverged`] answers it from
//! the causal parents every event carries (§ Causal parents).

use crate::envelope::{DeviceId, EventEnvelope, Hash};
use iroh::{PublicKey, SecretKey, Signature};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// An envelope and its author's signature over its hash.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SignedEnvelope {
    pub envelope: EventEnvelope,
    pub signature: Signature,
}

/// The last sequence held of a device's chain, and that event's hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorEntry {
    pub sequence: u64,
    pub hash: Hash,
}

/// For each device with at least one event held, the last one. A device with none has no entry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionVector(pub BTreeMap<DeviceId, VectorEntry>);

/// How a local vector compares with a remote one (design § Version vectors).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Comparison {
    /// Every entry equal.
    InSync,
    /// The remote holds more somewhere and the local side nothing the remote lacks: fetch.
    Behind,
    /// The local side holds more somewhere and the remote nothing it lacks: the remote fetches.
    Ahead,
    /// Each holds events the other doesn't.
    Diverged,
    /// Both hold `sequence` of `device`'s chain with different hashes: that device forked its own
    /// chain. A hard error, never a conflict to resolve.
    Forked { device: DeviceId, sequence: u64 },
}

pub fn compare(local: &VersionVector, remote: &VersionVector) -> Comparison {
    let (mut local_more, mut remote_more) = (false, false);
    let devices = local.0.keys().chain(remote.0.keys());
    for device in devices {
        match (local.0.get(device), remote.0.get(device)) {
            (Some(l), Some(r)) if l.sequence == r.sequence => {
                if l.hash != r.hash {
                    return Comparison::Forked { device: device.clone(), sequence: l.sequence };
                }
            }
            (Some(l), Some(r)) => {
                if l.sequence > r.sequence { local_more = true } else { remote_more = true }
            }
            (Some(_), None) => local_more = true,
            (None, Some(_)) => remote_more = true,
            (None, None) => unreachable!(),
        }
    }
    match (local_more, remote_more) {
        (false, false) => Comparison::InSync,
        (false, true) => Comparison::Behind,
        (true, false) => Comparison::Ahead,
        (true, true) => Comparison::Diverged,
    }
}

/// Why a received envelope was refused. Every one is a hard error for the sync that delivered it;
/// what was appended before it stays.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppendError {
    /// Its hash isn't the one its contents produce, or its device id contains `|`.
    Contents { hash: Hash },
    /// No key is known for its device: it isn't paired.
    UnknownDevice { device: DeviceId },
    /// Its signature isn't its device's.
    Signature { hash: Hash },
    /// A different event is already held at its position: its device forked its own chain.
    Forked { device: DeviceId, sequence: u64 },
    /// Its first parent isn't its device's previous event, or a later parent is from its own
    /// chain.
    NotAContinuation { device: DeviceId, sequence: u64 },
    /// The batch left it unappendable: the events before it in its chain, or an event it names as
    /// a parent, never arrived.
    Missing { device: DeviceId, sequence: u64 },
}

/// A device's log of every device's chain: its own, which it signs and appends to, and the ones it
/// has received, each checked before it's held.
pub struct SyncLog {
    device: DeviceId,
    key: SecretKey,
    keys: HashMap<DeviceId, PublicKey>,
    chains: BTreeMap<DeviceId, Vec<SignedEnvelope>>,
    /// For every held event, its device, and how many events of each device are in its causal
    /// past, itself included.
    clocks: HashMap<Hash, (DeviceId, BTreeMap<DeviceId, u64>)>,
}

impl SyncLog {
    /// An empty log for `device`, which signs with `key`. `peers` are the keys of the devices whose
    /// events it accepts — those it's paired with.
    pub fn new(device: DeviceId, key: SecretKey, peers: impl IntoIterator<Item = (DeviceId, PublicKey)>) -> Self {
        let mut keys: HashMap<_, _> = peers.into_iter().collect();
        keys.insert(device.clone(), key.public());
        Self { device, key, keys, chains: BTreeMap::new(), clocks: HashMap::new() }
    }

    pub fn device(&self) -> &DeviceId {
        &self.device
    }

    pub fn vector(&self) -> VersionVector {
        VersionVector(
            self.chains
                .iter()
                .filter_map(|(device, chain)| {
                    let last = chain.last()?;
                    Some((device.clone(), VectorEntry { sequence: last.envelope.sequence, hash: last.envelope.hash.clone() }))
                })
                .collect(),
        )
    }

    /// `device`'s events from `from_sequence` on, in chain order.
    pub fn events_since(&self, device: &DeviceId, from_sequence: u64) -> &[SignedEnvelope] {
        let chain = self.chains.get(device).map(Vec::as_slice).unwrap_or(&[]);
        chain.get(from_sequence as usize..).unwrap_or(&[])
    }

    /// Every event held, of every device.
    pub fn len(&self) -> usize {
        self.chains.values().map(Vec::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The chain heads that aren't in another head's causal past: one when every device's writes
    /// are ordered, more when some were made apart. Sorted by device.
    pub fn frontier(&self) -> Vec<&EventEnvelope> {
        let heads: Vec<&EventEnvelope> = self.chains.values().filter_map(|chain| chain.last()).map(|s| &s.envelope).collect();
        heads
            .iter()
            .filter(|head| {
                !heads.iter().any(|other| {
                    other.device_id != head.device_id
                        && self.clocks[&other.hash].1.get(&head.device_id).copied().unwrap_or(0) > head.sequence
                })
            })
            .copied()
            .collect()
    }

    /// Whether this log holds writes made apart: events of different devices, neither of which
    /// was made after seeing the other.
    pub fn is_diverged(&self) -> bool {
        self.frontier().len() > 1
    }

    /// Seals, signs and appends a new event of this device. Its parents (design § Causal parents)
    /// are its own previous event, then, by device, the latest event of each other device that it
    /// has folded and its previous event doesn't already cite. While the log is diverged nothing
    /// new from another device has been folded, so a write then cites only its own previous event
    /// and widens the divergence.
    pub fn append_local(&mut self, payload: String, timestamp_epoch_millis: u64) -> SignedEnvelope {
        let own = self.chains.get(&self.device).and_then(|chain| chain.last()).map(|s| s.envelope.clone());
        let mut parents: Vec<Hash> = own.iter().map(|e| e.hash.clone()).collect();
        if !self.is_diverged() {
            let cited = own.as_ref().map(|e| self.clocks[&e.hash].1.clone()).unwrap_or_default();
            for (device, chain) in &self.chains {
                if *device == self.device {
                    continue;
                }
                let head = &chain.last().expect("chains are never empty").envelope;
                if cited.get(device).copied().unwrap_or(0) <= head.sequence {
                    parents.push(head.hash.clone());
                }
            }
        }
        let sequence = own.map_or(0, |e| e.sequence + 1);
        let envelope = EventEnvelope::seal(self.device.clone(), sequence, timestamp_epoch_millis, parents, payload);
        let signature = envelope.sign(&self.key).expect("a sealed envelope has a well-formed hash");
        let signed = SignedEnvelope { envelope, signature };
        self.hold(signed.clone());
        signed
    }

    /// Checks and appends received envelopes, in whatever order they came: each is appended once
    /// the events before it in its chain, and every event it names as a parent, are held. Already
    /// held events are skipped. Returns how many were appended; on an error, the ones appended
    /// before it stay.
    pub fn append_remote(&mut self, batch: Vec<SignedEnvelope>) -> Result<usize, AppendError> {
        let mut pending = Vec::new();
        for signed in batch {
            self.check(&signed)?;
            pending.push(signed);
        }
        let mut appended = 0;
        loop {
            let before = pending.len();
            let mut waiting = Vec::new();
            for signed in pending {
                match self.position(&signed.envelope)? {
                    Position::Held => {}
                    Position::Next if self.parents_held(&signed.envelope) => {
                        self.hold(signed);
                        appended += 1;
                    }
                    Position::Next | Position::Later => waiting.push(signed),
                }
            }
            pending = waiting;
            if pending.is_empty() {
                return Ok(appended);
            }
            if pending.len() == before {
                let first = pending.iter().map(|s| &s.envelope).min_by_key(|e| (&e.device_id, e.sequence)).unwrap();
                return Err(AppendError::Missing { device: first.device_id.clone(), sequence: first.sequence });
            }
        }
    }

    /// What can be checked of an envelope on its own: its contents, its device, its signature.
    fn check(&self, signed: &SignedEnvelope) -> Result<(), AppendError> {
        let envelope = &signed.envelope;
        if !envelope.verify() {
            return Err(AppendError::Contents { hash: envelope.hash.clone() });
        }
        let key = self.keys.get(&envelope.device_id).ok_or_else(|| AppendError::UnknownDevice { device: envelope.device_id.clone() })?;
        if !envelope.verify_signature(&signed.signature, key) {
            return Err(AppendError::Signature { hash: envelope.hash.clone() });
        }
        Ok(())
    }

    /// Where an envelope falls in its device's chain as held now.
    fn position(&self, envelope: &EventEnvelope) -> Result<Position, AppendError> {
        let chain = self.chains.get(&envelope.device_id).map(Vec::as_slice).unwrap_or(&[]);
        let device = envelope.device_id.clone();
        let sequence = envelope.sequence;
        if let Some(held) = chain.get(sequence as usize) {
            return if held.envelope.hash == envelope.hash { Ok(Position::Held) } else { Err(AppendError::Forked { device, sequence }) };
        }
        if sequence as usize > chain.len() {
            return Ok(Position::Later);
        }
        // Its first parent is its own previous event; any others are other devices' (a parent not
        // held yet is checked once it is, by `parents_held`).
        let others = match chain.last() {
            Some(previous) if envelope.parent_hashes.first() == Some(&previous.envelope.hash) => &envelope.parent_hashes[1..],
            Some(_) => return Err(AppendError::NotAContinuation { device, sequence }),
            None => &envelope.parent_hashes[..],
        };
        let none_own = others.iter().all(|parent| self.clocks.get(parent).is_none_or(|(owner, _)| *owner != device));
        if none_own { Ok(Position::Next) } else { Err(AppendError::NotAContinuation { device, sequence }) }
    }

    /// Fault fixtures only (`fixture`): replaces the held event at `signed`'s position with it,
    /// unchecked — a tampered or re-sealed copy this log will then send to a peer as if it were
    /// sound.
    #[doc(hidden)]
    pub fn fault_replace(&mut self, signed: SignedEnvelope) {
        let (device, sequence) = (signed.envelope.device_id.clone(), signed.envelope.sequence as usize);
        let chain = self.chains.get_mut(&device).expect("the fault names a held chain");
        let clock = self.clocks[&chain[sequence].envelope.hash].clone();
        self.clocks.insert(signed.envelope.hash.clone(), clock);
        chain[sequence] = signed;
    }

    /// Fault fixtures only (`fixture`): forgets `device`'s events from `sequence` on, as a device
    /// restored from an old backup has.
    #[doc(hidden)]
    pub fn fault_truncate(&mut self, device: &DeviceId, sequence: u64) {
        if let Some(chain) = self.chains.get_mut(device) {
            for dropped in chain.drain(sequence as usize..) {
                self.clocks.remove(&dropped.envelope.hash);
            }
            if chain.is_empty() {
                self.chains.remove(device);
            }
        }
    }

    fn parents_held(&self, envelope: &EventEnvelope) -> bool {
        envelope.parent_hashes.iter().all(|parent| self.clocks.contains_key(parent))
    }

    fn hold(&mut self, signed: SignedEnvelope) {
        let envelope = &signed.envelope;
        let mut clock = BTreeMap::new();
        for parent in &envelope.parent_hashes {
            for (device, count) in &self.clocks[parent].1 {
                let entry = clock.entry(device.clone()).or_insert(0);
                *entry = (*entry).max(*count);
            }
        }
        clock.insert(envelope.device_id.clone(), envelope.sequence + 1);
        self.clocks.insert(envelope.hash.clone(), (envelope.device_id.clone(), clock));
        self.chains.entry(envelope.device_id.clone()).or_default().push(signed);
    }
}

enum Position {
    Held,
    Next,
    Later,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(name: &str) -> DeviceId {
        DeviceId::new(name.into())
    }

    fn key(seed: u8) -> SecretKey {
        SecretKey::from_bytes(&[seed; 32])
    }

    /// The phone and the desktop, paired with each other.
    fn pair() -> (SyncLog, SyncLog) {
        let (phone, desktop) = (device("phone"), device("desktop"));
        let (phone_key, desktop_key) = (key(1), key(2));
        (
            SyncLog::new(phone.clone(), phone_key.clone(), [(desktop.clone(), desktop_key.public())]),
            SyncLog::new(desktop, desktop_key, [(phone, phone_key.public())]),
        )
    }

    /// A third device, paired with both.
    fn laptop() -> SyncLog {
        SyncLog::new(device("laptop"), key(3), [(device("phone"), key(1).public()), (device("desktop"), key(2).public())])
    }

    /// Everything `from` holds that `to` doesn't, as one batch.
    fn send(from: &SyncLog, to: &mut SyncLog) -> Result<usize, AppendError> {
        let theirs = to.vector();
        let batch = from
            .vector()
            .0
            .keys()
            .flat_map(|device| {
                let from_sequence = theirs.0.get(device).map_or(0, |entry| entry.sequence + 1);
                from.events_since(device, from_sequence).to_vec()
            })
            .collect();
        to.append_remote(batch)
    }

    fn write(log: &mut SyncLog, payload: &str) -> SignedEnvelope {
        let at = log.len() as u64;
        log.append_local(payload.into(), at)
    }

    // --- compare ---

    #[test]
    fn empty_vectors_are_in_sync() {
        assert_eq!(compare(&VersionVector::default(), &VersionVector::default()), Comparison::InSync);
    }

    #[test]
    fn equal_vectors_are_in_sync() {
        let (mut phone, mut desktop) = pair();
        write(&mut phone, "p0");
        send(&phone, &mut desktop).unwrap();
        assert_eq!(compare(&phone.vector(), &desktop.vector()), Comparison::InSync);
    }

    #[test]
    fn a_side_missing_events_is_behind_and_the_other_ahead() {
        let (mut phone, desktop) = pair();
        write(&mut phone, "p0");
        assert_eq!(compare(&desktop.vector(), &phone.vector()), Comparison::Behind);
        assert_eq!(compare(&phone.vector(), &desktop.vector()), Comparison::Ahead);
    }

    #[test]
    fn a_longer_chain_is_ahead() {
        let (mut phone, mut desktop) = pair();
        write(&mut phone, "p0");
        send(&phone, &mut desktop).unwrap();
        write(&mut phone, "p1");
        assert_eq!(compare(&phone.vector(), &desktop.vector()), Comparison::Ahead);
        assert_eq!(compare(&desktop.vector(), &phone.vector()), Comparison::Behind);
    }

    #[test]
    fn each_holding_something_the_other_lacks_is_diverged() {
        let (mut phone, mut desktop) = pair();
        write(&mut phone, "p0");
        write(&mut desktop, "d0");
        assert_eq!(compare(&phone.vector(), &desktop.vector()), Comparison::Diverged);
        assert_eq!(compare(&desktop.vector(), &phone.vector()), Comparison::Diverged);
    }

    #[test]
    fn the_same_position_with_different_hashes_is_a_fork() {
        let (mut phone, _) = pair();
        let (mut restored, _) = pair();
        write(&mut phone, "p0");
        write(&mut restored, "something else");
        assert_eq!(
            compare(&phone.vector(), &restored.vector()),
            Comparison::Forked { device: device("phone"), sequence: 0 }
        );
    }

    // --- receiving ---

    #[test]
    fn a_fast_forward_appends_everything_and_matches_vectors() {
        let (mut phone, mut desktop) = pair();
        for i in 0..3 {
            write(&mut phone, &format!("p{i}"));
        }
        assert_eq!(send(&phone, &mut desktop), Ok(3));
        assert_eq!(phone.vector(), desktop.vector());
        assert!(!desktop.is_diverged());
    }

    #[test]
    fn events_already_held_are_skipped() {
        let (mut phone, mut desktop) = pair();
        write(&mut phone, "p0");
        send(&phone, &mut desktop).unwrap();
        assert_eq!(desktop.append_remote(phone.events_since(&device("phone"), 0).to_vec()), Ok(0));
        assert_eq!(desktop.len(), 1);
    }

    #[test]
    fn a_batch_is_appended_in_causal_order_whatever_order_it_arrives_in() {
        let (mut phone, mut desktop) = pair();
        // Each writes after seeing the other's latest, so each chain cites the other.
        write(&mut phone, "p0");
        send(&phone, &mut desktop).unwrap();
        write(&mut desktop, "d0");
        send(&desktop, &mut phone).unwrap();
        write(&mut phone, "p1");
        send(&phone, &mut desktop).unwrap();
        write(&mut desktop, "d1");

        let mut batch = desktop.events_since(&device("desktop"), 0).to_vec();
        batch.extend(desktop.events_since(&device("phone"), 0).to_vec());
        batch.reverse();
        let mut laptop = laptop();
        assert_eq!(laptop.append_remote(batch), Ok(4));
        assert_eq!(laptop.vector(), desktop.vector());
        assert!(!laptop.is_diverged());
    }

    #[test]
    fn altered_contents_are_refused() {
        let (mut phone, mut desktop) = pair();
        let mut signed = write(&mut phone, "p0");
        signed.envelope.payload = "altered".into();
        assert_eq!(desktop.append_remote(vec![signed.clone()]), Err(AppendError::Contents { hash: signed.envelope.hash }));
    }

    #[test]
    fn an_unpaired_device_is_refused() {
        let (_, mut desktop) = pair();
        let mut stranger = SyncLog::new(device("stranger"), key(9), []);
        let signed = write(&mut stranger, "s0");
        assert_eq!(desktop.append_remote(vec![signed]), Err(AppendError::UnknownDevice { device: device("stranger") }));
    }

    #[test]
    fn a_signature_by_another_key_is_refused() {
        let (_, mut desktop) = pair();
        // Claims to be the phone, signs with another key.
        let mut impostor = SyncLog::new(device("phone"), key(9), []);
        let signed = write(&mut impostor, "p0");
        assert_eq!(desktop.append_remote(vec![signed.clone()]), Err(AppendError::Signature { hash: signed.envelope.hash }));
    }

    #[test]
    fn a_different_event_at_a_held_position_is_a_fork() {
        let (mut phone, mut desktop) = pair();
        write(&mut phone, "p0");
        send(&phone, &mut desktop).unwrap();
        let (mut restored, _) = pair();
        let other = write(&mut restored, "something else");
        assert_eq!(desktop.append_remote(vec![other]), Err(AppendError::Forked { device: device("phone"), sequence: 0 }));
    }

    #[test]
    fn a_gap_in_a_chain_is_refused_and_the_prefix_kept() {
        let (mut phone, mut desktop) = pair();
        for i in 0..3 {
            write(&mut phone, &format!("p{i}"));
        }
        let mut batch = phone.events_since(&device("phone"), 0).to_vec();
        batch.remove(1);
        assert_eq!(desktop.append_remote(batch), Err(AppendError::Missing { device: device("phone"), sequence: 2 }));
        assert_eq!(desktop.vector().0[&device("phone")].sequence, 0);
    }

    #[test]
    fn an_event_not_parented_on_its_predecessor_is_refused() {
        let (mut phone, mut desktop) = pair();
        let first = write(&mut phone, "p0");
        send(&phone, &mut desktop).unwrap();
        // Sequence 1, signed by the phone, but parented on nothing.
        let orphan = EventEnvelope::seal(device("phone"), 1, 0, vec![], "p1".into());
        let signature = orphan.sign(&key(1)).unwrap();
        let refused = desktop.append_remote(vec![SignedEnvelope { envelope: orphan, signature }]);
        assert_eq!(refused, Err(AppendError::NotAContinuation { device: device("phone"), sequence: 1 }));

        // Or parented on its predecessor twice, the second time as if it were another device's.
        let doubled = EventEnvelope::seal(device("phone"), 1, 0, vec![first.envelope.hash.clone(), first.envelope.hash], "p1".into());
        let signature = doubled.sign(&key(1)).unwrap();
        let refused = desktop.append_remote(vec![SignedEnvelope { envelope: doubled, signature }]);
        assert_eq!(refused, Err(AppendError::NotAContinuation { device: device("phone"), sequence: 1 }));
    }

    #[test]
    fn an_event_whose_other_parent_never_arrives_is_refused() {
        let (mut phone, mut desktop) = pair();
        let mut laptop = laptop();
        write(&mut desktop, "d0");
        send(&desktop, &mut phone).unwrap();
        write(&mut phone, "p0");
        // The laptop gets the phone's event, which cites the desktop's, without the desktop's.
        let refused = laptop.append_remote(phone.events_since(&device("phone"), 0).to_vec());
        assert_eq!(refused, Err(AppendError::Missing { device: device("phone"), sequence: 0 }));
        assert!(laptop.is_empty());
    }

    // --- causal parents and divergence ---

    #[test]
    fn a_first_event_has_no_parents() {
        let (mut phone, _) = pair();
        assert!(write(&mut phone, "p0").envelope.parent_hashes.is_empty());
    }

    #[test]
    fn a_write_after_a_fast_forward_cites_the_other_devices_latest_event() {
        let (mut phone, mut desktop) = pair();
        write(&mut desktop, "d0");
        let d1 = write(&mut desktop, "d1");
        send(&desktop, &mut phone).unwrap();

        let p0 = write(&mut phone, "p0");
        assert_eq!(p0.envelope.parent_hashes, vec![d1.envelope.hash.clone()]);
        let p1 = write(&mut phone, "p1");
        assert_eq!(p1.envelope.parent_hashes, vec![p0.envelope.hash.clone()], "the desktop's head is already cited");

        send(&phone, &mut desktop).unwrap();
        let d2 = write(&mut desktop, "d2");
        send(&desktop, &mut phone).unwrap();
        let p2 = write(&mut phone, "p2");
        assert_eq!(p2.envelope.parent_hashes, vec![p1.envelope.hash, d2.envelope.hash]);
    }

    #[test]
    fn writes_made_apart_diverge_and_stay_diverged_once_exchanged() {
        let (mut phone, mut desktop) = pair();
        write(&mut phone, "p0");
        send(&phone, &mut desktop).unwrap();
        write(&mut phone, "p1");
        write(&mut desktop, "d0");

        send(&desktop, &mut phone).unwrap();
        send(&phone, &mut desktop).unwrap();

        assert_eq!(compare(&phone.vector(), &desktop.vector()), Comparison::InSync, "both hold everything");
        assert!(phone.is_diverged());
        assert!(desktop.is_diverged());
        assert_eq!(phone.frontier().len(), 2);
    }

    #[test]
    fn a_write_while_diverged_cites_only_its_own_chain() {
        let (mut phone, mut desktop) = pair();
        let p0 = write(&mut phone, "p0");
        write(&mut desktop, "d0");
        send(&desktop, &mut phone).unwrap();
        assert!(phone.is_diverged());

        let p1 = write(&mut phone, "p1");
        assert_eq!(p1.envelope.parent_hashes, vec![p0.envelope.hash]);
        assert!(phone.is_diverged());
    }

    #[test]
    fn writes_in_turn_never_diverge() {
        let (mut phone, mut desktop) = pair();
        for round in 0..3 {
            write(&mut phone, &format!("p{round}"));
            send(&phone, &mut desktop).unwrap();
            write(&mut desktop, &format!("d{round}"));
            send(&desktop, &mut phone).unwrap();
            assert!(!phone.is_diverged(), "round {round}");
            assert!(!desktop.is_diverged(), "round {round}");
        }
        assert_eq!(phone.vector(), desktop.vector());
        assert_eq!(phone.frontier().len(), 1);
    }

    #[test]
    fn a_device_can_recover_its_own_chain_from_a_peer() {
        let (mut phone, mut desktop) = pair();
        write(&mut phone, "p0");
        write(&mut phone, "p1");
        send(&phone, &mut desktop).unwrap();
        let (mut restored, _) = pair();
        assert_eq!(send(&desktop, &mut restored), Ok(2));
        let p2 = write(&mut restored, "p2");
        assert_eq!(p2.envelope.sequence, 2);
    }
}
