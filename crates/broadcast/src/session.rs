//! The sync protocol, `pipeline/sync/1` (PL-025, design § The protocol, step 4): one exchange
//! between two paired devices over one iroh connection.
//!
//! Both sides run the same steps on one bidirectional stream, each writing its half while it reads
//! the other's:
//!
//! 1. `Hello`: the protocol version and the device's vector.
//! 2. Compare the vectors. A different version, or a fork, ends the exchange here for both sides,
//!    before anything is fetched.
//! 3. `Want`: for each device whose chain the peer holds more of, the sequence to start from.
//! 4. The events the peer wants, in causal order, then `End`. Causal order means any prefix of
//!    them can be appended, so an interrupted exchange leaves a valid, shorter log.
//!
//! Every event received is checked by the log before it's held ([`Log::append`]). Diverged is
//! not an error: each side fetches the other's events and holds them, and the log then says it's
//! diverged until a resolution (step 5).
//!
//! Messages are postcard, each prefixed by its length as a big-endian `u32`.

use crate::envelope::DeviceId;
use crate::sync_log::{AppendError, Comparison, SignedEnvelope, SyncLog, VersionVector, compare};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::Mutex;

pub const ALPN: &[u8] = b"pipeline/sync/1";
pub const PROTOCOL_VERSION: u32 = 1;
const MAX_MESSAGE: usize = 4 << 20;

/// What the protocol needs of a device's log. pipeline-sync's [`SyncLog`] is one; the app's,
/// reached through the bindings, is the other (step 8).
pub trait Log {
    fn device(&self) -> DeviceId;
    fn vector(&self) -> VersionVector;
    fn events_since(&self, device: &DeviceId, from_sequence: u64) -> Vec<SignedEnvelope>;
    fn append(&mut self, batch: Vec<SignedEnvelope>) -> Result<usize, AppendError>;
    fn is_diverged(&self) -> bool;
}

impl Log for SyncLog {
    fn device(&self) -> DeviceId {
        SyncLog::device(self).clone()
    }

    fn vector(&self) -> VersionVector {
        SyncLog::vector(self)
    }

    fn events_since(&self, device: &DeviceId, from_sequence: u64) -> Vec<SignedEnvelope> {
        SyncLog::events_since(self, device, from_sequence).to_vec()
    }

    fn append(&mut self, batch: Vec<SignedEnvelope>) -> Result<usize, AppendError> {
        self.append_remote(batch)
    }

    fn is_diverged(&self) -> bool {
        SyncLog::is_diverged(self)
    }
}

#[derive(Debug, Serialize, Deserialize)]
enum Message {
    Hello { version: u32, device: DeviceId, vector: VersionVector },
    Want(Vec<(DeviceId, u64)>),
    Event(SignedEnvelope),
    End,
}

/// Test faults and the version spoken. Everything off by default.
#[derive(Clone, Debug)]
pub struct Options {
    pub version: u32,
    /// After sending this many events, end the exchange without `End` and close the connection.
    pub drop_after: Option<usize>,
    /// Never send these events, as if they'd been lost.
    pub skip: Vec<(DeviceId, u64)>,
}

impl Default for Options {
    fn default() -> Self {
        Self { version: PROTOCOL_VERSION, drop_after: None, skip: Vec::new() }
    }
}

/// Why an exchange stopped short.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncError {
    /// A received event was refused.
    Append(AppendError),
    /// The vectors hold the same position of `device`'s chain with different hashes.
    Forked { device: DeviceId, sequence: u64 },
    /// The peer speaks another version of the protocol.
    Version { peer: u32 },
    /// The peer's half ended before `End`.
    Interrupted,
    /// This side closed the connection, by the `drop_after` fault.
    Dropped,
    /// The peer sent something out of turn or unreadable.
    Protocol(String),
}

/// What one exchange did, from this side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exchange {
    /// The vectors' comparison, once both `Hello`s were read.
    pub comparison: Option<Comparison>,
    /// The peer's device, as its `Hello` named it.
    pub peer: Option<DeviceId>,
    /// Events appended from the peer.
    pub received: usize,
    /// Events sent to the peer.
    pub sent: usize,
    pub error: Option<SyncError>,
}

/// Runs one exchange on `connection`. The side that dialed opens the stream (`opening`); the
/// other accepts it.
pub async fn exchange<L: Log>(connection: &Connection, opening: bool, log: &Mutex<L>, options: &Options) -> Exchange {
    let mut outcome = Exchange { comparison: None, peer: None, received: 0, sent: 0, error: None };
    if let Err(error) = run(connection, opening, log, options, &mut outcome).await {
        outcome.error = Some(error);
    }
    outcome
}

async fn run<L: Log>(
    connection: &Connection,
    opening: bool,
    log: &Mutex<L>,
    options: &Options,
    outcome: &mut Exchange,
) -> Result<(), SyncError> {
    let (mut send, mut recv) = if opening {
        connection.open_bi().await.map_err(|_| SyncError::Interrupted)?
    } else {
        connection.accept_bi().await.map_err(|_| SyncError::Interrupted)?
    };
    let (device, mine) = {
        let log = log.lock().unwrap();
        (log.device(), log.vector())
    };
    write(&mut send, &Message::Hello { version: options.version, device, vector: mine.clone() }).await?;
    let (peer_version, peer_device, theirs) = match read(&mut recv).await? {
        Some(Message::Hello { version, device, vector }) => (version, device, vector),
        other => return Err(unexpected("Hello", &other)),
    };
    outcome.peer = Some(peer_device);
    if peer_version != options.version {
        let _ = send.finish();
        return Err(SyncError::Version { peer: peer_version });
    }
    let comparison = compare(&mine, &theirs);
    outcome.comparison = Some(comparison.clone());
    if let Comparison::Forked { device, sequence } = comparison {
        let _ = send.finish();
        return Err(SyncError::Forked { device, sequence });
    }

    let wants: Vec<(DeviceId, u64)> = theirs
        .0
        .iter()
        .filter_map(|(device, entry)| {
            let from = mine.0.get(device).map_or(0, |held| held.sequence + 1);
            (entry.sequence >= from).then(|| (device.clone(), from))
        })
        .collect();
    write(&mut send, &Message::Want(wants)).await?;
    let peer_wants = match read(&mut recv).await? {
        Some(Message::Want(wants)) => wants,
        other => return Err(unexpected("Want", &other)),
    };
    let events = {
        let log = log.lock().unwrap();
        let wanted = peer_wants.iter().flat_map(|(device, from)| log.events_since(device, *from));
        causal_order(wanted.filter(|s| !options.skip.contains(&(s.envelope.device_id.clone(), s.envelope.sequence))).collect())
    };

    let sending = async {
        let mut sent = 0;
        for signed in events {
            if options.drop_after == Some(sent) {
                // End the stream without `End`, once the peer has what was sent, then cut the
                // connection: closing at once could discard events not yet delivered, and the
                // test needs to know what the peer got.
                let _ = send.finish();
                let _ = send.stopped().await;
                connection.close(1u32.into(), b"dropped by the drop-after fault");
                return (sent, Err(SyncError::Dropped));
            }
            if let Err(error) = write(&mut send, &Message::Event(signed)).await {
                return (sent, Err(error));
            }
            sent += 1;
        }
        let result = match write(&mut send, &Message::End).await {
            Ok(()) => send.finish().map_err(|_| SyncError::Interrupted),
            Err(error) => Err(error),
        };
        (sent, result)
    };
    let receiving = async {
        let mut batch = Vec::new();
        loop {
            match read(&mut recv).await {
                Ok(Some(Message::Event(signed))) => batch.push(signed),
                Ok(Some(Message::End)) => return (batch, Ok(())),
                Ok(other) => return (batch, Err(unexpected("Event or End", &other))),
                Err(error) => return (batch, Err(error)),
            }
        }
    };
    let ((sent, sending), (batch, receiving)) = tokio::join!(sending, receiving);
    outcome.sent = sent;

    // Whatever arrived is appended, even from an interrupted exchange: it came in causal order.
    // An append that fails keeps what it appended before the refused event, so what was received
    // is read from the vector, not from the append's count.
    let appended = {
        let mut log = log.lock().unwrap();
        let result = if batch.is_empty() { Ok(0) } else { log.append(batch) };
        outcome.received = (held(&log.vector()) - held(&mine)) as usize;
        result
    };
    if let Err(error) = appended {
        return Err(SyncError::Append(error));
    }
    sending?;
    receiving?;
    // Done when the peer has read everything this side sent.
    let _ = send.stopped().await;
    Ok(())
}

/// How many events a vector says are held.
fn held(vector: &VersionVector) -> u64 {
    vector.0.values().map(|entry| entry.sequence + 1).sum()
}

/// Parents before children, ties broken by device then sequence.
fn causal_order(events: Vec<SignedEnvelope>) -> Vec<SignedEnvelope> {
    let in_batch: HashSet<_> = events.iter().map(|s| s.envelope.hash.clone()).collect();
    let mut emitted = HashSet::new();
    let mut pending = events;
    pending.sort_by(|a, b| (&a.envelope.device_id, a.envelope.sequence).cmp(&(&b.envelope.device_id, b.envelope.sequence)));
    let mut ordered = Vec::with_capacity(pending.len());
    while !pending.is_empty() {
        let ready = pending
            .iter()
            .position(|s| s.envelope.parent_hashes.iter().all(|p| !in_batch.contains(p) || emitted.contains(p)))
            .expect("parents are always earlier, so some event is ready");
        let next = pending.remove(ready);
        emitted.insert(next.envelope.hash.clone());
        ordered.push(next);
    }
    ordered
}

fn unexpected(wanted: &str, got: &Option<Message>) -> SyncError {
    match got {
        None => SyncError::Interrupted,
        Some(message) => SyncError::Protocol(format!("expected {wanted}, got {message:?}")),
    }
}

async fn write(send: &mut SendStream, message: &Message) -> Result<(), SyncError> {
    let bytes = postcard::to_stdvec(message).map_err(|e| SyncError::Protocol(e.to_string()))?;
    send.write_all(&(bytes.len() as u32).to_be_bytes()).await.map_err(|_| SyncError::Interrupted)?;
    send.write_all(&bytes).await.map_err(|_| SyncError::Interrupted)
}

/// The next message, or `None` where the peer's half ended cleanly.
async fn read(recv: &mut RecvStream) -> Result<Option<Message>, SyncError> {
    let mut length = [0u8; 4];
    match recv.read_exact(&mut length).await {
        Ok(()) => {}
        Err(iroh::endpoint::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(_) => return Err(SyncError::Interrupted),
    }
    let length = u32::from_be_bytes(length) as usize;
    if length > MAX_MESSAGE {
        return Err(SyncError::Protocol(format!("a {length}-byte message")));
    }
    let mut bytes = vec![0u8; length];
    recv.read_exact(&mut bytes).await.map_err(|_| SyncError::Interrupted)?;
    postcard::from_bytes(&bytes).map(Some).map_err(|e| SyncError::Protocol(e.to_string()))
}
