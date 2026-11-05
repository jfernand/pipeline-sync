//! The resolution event's payload (PL-025, design § Resolving a divergence, step 5): the one
//! payload both implementations read, since the fold has to know which events to skip.
//!
//! A device resolves a divergence by appending an ordinary event of its own chain whose parents
//! are its own head and the adopted device's head, and whose payload lists, explicitly, every event
//! it supersedes: those in its own causal past that aren't in the adopted device's. Nothing is
//! inferred from vectors or timestamps; a reader needs only the list.
//!
//! The payload is JSON with no whitespace, its keys in this order:
//!
//! ```text
//! {"type":"Resolution","adopts":"<device id>","supersedes":["<hash>",...]}
//! ```
//!
//! The hashes are ordered by their events' device id, then sequence. The app's event payloads
//! carry a `type` key too, and a build that doesn't know `Resolution` skips the event, as it does
//! any payload it can't decode.
//!
//! Which events the fold skips ([`effective_supersessions`]): every event listed by a resolution
//! that is itself not skipped. A resolution can be superseded in turn — when a device resolves a
//! second time, against a peer whose state doesn't include its first resolution — and its list
//! then stops counting. Every listed event is in its resolution's causal past (receivers refuse
//! one that isn't), so deciding resolutions from the latest back settles each one before any it
//! could list.

use crate::envelope::{DeviceId, Hash};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const TYPE: &str = "Resolution";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resolution {
    /// The device whose state this one adopted.
    pub adopts: DeviceId,
    /// The events no longer folded, by device, then sequence.
    pub supersedes: Vec<Hash>,
}

#[derive(Serialize, Deserialize)]
struct Payload<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    adopts: DeviceId,
    supersedes: Vec<Hash>,
}

impl Resolution {
    /// The payload's exact text (see the module docs).
    pub fn to_payload(&self) -> String {
        serde_json::to_string(&Payload { kind: TYPE, adopts: self.adopts.clone(), supersedes: self.supersedes.clone() })
            .expect("a resolution always serializes")
    }

    /// The resolution a payload holds, or `None` for any other payload.
    pub fn parse(payload: &str) -> Option<Resolution> {
        let parsed: Payload = serde_json::from_str(payload).ok()?;
        (parsed.kind == TYPE).then_some(Resolution { adopts: parsed.adopts, supersedes: parsed.supersedes })
    }
}

/// The events the fold skips. `resolutions` are every held resolution with its list, latest first:
/// any order in which an event comes before every event in its causal past.
pub fn effective_supersessions<'a>(resolutions: impl IntoIterator<Item = (&'a Hash, &'a Resolution)>) -> HashSet<Hash> {
    let mut skipped = HashSet::new();
    for (hash, resolution) in resolutions {
        if !skipped.contains(hash) {
            skipped.extend(resolution.supersedes.iter().cloned());
        }
    }
    skipped
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(text: &str) -> Hash {
        Hash::new(text.into())
    }

    #[test]
    fn the_payload_is_exactly_the_documented_text() {
        let resolution = Resolution { adopts: DeviceId::new("desktop".into()), supersedes: vec![hash("p1"), hash("p2")] };
        assert_eq!(resolution.to_payload(), r#"{"type":"Resolution","adopts":"desktop","supersedes":["p1","p2"]}"#);
        assert_eq!(Resolution::parse(&resolution.to_payload()), Some(resolution));
    }

    #[test]
    fn other_payloads_are_not_resolutions() {
        assert_eq!(Resolution::parse(r#"{"step":3}"#), None);
        assert_eq!(Resolution::parse(r#"{"type":"x","adopts":"d","supersedes":[]}"#), None);
        assert_eq!(Resolution::parse("not json"), None);
    }

    #[test]
    fn a_superseded_resolution_no_longer_supersedes() {
        // r2 supersedes r1, which superseded p1: p1 is folded again.
        let r1 = Resolution { adopts: DeviceId::new("d".into()), supersedes: vec![hash("p1")] };
        let r2 = Resolution { adopts: DeviceId::new("d".into()), supersedes: vec![hash("r1")] };
        let skipped = effective_supersessions([(&hash("r2"), &r2), (&hash("r1"), &r1)]);
        assert_eq!(skipped, HashSet::from([hash("r1")]));
    }
}
