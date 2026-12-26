//! Bounded iterative Kademlia lookup state machine.
//!
//! Networking is deliberately supplied by the caller: this type decides which peers
//! to query and validates records returned by the caller, but never opens sockets.
use crate::discovery::{PeerRecord, MAX_BUCKET_SIZE};
use std::collections::{BTreeMap, BTreeSet};

pub const KADEMLIA_K: usize = MAX_BUCKET_SIZE;
pub const KADEMLIA_ALPHA: usize = 3;
pub const MAX_LOOKUP_CANDIDATES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupPeerState {
    Unqueried,
    InFlight,
    Queried,
    Failed,
}

#[derive(Debug, Clone)]
pub struct KademliaLookup {
    local_peer_id: String,
    target_peer_id: String,
    candidates: BTreeMap<String, PeerRecord>,
    in_flight: BTreeSet<String>,
    queried: BTreeSet<String>,
    failed: BTreeSet<String>,
}

impl KademliaLookup {
    pub fn new(local_peer_id: String, target_peer_id: String) -> anyhow::Result<Self> {
        if !valid_peer_id(&local_peer_id) || !valid_peer_id(&target_peer_id) {
            anyhow::bail!("Kademlia lookup peer ID is malformed");
        }
        Ok(Self {
            local_peer_id,
            target_peer_id,
            candidates: BTreeMap::new(),
            in_flight: BTreeSet::new(),
            queried: BTreeSet::new(),
            failed: BTreeSet::new(),
        })
    }

    /// Add only currently valid, signed records. Existing records are replaced only
    /// by a strictly higher sequence from the same peer identity.
    pub fn add_records(&mut self, records: impl IntoIterator<Item = PeerRecord>, now: u64) -> anyhow::Result<usize> {
        let mut added = 0;
        for record in records {
            record.verify(now)?;
            if record.peer_id == self.local_peer_id {
                continue;
            }
            if let Some(old) = self.candidates.get(&record.peer_id) {
                if record.sequence <= old.sequence {
                    continue;
                }
            } else if self.candidates.len() >= MAX_LOOKUP_CANDIDATES {
                // Keep the closest candidates; never let one response grow memory without bound.
                let farthest = self.candidates.keys()
                    .max_by(|a, b| xor_distance_cmp(a, b, &self.target_peer_id))
                    .cloned();
                if let Some(farthest_id) = farthest {
                    if xor_distance_cmp(&record.peer_id, &farthest_id, &self.target_peer_id).is_lt() {
                        self.candidates.remove(&farthest_id);
                        self.queried.remove(&farthest_id);
                        self.failed.remove(&farthest_id);
                        self.in_flight.remove(&farthest_id);
                    } else {
                        continue;
                    }
                }
            }
            self.candidates.insert(record.peer_id.clone(), record);
            self.failed.remove(&record.peer_id);
            added += 1;
        }
        Ok(added)
    }

    /// Return up to alpha nearest unqueried peers and mark them in-flight.
    pub fn next_batch(&mut self) -> Vec<PeerRecord> {
        let mut ids = self.candidates.keys().cloned().collect::<Vec<_>>();
        ids.sort_by(|a, b| xor_distance_cmp(a, b, &self.target_peer_id));
        ids.into_iter()
            .filter(|id| !self.queried.contains(id) && !self.failed.contains(id) && !self.in_flight.contains(id))
            .take(KADEMLIA_ALPHA.saturating_sub(self.in_flight.len()))
            .filter_map(|id| {
                self.in_flight.insert(id.clone());
                self.candidates.get(&id).cloned()
            })
            .collect()
    }

    /// Complete a query and merge its signed peer records into the bounded shortlist.
    pub fn mark_response(&mut self, peer_id: &str, records: Vec<PeerRecord>, now: u64) -> anyhow::Result<usize> {
        if !self.in_flight.remove(peer_id) {
            anyhow::bail!("Kademlia response did not match an in-flight query");
        }
        self.queried.insert(peer_id.to_owned());
        self.add_records(records, now)
    }

    pub fn mark_failed(&mut self, peer_id: &str) -> anyhow::Result<()> {
        if !self.in_flight.remove(peer_id) {
            anyhow::bail!("Kademlia failure did not match an in-flight query");
        }
        self.failed.insert(peer_id.to_owned());
        Ok(())
    }

    pub fn state(&self, peer_id: &str) -> Option<LookupPeerState> {
        if self.in_flight.contains(peer_id) { Some(LookupPeerState::InFlight) }
        else if self.queried.contains(peer_id) { Some(LookupPeerState::Queried) }
        else if self.failed.contains(peer_id) { Some(LookupPeerState::Failed) }
        else if self.candidates.contains_key(peer_id) { Some(LookupPeerState::Unqueried) }
        else { None }
    }

    /// Lookup is complete when no request is outstanding and every candidate in
    /// the current nearest-k set has either been queried or failed.
    pub fn is_complete(&self) -> bool {
        if !self.in_flight.is_empty() { return false; }
        let mut ids = self.candidates.keys().cloned().collect::<Vec<_>>();
        ids.sort_by(|a, b| xor_distance_cmp(a, b, &self.target_peer_id));
        ids.into_iter().take(KADEMLIA_K)
            .all(|id| self.queried.contains(&id) || self.failed.contains(&id))
    }

    pub fn closest_records(&self, count: usize) -> Vec<PeerRecord> {
        let mut records = self.candidates.values().cloned().collect::<Vec<_>>();
        records.sort_by(|a, b| xor_distance_cmp(&a.peer_id, &b.peer_id, &self.target_peer_id));
        records.truncate(count.min(KADEMLIA_K));
        records
    }

    pub fn in_flight_count(&self) -> usize { self.in_flight.len() }
    pub fn candidate_count(&self) -> usize { self.candidates.len() }
}

fn valid_peer_id(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn xor_distance_cmp(a: &str, b: &str, target: &str) -> std::cmp::Ordering {
    let aa = hex::decode(a).unwrap_or_default();
    let bb = hex::decode(b).unwrap_or_default();
    let tt = hex::decode(target).unwrap_or_default();
    for i in 0..32 {
        let da = aa.get(i).copied().unwrap_or(0) ^ tt.get(i).copied().unwrap_or(0);
        let db = bb.get(i).copied().unwrap_or(0) ^ tt.get(i).copied().unwrap_or(0);
        match da.cmp(&db) {
            std::cmp::Ordering::Equal => {}
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::PeerRecord;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    use std::net::SocketAddr;

    fn record() -> PeerRecord {
        let key = SigningKey::generate(&mut OsRng);
        let address: SocketAddr = "127.0.0.1:4242".parse().unwrap();
        PeerRecord::create(&key, vec![address], 1, 300).unwrap()
    }

    fn id() -> String {
        let key = SigningKey::generate(&mut OsRng);
        blake3::hash(key.verifying_key().as_bytes()).to_hex().to_string()
    }

    #[test]
    fn schedules_at_most_alpha_and_tracks_completion() {
        let peer = record();
        let peer_id = peer.peer_id.clone();
        let mut lookup = KademliaLookup::new(id(), id()).unwrap();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        lookup.add_records(vec![peer], now).unwrap();
        let batch = lookup.next_batch();
        assert_eq!(batch.len(), 1);
        assert_eq!(lookup.in_flight_count(), 1);
        lookup.mark_failed(&peer_id).unwrap();
        assert_eq!(lookup.state(&peer_id), Some(LookupPeerState::Failed));
        assert!(lookup.is_complete());
    }

    #[test]
    fn query_concurrency_never_exceeds_alpha() {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let peers = (0..8).map(|_| record()).collect::<Vec<_>>();
        let mut lookup = KademliaLookup::new(id(), id()).unwrap();
        lookup.add_records(peers, now).unwrap();
        assert_eq!(lookup.next_batch().len(), KADEMLIA_ALPHA);
        assert_eq!(lookup.in_flight_count(), KADEMLIA_ALPHA);
        assert!(lookup.next_batch().is_empty());
        let failed = lookup.in_flight.iter().next().unwrap().clone();
        lookup.mark_failed(&failed).unwrap();
        assert_eq!(lookup.next_batch().len(), 1);
        assert_eq!(lookup.in_flight_count(), KADEMLIA_ALPHA);
    }

    #[test]
    fn response_must_match_in_flight_peer() {
        let peer = record();
        let peer_id = peer.peer_id.clone();
        let mut lookup = KademliaLookup::new(id(), id()).unwrap();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        lookup.add_records(vec![peer], now).unwrap();
        assert!(lookup.mark_response(&peer_id, Vec::new(), now).is_err());
        assert_eq!(lookup.next_batch().len(), 1);
        lookup.mark_response(&peer_id, Vec::new(), now).unwrap();
        assert_eq!(lookup.state(&peer_id), Some(LookupPeerState::Queried));
        assert!(lookup.is_complete());
    }
}
