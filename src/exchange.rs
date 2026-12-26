//! Local AI-Torrent exchange service. A future encrypted transport adapter may call this.
use crate::{transfer::{PiecePacket, TransferManifest, DEFAULT_PIECE_SIZE}, wire::{ErrorCode, WireMessage}, trust::{PeerTrustStore, TrustDecision}};
use std::{collections::{HashMap, HashSet}, fs, path::{Path, PathBuf}, time::{Duration, Instant}};

pub const MAX_TRACKED_PEERS: usize = 4096;
pub const DEFAULT_MAX_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ExchangeLimits {
    pub max_requests_per_window: u32,
    pub window: Duration,
    pub piece_size: u32,
    /// Hard memory/read ceiling until the store is converted to streaming I/O.
    pub max_artifact_bytes: u64,
}
impl Default for ExchangeLimits {
    fn default() -> Self { Self {
        max_requests_per_window: 120, window: Duration::from_secs(60),
        piece_size: DEFAULT_PIECE_SIZE, max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
    } }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExchangeReply { Control(WireMessage), Piece { header: WireMessage, packet: PiecePacket } }
#[derive(Debug)]
struct Window { started: Instant, count: u32, seen_request_ids: HashSet<String> }

pub struct ExchangeService {
    store_root: PathBuf,
    limits: ExchangeLimits,
    requests: HashMap<String, Window>,
}
impl ExchangeService {
    pub fn new(store_root: impl Into<PathBuf>, limits: ExchangeLimits) -> anyhow::Result<Self> {
        if limits.max_requests_per_window == 0 || limits.window.is_zero() { anyhow::bail!("Invalid exchange rate limits"); }
        if limits.piece_size == 0 || limits.piece_size > crate::transfer::MAX_PIECE_SIZE { anyhow::bail!("Invalid exchange piece size"); }
        if limits.max_artifact_bytes == 0 { anyhow::bail!("max_artifact_bytes must be positive"); }
        Ok(Self { store_root: store_root.into(), limits, requests: HashMap::new() })
    }


    /// Enforce the persistent local trust policy before serving a request.
    /// The transport MUST independently authenticate this public key on an encrypted channel;
    /// this method verifies its peer-ID binding and local allow decision, not channel ownership.
    pub fn handle_trusted(&mut self, trust: &PeerTrustStore, peer_id: &str, public_key_hex: &str, message: WireMessage) -> ExchangeReply {
        let request_id=request_id(&message).to_owned();
        if !valid_peer_id(peer_id) {
            return error(request_id, ErrorCode::InvalidRequest, "Invalid peer identity");
        }
        match trust.decision(peer_id, public_key_hex) {
            Ok(TrustDecision::Allowed) => self.handle(peer_id,message),
            Ok(TrustDecision::Blocked) => error(request_id, ErrorCode::InvalidRequest, "Peer is blocked by local trust policy"),
            Ok(TrustDecision::Revoked) => error(request_id, ErrorCode::InvalidRequest, "Peer key is revoked by local trust policy"),
            Ok(TrustDecision::Unknown) => error(request_id, ErrorCode::InvalidRequest, "Peer is not trusted; explicit approval required"),
            Err(_) => error(request_id, ErrorCode::InvalidRequest, "Peer identity verification failed"),
        }
    }

    pub fn handle(&mut self, peer_id: &str, message: WireMessage) -> ExchangeReply {
        let request_id = request_id(&message).to_owned();
        if message.validate().is_err() || !valid_peer_id(peer_id) {
            return error(request_id, ErrorCode::InvalidRequest, "Invalid request or peer identity");
        }
        match self.allow(peer_id, &request_id) {
            Ok(()) => {},
            Err(true) => return error(request_id, ErrorCode::InvalidRequest, "Duplicate request ID rejected"),
            Err(false) => return error(request_id, ErrorCode::RateLimited, "Request rate limit or peer table capacity exceeded"),
        }
        match message {
            WireMessage::Ping { request_id } => ExchangeReply::Control(WireMessage::Pong { request_id }),
            WireMessage::GetManifest { request_id, artifact_hash } => {
                match self.load_manifest(&artifact_hash) {
                    Ok(manifest) => match serde_json::to_string(&manifest) {
                        Ok(manifest_json) => ExchangeReply::Control(WireMessage::Manifest { request_id, manifest_json }),
                        Err(_) => error(request_id, ErrorCode::Internal, "Could not encode manifest"),
                    },
                    Err(_) => error(request_id, ErrorCode::NotFound, "Artifact unavailable or exceeds serving limit"),
                }
            }
            WireMessage::GetPiece { request_id, artifact_hash, index } => {
                match self.load_piece(&artifact_hash, index) {
                    Ok((manifest, packet)) => {
                        let header=WireMessage::PieceHeader { request_id, artifact_hash, index,
                            length: packet.data.len() as u32, piece_hash: manifest.piece_hashes[index as usize].clone() };
                        ExchangeReply::Piece { header, packet }
                    }
                    Err(_) => error(request_id, ErrorCode::NotFound, "Piece unavailable or exceeds serving limit"),
                }
            }
            _ => error(request_id, ErrorCode::Unsupported, "Message is not a client request"),
        }
    }

    /// Reject request-ID replay within the active per-peer window.
    /// The caller MUST supply a peer ID authenticated by the transport.
    /// Err(true) means replay; Err(false) means quota/table capacity exceeded.
    fn allow(&mut self, peer: &str, request_id: &str) -> Result<(), bool> {
        let now=Instant::now();
        self.requests.retain(|_, entry| now.duration_since(entry.started) < self.limits.window);
        if !self.requests.contains_key(peer) && self.requests.len() >= MAX_TRACKED_PEERS { return Err(false); }
        let entry=self.requests.entry(peer.to_owned()).or_insert(Window {
            started: now, count: 0, seen_request_ids: HashSet::new()
        });
        if now.duration_since(entry.started) >= self.limits.window {
            entry.started=now;
            entry.count=0;
            entry.seen_request_ids.clear();
        }
        if entry.seen_request_ids.contains(request_id) { return Err(true); }
        if entry.count >= self.limits.max_requests_per_window { return Err(false); }
        entry.seen_request_ids.insert(request_id.to_owned());
        entry.count+=1;
        Ok(())
    }

    fn read_artifact(&self, hash: &str) -> anyhow::Result<Vec<u8>> {
        let path=artifact_path(&self.store_root, hash)?;
        let metadata=fs::symlink_metadata(&path)?;
        if !metadata.file_type().is_file() || metadata.len() > self.limits.max_artifact_bytes {
            anyhow::bail!("Artifact is not a regular file or exceeds configured limit");
        }
        let bytes=fs::read(path)?;
        if bytes.len() as u64 > self.limits.max_artifact_bytes { anyhow::bail!("Artifact exceeds configured limit"); }
        if blake3::hash(&bytes).to_hex().as_str() != hash { anyhow::bail!("Stored artifact hash mismatch"); }
        Ok(bytes)
    }

    fn load_manifest(&self, hash: &str) -> anyhow::Result<TransferManifest> {
        let bytes=self.read_artifact(hash)?;
        TransferManifest::from_bytes(&bytes, self.limits.piece_size)
    }

    fn load_piece(&self, hash: &str, index: u64) -> anyhow::Result<(TransferManifest, PiecePacket)> {
        let bytes=self.read_artifact(hash)?;
        let manifest=TransferManifest::from_bytes(&bytes, self.limits.piece_size)?;
        let length=manifest.expected_piece_len(index)?;
        let offset=index.checked_mul(manifest.piece_size as u64).ok_or_else(|| anyhow::anyhow!("Offset overflow"))?;
        let start=usize::try_from(offset).map_err(|_| anyhow::anyhow!("Offset does not fit address space"))?;
        let end=start.checked_add(length).ok_or_else(|| anyhow::anyhow!("Piece range overflow"))?;
        let data=bytes.get(start..end).ok_or_else(|| anyhow::anyhow!("Piece range missing"))?.to_vec();
        let packet=PiecePacket { artifact_hash: hash.to_owned(), index, data };
        manifest.verify_piece(&packet)?;
        Ok((manifest, packet))
    }
}

fn valid_peer_id(peer: &str) -> bool {
    peer.len() == 64 && peer.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn artifact_path(root: &Path, hash: &str) -> anyhow::Result<PathBuf> {
    if hash.len()!=64 || !hash.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        anyhow::bail!("Invalid canonical BLAKE3 artifact hash");
    }
    Ok(root.join(hash))
}
fn request_id(message: &WireMessage) -> &str {
    match message {
        WireMessage::Ping{request_id}|WireMessage::Pong{request_id}|WireMessage::GetManifest{request_id,..}
        |WireMessage::Manifest{request_id,..}|WireMessage::GetPiece{request_id,..}
        |WireMessage::PieceHeader{request_id,..}|WireMessage::Error{request_id,..} => request_id,
    }
}
fn error(request_id:String, code:ErrorCode, message:&str)->ExchangeReply {
    ExchangeReply::Control(WireMessage::Error { request_id, code, message:message.into() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, time::Duration};
    const PEER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    fn service() -> (tempfile::TempDir, ExchangeService, String) {
        let dir=tempfile::tempdir().unwrap();
        let bytes=(0..100u8).collect::<Vec<_>>();
        let hash=blake3::hash(&bytes).to_hex().to_string();
        fs::write(dir.path().join(&hash), &bytes).unwrap();
        let service=ExchangeService::new(dir.path(), ExchangeLimits { max_requests_per_window:10, window:Duration::from_secs(60), piece_size:32, ..ExchangeLimits::default() }).unwrap();
        (dir,service,hash)
    }
    #[test] fn serves_manifest_and_verified_piece() {
        let (_dir,mut s,hash)=service();
        let reply=s.handle(&PEER,WireMessage::GetManifest{request_id:"m1".into(),artifact_hash:hash.clone()});
        match reply { ExchangeReply::Control(WireMessage::Manifest{manifest_json,..}) => {
            let m:TransferManifest=serde_json::from_str(&manifest_json).unwrap(); assert_eq!(m.piece_hashes.len(),4);
        }, _=>panic!("unexpected reply") }
        let reply=s.handle(&PEER,WireMessage::GetPiece{request_id:"p1".into(),artifact_hash:hash,index:2});
        match reply { ExchangeReply::Piece{packet,..} => { assert_eq!(packet.index,2); assert_eq!(packet.data.len(),32); }, _=>panic!("unexpected reply") }
    }
    #[test] fn enforces_peer_request_quota() {
        let (_dir,mut s,_) = service();
        s.limits.max_requests_per_window=1;
        assert!(matches!(s.handle(&PEER,WireMessage::Ping{request_id:"1".into()}),ExchangeReply::Control(WireMessage::Pong{..})));
        assert!(matches!(s.handle(&PEER,WireMessage::Ping{request_id:"2".into()}),ExchangeReply::Control(WireMessage::Error{code:ErrorCode::RateLimited,..})));
    }
    #[test] fn rejects_replayed_request_ids_within_window() {
        let (_dir,mut s,_) = service();
        assert!(matches!(s.handle(&PEER,WireMessage::Ping{request_id:"same-id".into()}),ExchangeReply::Control(WireMessage::Pong{..})));
        assert!(matches!(s.handle(&PEER,WireMessage::Ping{request_id:"same-id".into()}),ExchangeReply::Control(WireMessage::Error{code:ErrorCode::InvalidRequest,..})));
    }
    #[test] fn rejects_malformed_peer_ids() {
        let (_dir,mut s,_) = service();
        assert!(matches!(s.handle("peer-a",WireMessage::Ping{request_id:"x".into()}),ExchangeReply::Control(WireMessage::Error{code:ErrorCode::InvalidRequest,..})));
    }
    #[test] fn refuses_artifacts_over_memory_ceiling() {
        let (dir,mut s,hash)=service();
        s.limits.max_artifact_bytes=10;
        assert!(matches!(s.handle(&PEER,WireMessage::GetManifest{request_id:"x".into(),artifact_hash:hash}),ExchangeReply::Control(WireMessage::Error{code:ErrorCode::NotFound,..})));
        let _=dir;
    }

    #[test] fn trusted_handler_denies_unknown_and_revoked_peers() {
        use ed25519_dalek::SigningKey;
        use rand::rngs::OsRng;
        let (_dir,mut service,_)=service();
        let key=SigningKey::generate(&mut OsRng);
        let public_key=hex::encode(key.verifying_key().as_bytes());
        let peer_id=blake3::hash(key.verifying_key().as_bytes()).to_hex().to_string();
        let trust_dir=tempfile::tempdir().unwrap();
        let trust_path=trust_dir.path().join("trust.json");
        let mut trust=PeerTrustStore::open(&trust_path).unwrap();
        let ping=|| WireMessage::Ping{request_id:"trust-check".into()};
        assert!(matches!(service.handle_trusted(&trust,&peer_id,&public_key,ping()),ExchangeReply::Control(WireMessage::Error{..})));
        trust.set(&public_key,crate::trust::TrustState::Allowed,None).unwrap();
        assert!(matches!(service.handle_trusted(&trust,&peer_id,&public_key,ping()),ExchangeReply::Control(WireMessage::Pong{..})));
        trust.revoke(&public_key,None).unwrap();
        assert!(matches!(service.handle_trusted(&trust,&peer_id,&public_key,WireMessage::Ping{request_id:"after-revoke".into()}),ExchangeReply::Control(WireMessage::Error{..})));
    }

    #[test] fn rejects_noncanonical_uppercase_hash() {
        assert!(artifact_path(Path::new("."), &"A".repeat(64)).is_err());
    }
}
