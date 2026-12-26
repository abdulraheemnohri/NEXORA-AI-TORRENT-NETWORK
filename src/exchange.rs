//! Local AI-Torrent exchange service. This handles protocol requests against the
//! content-addressed store; a secure transport adapter can call it later.
use crate::{transfer::{PiecePacket, TransferManifest, DEFAULT_PIECE_SIZE}, wire::{ErrorCode, WireMessage}};
use std::{collections::HashMap, fs, path::{Path, PathBuf}, time::{Duration, Instant}};

#[derive(Debug, Clone)]
pub struct ExchangeLimits {
    pub max_requests_per_window: u32,
    pub window: Duration,
    pub piece_size: u32,
}
impl Default for ExchangeLimits {
    fn default() -> Self { Self { max_requests_per_window: 120, window: Duration::from_secs(60), piece_size: DEFAULT_PIECE_SIZE } }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExchangeReply { Control(WireMessage), Piece { header: WireMessage, packet: PiecePacket } }

#[derive(Debug)]
struct Window { started: Instant, count: u32 }

pub struct ExchangeService {
    store_root: PathBuf,
    limits: ExchangeLimits,
    requests: HashMap<String, Window>,
}
impl ExchangeService {
    pub fn new(store_root: impl Into<PathBuf>, limits: ExchangeLimits) -> anyhow::Result<Self> {
        if limits.max_requests_per_window == 0 || limits.window.is_zero() { anyhow::bail!("Invalid exchange rate limits"); }
        if limits.piece_size == 0 || limits.piece_size > crate::transfer::MAX_PIECE_SIZE { anyhow::bail!("Invalid exchange piece size"); }
        Ok(Self { store_root: store_root.into(), limits, requests: HashMap::new() })
    }

    pub fn handle(&mut self, peer_id: &str, message: WireMessage) -> ExchangeReply {
        let request_id = request_id(&message).to_owned();
        if message.validate().is_err() {
            return error(request_id, ErrorCode::InvalidRequest, "Invalid request");
        }
        if !self.allow(peer_id) {
            return error(request_id, ErrorCode::RateLimited, "Request rate limit exceeded");
        }
        match message {
            WireMessage::Ping { request_id } => ExchangeReply::Control(WireMessage::Pong { request_id }),
            WireMessage::GetManifest { request_id, artifact_hash } => {
                match self.load_manifest(&artifact_hash) {
                    Ok(manifest) => match serde_json::to_string(&manifest) {
                        Ok(manifest_json) => ExchangeReply::Control(WireMessage::Manifest { request_id, manifest_json }),
                        Err(_) => error(request_id, ErrorCode::Internal, "Could not encode manifest"),
                    },
                    Err(_) => error(request_id, ErrorCode::NotFound, "Artifact not found"),
                }
            }
            WireMessage::GetPiece { request_id, artifact_hash, index } => {
                match self.load_piece(&artifact_hash, index) {
                    Ok((manifest, packet)) => {
                        let header=WireMessage::PieceHeader { request_id, artifact_hash, index,
                            length: packet.data.len() as u32, piece_hash: manifest.piece_hashes[index as usize].clone() };
                        ExchangeReply::Piece { header, packet }
                    }
                    Err(_) => error(request_id, ErrorCode::NotFound, "Piece not found"),
                }
            }
            _ => error(request_id, ErrorCode::Unsupported, "Message is not a client request"),
        }
    }

    fn allow(&mut self, peer: &str) -> bool {
        let now=Instant::now();
        let entry=self.requests.entry(peer.to_owned()).or_insert(Window { started: now, count: 0 });
        if now.duration_since(entry.started) >= self.limits.window { entry.started=now; entry.count=0; }
        if entry.count >= self.limits.max_requests_per_window { return false; }
        entry.count+=1; true
    }

    fn load_manifest(&self, hash: &str) -> anyhow::Result<TransferManifest> {
        let path=artifact_path(&self.store_root, hash)?;
        let bytes=fs::read(path)?;
        if blake3::hash(&bytes).to_hex().as_str() != hash { anyhow::bail!("Stored artifact hash mismatch"); }
        TransferManifest::from_bytes(&bytes, self.limits.piece_size)
    }

    fn load_piece(&self, hash: &str, index: u64) -> anyhow::Result<(TransferManifest, PiecePacket)> {
        let path=artifact_path(&self.store_root, hash)?;
        let bytes=fs::read(path)?;
        if blake3::hash(&bytes).to_hex().as_str() != hash { anyhow::bail!("Stored artifact hash mismatch"); }
        let manifest=TransferManifest::from_bytes(&bytes, self.limits.piece_size)?;
        let length=manifest.expected_piece_len(index)?;
        let start=index.checked_mul(manifest.piece_size as u64).ok_or_else(|| anyhow::anyhow!("Offset overflow"))? as usize;
        let data=bytes.get(start..start+length).ok_or_else(|| anyhow::anyhow!("Piece range missing"))?.to_vec();
        let packet=PiecePacket { artifact_hash: hash.to_owned(), index, data };
        manifest.verify_piece(&packet)?;
        Ok((manifest, packet))
    }
}

fn artifact_path(root: &Path, hash: &str) -> anyhow::Result<PathBuf> {
    if hash.len()!=64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) { anyhow::bail!("Invalid artifact hash"); }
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
    fn service() -> (tempfile::TempDir, ExchangeService, String) {
        let dir=tempfile::tempdir().unwrap();
        let bytes=(0..100u8).collect::<Vec<_>>();
        let hash=blake3::hash(&bytes).to_hex().to_string();
        fs::write(dir.path().join(&hash), &bytes).unwrap();
        let service=ExchangeService::new(dir.path(), ExchangeLimits { max_requests_per_window:10, window:Duration::from_secs(60), piece_size:32 }).unwrap();
        (dir,service,hash)
    }
    #[test] fn serves_manifest_and_verified_piece() {
        let (_dir,mut s,hash)=service();
        let reply=s.handle("peer-a",WireMessage::GetManifest{request_id:"m1".into(),artifact_hash:hash.clone()});
        match reply { ExchangeReply::Control(WireMessage::Manifest{manifest_json,..}) => {
            let m:TransferManifest=serde_json::from_str(&manifest_json).unwrap(); assert_eq!(m.piece_hashes.len(),4);
        }, _=>panic!("unexpected reply") }
        let reply=s.handle("peer-a",WireMessage::GetPiece{request_id:"p1".into(),artifact_hash:hash,index:2});
        match reply { ExchangeReply::Piece{packet,..} => { assert_eq!(packet.index,2); assert_eq!(packet.data.len(),32); }, _=>panic!("unexpected reply") }
    }
    #[test] fn enforces_peer_request_quota() {
        let (_dir,mut s,_) = service();
        s.limits.max_requests_per_window=1;
        assert!(matches!(s.handle("peer-a",WireMessage::Ping{request_id:"1".into()}),ExchangeReply::Control(WireMessage::Pong{..})));
        assert!(matches!(s.handle("peer-a",WireMessage::Ping{request_id:"2".into()}),ExchangeReply::Control(WireMessage::Error{code:ErrorCode::RateLimited,..})));
    }
}
