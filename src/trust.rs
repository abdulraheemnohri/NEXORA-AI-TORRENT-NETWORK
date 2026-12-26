//! Persistent local peer trust policy. This is policy storage, not transport authentication.
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs::{self, OpenOptions}, io::Write, path::{Path, PathBuf}, time::{SystemTime, UNIX_EPOCH}};

pub const MAX_TRUST_RECORDS: usize = 16_384;
pub const MAX_DATABASE_BYTES: u64 = 2 * 1024 * 1024;
const VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustState { Allowed, Blocked, Revoked }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustRecord {
    pub peer_id: String,
    pub public_key_hex: String,
    pub state: TrustState,
    pub updated_unix: u64,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Database {
    version: u32,
    records: BTreeMap<String, TrustRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustDecision { Allowed, Blocked, Revoked, Unknown }

pub struct PeerTrustStore { path: PathBuf, db: Database }

impl PeerTrustStore {
    pub fn open(path: impl Into<PathBuf>) -> anyhow::Result<Self> {
        let path=path.into();
        let db=if path.exists() {
            let meta=fs::symlink_metadata(&path)?;
            if !meta.file_type().is_file() { anyhow::bail!("Trust database must be a regular non-symlink file"); }
            if meta.len()>MAX_DATABASE_BYTES { anyhow::bail!("Trust database exceeds size limit"); }
            let bytes=fs::read(&path)?;
            let parsed:Database=serde_json::from_slice(&bytes)?;
            if parsed.version!=VERSION { anyhow::bail!("Unsupported trust database version"); }
            if parsed.records.len()>MAX_TRUST_RECORDS { anyhow::bail!("Trust database record limit exceeded"); }
            for (id,record) in &parsed.records {
                validate_record(id,record)?;
            }
            parsed
        } else {
            Database { version:VERSION, records:BTreeMap::new() }
        };
        Ok(Self { path, db })
    }

    pub fn decision(&self, peer_id:&str, public_key_hex:&str)->anyhow::Result<TrustDecision> {
        let derived=peer_id_from_public_key(public_key_hex)?;
        if derived!=peer_id { anyhow::bail!("Peer ID does not match supplied public key"); }
        Ok(match self.db.records.get(peer_id) {
            Some(record) if record.public_key_hex!=public_key_hex => TrustDecision::Blocked,
            Some(record) => match record.state {
                TrustState::Allowed=>TrustDecision::Allowed,
                TrustState::Blocked=>TrustDecision::Blocked,
                TrustState::Revoked=>TrustDecision::Revoked,
            },
            None=>TrustDecision::Unknown,
        })
    }

    pub fn set(&mut self, public_key_hex:&str, state:TrustState, note:Option<String>)->anyhow::Result<()> {
        let peer_id=peer_id_from_public_key(public_key_hex)?;
        if self.db.records.get(&peer_id).is_some_and(|record|record.state==TrustState::Revoked)
            && state!=TrustState::Revoked {
            anyhow::bail!("Revoked peer identities cannot be re-enabled");
        }
        if let Some(ref n)=note { if n.len()>256 { anyhow::bail!("Trust note exceeds 256 bytes"); } }
        if !self.db.records.contains_key(&peer_id) && self.db.records.len()>=MAX_TRUST_RECORDS {
            anyhow::bail!("Trust database record limit reached");
        }
        let record=TrustRecord { peer_id:peer_id.clone(), public_key_hex:public_key_hex.to_owned(),
            state, updated_unix:now_unix()?, note };
        self.db.records.insert(peer_id,record);
        self.save()
    }

    /// Revocation is intentionally terminal in this API: no method silently un-revokes a key.
    pub fn revoke(&mut self, public_key_hex:&str, note:Option<String>)->anyhow::Result<()> {
        let peer_id=peer_id_from_public_key(public_key_hex)?;
        if self.db.records.get(&peer_id).is_some_and(|r| r.state==TrustState::Revoked) {
            return Ok(());
        }
        self.set(public_key_hex,TrustState::Revoked,note)
    }

    pub fn records(&self)->impl Iterator<Item=&TrustRecord> { self.db.records.values() }

    fn save(&self)->anyhow::Result<()> {
        let bytes=serde_json::to_vec_pretty(&self.db)?;
        if bytes.len() as u64>MAX_DATABASE_BYTES { anyhow::bail!("Trust database exceeds size limit"); }
        if let Some(parent)=self.path.parent().filter(|p| !p.as_os_str().is_empty()) { fs::create_dir_all(parent)?; }
        let name=self.path.file_name().ok_or_else(||anyhow::anyhow!("Trust database path has no filename"))?.to_string_lossy();
        let temp=self.path.with_file_name(format!(".{name}.{}.tmp",hex::encode(rand::random::<[u8;16]>())));
        let mut options=OpenOptions::new();
        options.write(true).create_new(true);
        let mut file=options.open(&temp)?;
        #[cfg(unix)] {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&temp,fs::Permissions::from_mode(0o600))?;
        }
        let result=(||->anyhow::Result<()> {
            file.write_all(&bytes)?;
            file.sync_all()?;
            replace_file(&temp,&self.path)?;
            if let Some(parent)=self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
                if let Ok(dir)=OpenOptions::new().read(true).open(parent) { let _=dir.sync_all(); }
            }
            Ok(())
        })();
        if result.is_err() { let _=fs::remove_file(&temp); }
        result
    }
}


#[cfg(not(windows))]
fn replace_file(temp:&Path,destination:&Path)->anyhow::Result<()> {
    fs::rename(temp,destination)?;
    Ok(())
}

#[cfg(windows)]
fn replace_file(temp:&Path,destination:&Path)->anyhow::Result<()> {
    if !destination.exists() { fs::rename(temp,destination)?; return Ok(()); }
    let name=destination.file_name().ok_or_else(||anyhow::anyhow!("Missing destination filename"))?.to_string_lossy();
    let backup=destination.with_file_name(format!(".{name}.{}.bak",hex::encode(rand::random::<[u8;16]>())));
    fs::rename(destination,&backup)?;
    match fs::rename(temp,destination) {
        Ok(()) => { let _=fs::remove_file(backup); Ok(()) },
        Err(error) => { let _=fs::rename(&backup,destination); Err(error.into()) }
    }
}

fn validate_record(id:&str,record:&TrustRecord)->anyhow::Result<()> {
    if id!=record.peer_id || peer_id_from_public_key(&record.public_key_hex)?!=id {
        anyhow::bail!("Trust database contains mismatched peer identity");
    }
    if record.note.as_ref().is_some_and(|n|n.len()>256) { anyhow::bail!("Trust note exceeds limit"); }
    Ok(())
}
fn peer_id_from_public_key(public_key_hex:&str)->anyhow::Result<String> {
    if public_key_hex.len()!=64 || !public_key_hex.bytes().all(|b|b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        anyhow::bail!("Public key must be 32-byte lowercase hexadecimal");
    }
    let raw=hex::decode(public_key_hex)?;
    Ok(blake3::hash(&raw).to_hex().to_string())
}
fn now_unix()->anyhow::Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    fn key()->SigningKey { SigningKey::generate(&mut OsRng) }
    #[test] fn unknown_then_allow_then_revoke() {
        let dir=tempfile::tempdir().unwrap();
        let path=dir.path().join("trust.json");
        let k=key(); let pk=hex::encode(k.verifying_key().as_bytes());
        let id=peer_id_from_public_key(&pk).unwrap();
        let mut store=PeerTrustStore::open(&path).unwrap();
        assert_eq!(store.decision(&id,&pk).unwrap(),TrustDecision::Unknown);
        store.set(&pk,TrustState::Allowed,None).unwrap();
        assert_eq!(store.decision(&id,&pk).unwrap(),TrustDecision::Allowed);
        store.revoke(&pk,Some("compromised key".into())).unwrap();
        assert_eq!(store.decision(&id,&pk).unwrap(),TrustDecision::Revoked);
        drop(store);
        let loaded=PeerTrustStore::open(&path).unwrap();
        assert_eq!(loaded.decision(&id,&pk).unwrap(),TrustDecision::Revoked);
    }
    #[test] fn rejects_public_key_peer_id_mismatch() {
        let dir=tempfile::tempdir().unwrap();
        let k=key(); let pk=hex::encode(k.verifying_key().as_bytes());
        let store=PeerTrustStore::open(dir.path().join("trust.json")).unwrap();
        assert!(store.decision(&"0".repeat(64),&pk).is_err());
    }
    #[test] fn revocation_cannot_be_reversed_by_set() {
        let dir=tempfile::tempdir().unwrap();
        let key=key();
        let public=hex::encode(key.verifying_key().as_bytes());
        let mut store=PeerTrustStore::open(dir.path().join("trust.json")).unwrap();
        store.revoke(&public,None).unwrap();
        assert!(store.set(&public,TrustState::Allowed,None).is_err());
        assert_eq!(store.decision(&peer_id_from_public_key(&public).unwrap(),&public).unwrap(),TrustDecision::Revoked);
    }
    #[test] fn rejects_corrupted_database() {
        let dir=tempfile::tempdir().unwrap(); let path=dir.path().join("trust.json");
        fs::write(&path,b"{broken").unwrap();
        assert!(PeerTrustStore::open(path).is_err());
    }
}
