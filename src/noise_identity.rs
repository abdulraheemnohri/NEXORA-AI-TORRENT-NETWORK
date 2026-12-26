//! Persistent Noise static identity storage.
use crate::noise_transport::{generate_static_keypair,NoiseHandshake};
use serde::{Deserialize,Serialize};
use std::{fs::{self,OpenOptions},io::Write,path::{Path,PathBuf}};

#[derive(Serialize,Deserialize)]
struct StoredIdentity { version:u32,private_key_hex:String,public_key_hex:String }

/// Stable Noise X25519 identity. Keep private_key secret and never publish it.
pub struct NoiseIdentity { private_key:Vec<u8>,public_key:Vec<u8> }
impl NoiseIdentity {
    pub fn create(path:&Path)->anyhow::Result<Self> {
        if path.exists() { anyhow::bail!("Noise identity already exists"); }
        let pair=generate_static_keypair()?;
        let stored=StoredIdentity{version:1,private_key_hex:hex::encode(&pair.private),public_key_hex:hex::encode(&pair.public)};
        let bytes=serde_json::to_vec_pretty(&stored)?;
        if let Some(parent)=path.parent().filter(|p|!p.as_os_str().is_empty()) { fs::create_dir_all(parent)?; }
        let name=path.file_name().ok_or_else(||anyhow::anyhow!("Invalid Noise identity path"))?.to_string_lossy();
        let temp:PathBuf=path.with_file_name(format!(".{name}.{}.tmp",hex::encode(rand::random::<[u8;16]>())));
        let mut file=OpenOptions::new().write(true).create_new(true).open(&temp)?;
        #[cfg(unix)] {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&temp,fs::Permissions::from_mode(0o600))?;
        }
        let result=(||->anyhow::Result<()> {
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::hard_link(&temp,path)?;
            fs::remove_file(&temp)?;
            Ok(())
        })();
        if result.is_err() { let _=fs::remove_file(&temp); }
        result?;
        Ok(Self{private_key:pair.private,public_key:pair.public})
    }

    pub fn load(path:&Path)->anyhow::Result<Self> {
        let meta=fs::symlink_metadata(path)?;
        if !meta.file_type().is_file() { anyhow::bail!("Noise identity must be a regular non-symlink file"); }
        if meta.len()>4096 { anyhow::bail!("Noise identity file exceeds size limit"); }
        #[cfg(unix)] {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode()&0o077!=0 { anyhow::bail!("Noise identity permissions are too broad; require mode 0600"); }
        }
        let stored:StoredIdentity=serde_json::from_slice(&fs::read(path)?)?;
        if stored.version!=1 { anyhow::bail!("Unsupported Noise identity version"); }
        let private_key=hex::decode(stored.private_key_hex)?;
        let public_key=hex::decode(stored.public_key_hex)?;
        if private_key.len()!=32||public_key.len()!=32 { anyhow::bail!("Noise identity keys must be 32 bytes"); }
        let identity=Self{private_key,public_key};
        identity.verify_pair()?;
        Ok(identity)
    }

    pub fn load_or_create(path:&Path)->anyhow::Result<Self> {
        if path.exists() { Self::load(path) } else {
            match Self::create(path) {
                Ok(identity)=>Ok(identity),
                Err(_) if path.exists()=>Self::load(path),
                Err(error)=>Err(error),
            }
        }
    }

    pub fn private_key(&self)->&[u8] { &self.private_key }
    pub fn public_key(&self)->&[u8] { &self.public_key }

    fn verify_pair(&self)->anyhow::Result<()> {
        let mut initiator=NoiseHandshake::initiator(&self.private_key)?;
        let mut responder=NoiseHandshake::responder(&self.private_key)?;
        let first=initiator.write_message(b"")?;
        responder.read_message(&first)?;
        let second=responder.write_message(b"")?;
        initiator.read_message(&second)?;
        let third=initiator.write_message(b"")?;
        responder.read_message(&third)?;
        let remote_i=initiator.into_transport()?;
        let remote_r=responder.into_transport()?;
        if remote_i.remote_static_key()!=self.public_key.as_slice()
            || remote_r.remote_static_key()!=self.public_key.as_slice() {
            anyhow::bail!("Noise public/private key pair mismatch");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn creates_and_reloads_stable_identity() {
        let dir=tempfile::tempdir().unwrap();
        let path=dir.path().join("noise-identity.json");
        let first=NoiseIdentity::create(&path).unwrap();
        let loaded=NoiseIdentity::load(&path).unwrap();
        assert_eq!(first.public_key(),loaded.public_key());
        assert_eq!(first.private_key(),loaded.private_key());
        assert!(NoiseIdentity::create(&path).is_err());
    }
    #[test]
    fn rejects_modified_public_key() {
        let dir=tempfile::tempdir().unwrap();
        let path=dir.path().join("noise-identity.json");
        NoiseIdentity::create(&path).unwrap();
        let mut stored:StoredIdentity=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        stored.public_key_hex="00".repeat(32);
        fs::write(&path,serde_json::to_vec(&stored).unwrap()).unwrap();
        #[cfg(unix)] {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(NoiseIdentity::load(&path).is_err());
    }
}
