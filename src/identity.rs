use ed25519_dalek::{Signer,SigningKey,VerifyingKey,Signature,Verifier};
use rand::rngs::OsRng;
use serde::Serialize;
use std::{fs::{self,OpenOptions},io::Write,path::Path};

#[derive(Serialize)]
pub struct PublicIdentity { pub algorithm:String,pub public_key_hex:String,pub peer_id:String }

pub fn create(path:&Path)->anyhow::Result<PublicIdentity> {
    if let Some(parent)=path.parent().filter(|p|!p.as_os_str().is_empty()) { fs::create_dir_all(parent)?; }
    let key=SigningKey::generate(&mut OsRng);
    let mut file=OpenOptions::new().write(true).create_new(true).open(path)?;
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path,fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(&key.to_bytes())?;
    file.sync_all()?;
    Ok(public(&key.verifying_key()))
}

pub fn load(path:&Path)->anyhow::Result<SigningKey> {
    let metadata=fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file()||metadata.len()!=32 {
        anyhow::bail!("Identity key must be a regular 32-byte file");
    }
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode()&0o077!=0 {
            anyhow::bail!("Identity key permissions are too broad; require owner-only access");
        }
    }
    let bytes=fs::read(path)?;
    let raw:[u8;32]=bytes.as_slice().try_into().map_err(|_|anyhow::anyhow!("Invalid private key length"))?;
    Ok(SigningKey::from_bytes(&raw))
}

pub fn public(key:&VerifyingKey)->PublicIdentity {
    let public_key_hex=hex::encode(key.as_bytes());
    PublicIdentity{algorithm:"ed25519".into(),peer_id:blake3::hash(key.as_bytes()).to_hex().to_string(),public_key_hex}
}
pub fn sign(key:&SigningKey,bytes:&[u8])->String { hex::encode(key.sign(bytes).to_bytes()) }
pub fn verify(public_key_hex:&str,bytes:&[u8],signature_hex:&str)->anyhow::Result<()> {
    let raw=hex::decode(public_key_hex)?;
    let array:[u8;32]=raw.as_slice().try_into().map_err(|_|anyhow::anyhow!("Bad public key length"))?;
    let key=VerifyingKey::from_bytes(&array)?;
    let signature=Signature::from_slice(&hex::decode(signature_hex)?)?;
    key.verify(bytes,&signature)?;
    Ok(())
}
