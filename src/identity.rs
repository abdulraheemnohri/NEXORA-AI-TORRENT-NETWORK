use ed25519_dalek::{Signer,SigningKey,VerifyingKey,Signature,Verifier};
use rand::rngs::OsRng;
use serde::Serialize;
use std::{fs,path::Path};
#[derive(Serialize)]
pub struct PublicIdentity{pub algorithm:String,pub public_key_hex:String,pub peer_id:String}
pub fn create(path:&Path)->anyhow::Result<PublicIdentity>{
 if path.exists(){anyhow::bail!("Refusing to overwrite existing identity")}
 if let Some(p)=path.parent(){fs::create_dir_all(p)?}
 let key=SigningKey::generate(&mut OsRng);fs::write(path,key.to_bytes())?;
 #[cfg(unix)]{use std::os::unix::fs::PermissionsExt;fs::set_permissions(path,fs::Permissions::from_mode(0o600))?;}
 Ok(public(&key.verifying_key()))
}
pub fn load(path:&Path)->anyhow::Result<SigningKey>{let b=fs::read(path)?;let a:[u8;32]=b.as_slice().try_into().map_err(|_|anyhow::anyhow!("Invalid private key length"))?;Ok(SigningKey::from_bytes(&a))}
pub fn public(k:&VerifyingKey)->PublicIdentity{let p=hex::encode(k.as_bytes());PublicIdentity{algorithm:"ed25519".into(),peer_id:blake3::hash(k.as_bytes()).to_hex().to_string(),public_key_hex:p}}
pub fn sign(k:&SigningKey,b:&[u8])->String{hex::encode(k.sign(b).to_bytes())}
pub fn verify(pk:&str,b:&[u8],sig:&str)->anyhow::Result<()>{let raw=hex::decode(pk)?;let a:[u8;32]=raw.as_slice().try_into().map_err(|_|anyhow::anyhow!("Bad public key length"))?;let key=VerifyingKey::from_bytes(&a)?;let s=Signature::from_slice(&hex::decode(sig)?)?;key.verify(b,&s)?;Ok(())}
