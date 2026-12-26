use crate::identity;
use serde::{Serialize,Deserialize};
use std::{fs,path::Path};
#[derive(Debug,Clone,Serialize,Deserialize)]
pub struct ArtifactManifest{pub protocol:String,pub artifact_id:String,pub name:String,pub version:String,pub format:String,pub size_bytes:u64,pub content_hash:String,pub publisher_public_key:String,pub license:String,pub created_unix:u64}
#[derive(Debug,Clone,Serialize,Deserialize)]
pub struct SignedManifest{pub manifest:ArtifactManifest,pub signature_hex:String}
pub fn create(file:&Path,name:&str,version:&str,format:&str,license:&str,key_path:&Path)->anyhow::Result<SignedManifest>{
 let data=fs::read(file)?;let key=identity::load(key_path)?;let hash=blake3::hash(&data).to_hex().to_string();
 let m=ArtifactManifest{protocol:crate::AI_TORRENT_PROTOCOL.into(),artifact_id:hash.clone(),name:name.into(),version:version.into(),format:format.into(),size_bytes:data.len() as u64,content_hash:hash,publisher_public_key:hex::encode(key.verifying_key().as_bytes()),license:license.into(),created_unix:std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs()};
 let sig=identity::sign(&key,&serde_json::to_vec(&m)?);Ok(SignedManifest{manifest:m,signature_hex:sig})
}
pub fn write(m:&SignedManifest,path:&Path)->anyhow::Result<()>{if let Some(p)=path.parent(){if !p.as_os_str().is_empty(){fs::create_dir_all(p)?}}fs::write(path,serde_json::to_vec_pretty(m)?)?;Ok(())}
pub fn verify(manifest:&Path,file:&Path)->anyhow::Result<()>{let s:SignedManifest=serde_json::from_slice(&fs::read(manifest)?)?;identity::verify(&s.manifest.publisher_public_key,&serde_json::to_vec(&s.manifest)?,&s.signature_hex)?;let b=fs::read(file)?;if b.len() as u64!=s.manifest.size_bytes{anyhow::bail!("Size mismatch")}if blake3::hash(&b).to_hex().as_str()!=s.manifest.content_hash{anyhow::bail!("Content hash mismatch")}Ok(())}
