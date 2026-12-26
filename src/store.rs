use serde::Serialize;
use std::{fs,io::Write,path::{Path,PathBuf}};
#[derive(Serialize)]
pub struct ImportResult{pub hash:String,pub size_bytes:u64,pub path:PathBuf}
pub fn add(source:&Path,root:&Path)->anyhow::Result<ImportResult>{fs::create_dir_all(root)?;let b=fs::read(source)?;let h=blake3::hash(&b).to_hex().to_string();let p=root.join(&h);if !p.exists(){let mut f=fs::File::create(&p)?;f.write_all(&b)?;f.sync_all()?;}Ok(ImportResult{hash:h,size_bytes:b.len() as u64,path:p})}
pub fn verify(path:&Path,expected:&str)->anyhow::Result<()>{let b=fs::read(path)?;let got=blake3::hash(&b).to_hex().to_string();if got!=expected{anyhow::bail!("Hash mismatch")}Ok(())}
