use serde::Serialize;
use std::{
    fs::{self,OpenOptions},
    io::Write,
    path::{Path,PathBuf},
};

#[derive(Serialize)]
pub struct ImportResult { pub hash:String,pub size_bytes:u64,pub path:PathBuf }

pub fn add(source:&Path,root:&Path)->anyhow::Result<ImportResult> {
    fs::create_dir_all(root)?;
    let bytes=fs::read(source)?;
    let hash=blake3::hash(&bytes).to_hex().to_string();
    let path=root.join(&hash);
    if path.exists() {
        let metadata=fs::symlink_metadata(&path)?;
        if !metadata.file_type().is_file() { anyhow::bail!("Existing content-addressed entry is not a regular file"); }
        verify(&path,&hash)?;
    } else {
        let mut file=OpenOptions::new().write(true).create_new(true).open(&path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    Ok(ImportResult{hash,size_bytes:bytes.len() as u64,path})
}

pub fn verify(path:&Path,expected:&str)->anyhow::Result<()> {
    let metadata=fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() { anyhow::bail!("Artifact path must be a regular non-symlink file"); }
    let bytes=fs::read(path)?;
    let got=blake3::hash(&bytes).to_hex().to_string();
    if got!=expected { anyhow::bail!("Hash mismatch"); }
    Ok(())
}
