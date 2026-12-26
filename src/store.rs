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
    match OpenOptions::new().write(true).create_new(true).open(&path) {
        Ok(mut file)=>{
            let result=(||->anyhow::Result<()> {
                file.write_all(&bytes)?;
                file.sync_all()?;
                Ok(())
            })();
            if result.is_err() { drop(file); let _=fs::remove_file(&path); }
            result?;
        }
        Err(error) if error.kind()==std::io::ErrorKind::AlreadyExists=>{
            let metadata=fs::symlink_metadata(&path)?;
            if !metadata.file_type().is_file() { anyhow::bail!("Existing content-addressed entry is not a regular file"); }
            verify(&path,&hash)?;
        }
        Err(error)=>return Err(error.into()),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_content_addressed_artifact_idempotently() {
        let dir=tempfile::tempdir().unwrap();
        let source=dir.path().join("source.bin");
        let root=dir.path().join("store");
        fs::write(&source,b"nexora artifact").unwrap();
        let first=add(&source,&root).unwrap();
        let second=add(&source,&root).unwrap();
        assert_eq!(first.hash,second.hash);
        verify(&first.path,&first.hash).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_content_addressed_entry() {
        use std::os::unix::fs::symlink;
        let dir=tempfile::tempdir().unwrap();
        let source=dir.path().join("source.bin");
        let root=dir.path().join("store");
        fs::create_dir_all(&root).unwrap();
        fs::write(&source,b"nexora artifact").unwrap();
        let hash=blake3::hash(b"nexora artifact").to_hex().to_string();
        let target=dir.path().join("target.bin");
        fs::write(&target,b"nexora artifact").unwrap();
        symlink(&target,root.join(hash)).unwrap();
        assert!(add(&source,&root).is_err());
    }
}
