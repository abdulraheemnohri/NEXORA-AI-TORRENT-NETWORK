//! Resumable, verified artifact download across an ordered set of peers.
use crate::{
    client::ExchangeClient,
    scheduler::PieceSchedule,
    transfer::{self,PiecePacket,ResumeState,TransferManifest},
};
use std::{
    fs::{self,File,OpenOptions},
    io::{Read,Seek,SeekFrom},
    path::Path,
};

/// Download missing pieces, retrying other authenticated peers when one fails.
/// Resume state is persisted after every verified piece. Existing completed pieces
/// are re-hashed before being trusted after restart.
pub fn download_resumable(
    manifest:&TransferManifest,
    peers:&mut [ExchangeClient],
    output:&Path,
    resume_path:&Path,
)->anyhow::Result<()> {
    manifest.validate()?;
    let piece_count=u32::try_from(manifest.piece_hashes.len())
        .map_err(|_|anyhow::anyhow!("Piece count exceeds scheduler range"))?;
    if piece_count>transfer::MAX_PIECE_COUNT as u32 { anyhow::bail!("Piece count exceeds transfer limit"); }
    if piece_count>0&&peers.is_empty() { anyhow::bail!("At least one authenticated peer is required"); }

    if let Some(parent)=output.parent().filter(|p|!p.as_os_str().is_empty()) { fs::create_dir_all(parent)?; }
    let mut file=OpenOptions::new().create(true).read(true).write(true).open(output)?;
    file.set_len(manifest.total_size)?;

    let mut state=if resume_path.exists() {
        ResumeState::load(resume_path,manifest)?
    } else {
        ResumeState::new(manifest)?
    };

    // A resume bitmap is untrusted local input: verify every marked piece against disk.
    for index in 0..piece_count {
        if state.completed[index as usize]&&!verify_existing_piece(&mut file,manifest,index as u64)? {
            state.completed[index as usize]=false;
        }
    }
    state.save(resume_path)?;

    let mut schedule=PieceSchedule::new(piece_count);
    for index in 0..piece_count {
        if state.completed[index as usize] { schedule.mark_complete(index).map_err(|e|anyhow::anyhow!(e))?; }
    }

    let mut peer_cursor=0usize;
    while let Some(index)=schedule.next_piece() {
        let mut received:Option<PiecePacket>=None;
        let mut last_error=String::from("No peer supplied the piece");
        for attempt in 0..peers.len() {
            let selected=(peer_cursor+attempt)%peers.len();
            match peers[selected].get_piece(manifest,index as u64) {
                Ok(packet)=>{ received=Some(packet); peer_cursor=(selected+1)%peers.len(); break; }
                Err(error)=>last_error=error.to_string(),
            }
        }
        let packet=match received {
            Some(packet)=>packet,
            None=>{
                schedule.retry(index).map_err(|e|anyhow::anyhow!(e))?;
                anyhow::bail!("All peers failed to provide piece {index}: {last_error}");
            }
        };
        transfer::write_piece_file(output,&packet,manifest)?;
        state.mark_complete(index as u64,manifest)?;
        state.save(resume_path)?;
        schedule.mark_complete(index).map_err(|e|anyhow::anyhow!(e))?;
    }

    verify_complete_file(&mut file,manifest)?;
    file.sync_all()?;
    Ok(())
}

fn verify_existing_piece(file:&mut File,manifest:&TransferManifest,index:u64)->anyhow::Result<bool> {
    let length=manifest.expected_piece_len(index)?;
    let offset=index.checked_mul(manifest.piece_size as u64)
        .ok_or_else(||anyhow::anyhow!("Piece offset overflow"))?;
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes=vec![0u8;length];
    if file.read_exact(&mut bytes).is_err() { return Ok(false); }
    Ok(blake3::hash(&bytes).to_hex().as_str()==manifest.piece_hashes[index as usize])
}

fn verify_complete_file(file:&mut File,manifest:&TransferManifest)->anyhow::Result<()> {
    file.seek(SeekFrom::Start(0))?;
    let mut artifact=blake3::Hasher::new();
    for index in 0..manifest.piece_hashes.len() {
        let length=manifest.expected_piece_len(index as u64)?;
        let mut piece=vec![0u8;length];
        file.read_exact(&mut piece)?;
        if blake3::hash(&piece).to_hex().as_str()!=manifest.piece_hashes[index] {
            anyhow::bail!("Downloaded piece {index} failed final verification");
        }
        artifact.update(&piece);
    }
    if artifact.finalize().to_hex().as_str()!=manifest.artifact_hash {
        anyhow::bail!("Downloaded artifact failed final BLAKE3 verification");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_manifest_with_invalid_piece_size() {
        let manifest=TransferManifest{
            protocol:"aitorrent/transfer/1.0.0".into(),
            artifact_hash:"00".repeat(32),
            total_size:1,
            piece_size:0,
            piece_hashes:vec![],
        };
        let dir=tempfile::tempdir().unwrap();
        assert!(download_resumable(&manifest,&mut [],&dir.path().join("out"),&dir.path().join("resume")).is_err());
    }

    #[test]
    fn verifies_empty_artifact_without_peers() {
        let manifest=TransferManifest::from_bytes(&[],16*1024).unwrap();
        let dir=tempfile::tempdir().unwrap();
        let output=dir.path().join("empty.bin");
        let resume=dir.path().join("empty.resume.json");
        assert!(download_resumable(&manifest,&mut [],&output,&resume).is_ok());
        assert_eq!(fs::metadata(output).unwrap().len(),0);
    }
}
