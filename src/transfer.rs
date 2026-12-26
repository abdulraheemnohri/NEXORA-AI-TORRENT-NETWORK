use serde::{Deserialize, Serialize};
use std::{fs, path::{Path, PathBuf}};

pub const DEFAULT_PIECE_SIZE: u32 = 1024 * 1024;
pub const MAX_PIECE_SIZE: u32 = 4 * 1024 * 1024;
pub const MAX_PIECE_COUNT: u64 = 1_000_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransferManifest {
    pub protocol: String,
    pub artifact_hash: String,
    pub total_size: u64,
    pub piece_size: u32,
    pub piece_hashes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PiecePacket {
    pub artifact_hash: String,
    pub index: u64,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResumeState {
    pub protocol: String,
    pub artifact_hash: String,
    pub piece_count: u64,
    pub completed: Vec<bool>,
}

impl TransferManifest {
    pub fn from_bytes(bytes: &[u8], piece_size: u32) -> anyhow::Result<Self> {
        validate_piece_size(piece_size)?;
        let count = piece_count(bytes.len() as u64, piece_size)?;
        let mut hashes = Vec::with_capacity(count as usize);
        for chunk in bytes.chunks(piece_size as usize) {
            hashes.push(blake3::hash(chunk).to_hex().to_string());
        }
        let result = Self {
            protocol: "aitorrent/transfer/1.0.0".into(),
            artifact_hash: blake3::hash(bytes).to_hex().to_string(),
            total_size: bytes.len() as u64,
            piece_size,
            piece_hashes: hashes,
        };
        result.validate()?;
        Ok(result)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.protocol != "aitorrent/transfer/1.0.0" {
            anyhow::bail!("Unsupported transfer protocol");
        }
        validate_piece_size(self.piece_size)?;
        let expected = piece_count(self.total_size, self.piece_size)?;
        if self.piece_hashes.len() as u64 != expected {
            anyhow::bail!("Piece hash count does not match artifact size");
        }
        if !is_hash(&self.artifact_hash) || self.piece_hashes.iter().any(|h| !is_hash(h)) {
            anyhow::bail!("Malformed BLAKE3 hash");
        }
        Ok(())
    }

    pub fn expected_piece_len(&self, index: u64) -> anyhow::Result<usize> {
        self.validate()?;
        if index >= self.piece_hashes.len() as u64 {
            anyhow::bail!("Piece index out of range");
        }
        let offset = index * self.piece_size as u64;
        Ok((self.total_size - offset).min(self.piece_size as u64) as usize)
    }

    pub fn verify_piece(&self, packet: &PiecePacket) -> anyhow::Result<()> {
        if packet.artifact_hash != self.artifact_hash {
            anyhow::bail!("Piece belongs to a different artifact");
        }
        let expected_len = self.expected_piece_len(packet.index)?;
        if packet.data.len() != expected_len {
            anyhow::bail!("Piece has an invalid length");
        }
        let actual = blake3::hash(&packet.data).to_hex().to_string();
        if actual != self.piece_hashes[packet.index as usize] {
            anyhow::bail!("Piece hash verification failed");
        }
        Ok(())
    }

    pub fn verify_complete(&self, bytes: &[u8]) -> anyhow::Result<()> {
        self.validate()?;
        if bytes.len() as u64 != self.total_size {
            anyhow::bail!("Artifact size mismatch");
        }
        if blake3::hash(bytes).to_hex().as_str() != self.artifact_hash {
            anyhow::bail!("Artifact hash verification failed");
        }
        for (index, chunk) in bytes.chunks(self.piece_size as usize).enumerate() {
            let hash = blake3::hash(chunk).to_hex().to_string();
            if hash != self.piece_hashes[index] {
                anyhow::bail!("Piece {index} failed verification");
            }
        }
        Ok(())
    }
}

impl ResumeState {
    pub fn new(manifest: &TransferManifest) -> anyhow::Result<Self> {
        manifest.validate()?;
        let count = manifest.piece_hashes.len() as u64;
        Ok(Self {
            protocol: "aitorrent/resume/1.0.0".into(),
            artifact_hash: manifest.artifact_hash.clone(),
            piece_count: count,
            completed: vec![false; count as usize],
        })
    }

    pub fn validate_for(&self, manifest: &TransferManifest) -> anyhow::Result<()> {
        manifest.validate()?;
        if self.protocol != "aitorrent/resume/1.0.0"
            || self.artifact_hash != manifest.artifact_hash
            || self.piece_count != manifest.piece_hashes.len() as u64
            || self.completed.len() as u64 != self.piece_count
        {
            anyhow::bail!("Resume state does not match transfer manifest");
        }
        Ok(())
    }

    pub fn mark_complete(&mut self, index: u64, manifest: &TransferManifest) -> anyhow::Result<()> {
        self.validate_for(manifest)?;
        let slot = self.completed.get_mut(index as usize)
            .ok_or_else(|| anyhow::anyhow!("Piece index out of range"))?;
        *slot = true;
        Ok(())
    }

    pub fn remaining(&self) -> u64 {
        self.completed.iter().filter(|done| !**done).count() as u64
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        let bytes = serde_json::to_vec_pretty(self)?;
        atomic_write(path, &bytes)
    }

    pub fn load(path: &Path, manifest: &TransferManifest) -> anyhow::Result<Self> {
        let state: Self = serde_json::from_slice(&fs::read(path)?)?;
        state.validate_for(manifest)?;
        Ok(state)
    }
}

pub fn write_piece_file(path: &Path, packet: &PiecePacket, manifest: &TransferManifest) -> anyhow::Result<()> {
    manifest.verify_piece(packet)?;
    let mut file = fs::OpenOptions::new().create(true).write(true).open(path)?;
    use std::io::{Seek, SeekFrom, Write};
    let offset = packet.index.checked_mul(manifest.piece_size as u64)
        .ok_or_else(|| anyhow::anyhow!("Piece offset overflow"))?;
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(&packet.data)?;
    file.sync_data()?;
    Ok(())
}

fn atomic_write(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let name = path.file_name().ok_or_else(|| anyhow::anyhow!("Invalid output path"))?.to_string_lossy();
    let temp: PathBuf = parent.join(format!(".{name}.tmp"));
    fs::write(&temp, bytes)?;
    if path.exists() { fs::remove_file(path)?; }
    fs::rename(temp, path)?;
    Ok(())
}

fn validate_piece_size(size: u32) -> anyhow::Result<()> {
    if size == 0 || size > MAX_PIECE_SIZE {
        anyhow::bail!("Piece size must be between 1 byte and 4 MiB");
    }
    Ok(())
}

fn piece_count(total: u64, piece_size: u32) -> anyhow::Result<u64> {
    if total == 0 { return Ok(0); }
    let count = total.div_ceil(piece_size as u64);
    if count > MAX_PIECE_COUNT { anyhow::bail!("Artifact exceeds maximum piece count"); }
    Ok(count)
}

fn is_hash(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}
