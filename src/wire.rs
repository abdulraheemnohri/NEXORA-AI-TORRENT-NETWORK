//! Versioned AI-Torrent request/response message contract.
//! Piece bytes travel in a separate bounded binary payload, not JSON arrays.
use serde::{Deserialize, Serialize};

pub const WIRE_PROTOCOL: &str = "/aitorrent/exchange/1.0.0";
pub const MAX_REQUEST_ID: usize = 64;
pub const MAX_ERROR_TEXT: usize = 256;
pub const MAX_CONTROL_FRAME: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WireMessage {
    Ping { request_id: String },
    Pong { request_id: String },
    GetManifest { request_id: String, artifact_hash: String },
    Manifest { request_id: String, manifest_json: String },
    GetPiece { request_id: String, artifact_hash: String, index: u64 },
    PieceHeader { request_id: String, artifact_hash: String, index: u64, length: u32, piece_hash: String },
    Error { request_id: String, code: ErrorCode, message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode { NotFound, InvalidRequest, RateLimited, StorageFull, Unsupported, Internal }

impl WireMessage {
    pub fn validate(&self) -> anyhow::Result<()> {
        let id = match self {
            Self::Ping { request_id } | Self::Pong { request_id }
            | Self::GetManifest { request_id, .. } | Self::Manifest { request_id, .. }
            | Self::GetPiece { request_id, .. } | Self::PieceHeader { request_id, .. }
            | Self::Error { request_id, .. } => request_id,
        };
        if id.is_empty() || id.len() > MAX_REQUEST_ID || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            anyhow::bail!("Invalid request ID");
        }
        match self {
            Self::GetManifest { artifact_hash, .. } | Self::GetPiece { artifact_hash, .. }
            | Self::PieceHeader { artifact_hash, .. } => validate_hash(artifact_hash)?,
            Self::Manifest { manifest_json, .. } => {
                if manifest_json.is_empty() || manifest_json.len() > MAX_CONTROL_FRAME {
                    anyhow::bail!("Manifest control payload exceeds limit");
                }
            }
            Self::PieceHeader { length, piece_hash, .. } => {
                if *length == 0 || *length > 4 * 1024 * 1024 { anyhow::bail!("Piece payload length is invalid"); }
                validate_hash(piece_hash)?;
            }
            Self::Error { message, .. } => {
                if message.len() > MAX_ERROR_TEXT { anyhow::bail!("Error message exceeds limit"); }
            }
            _ => {}
        }
        Ok(())
    }
}

pub fn encode_control(message: &WireMessage) -> anyhow::Result<Vec<u8>> {
    message.validate()?;
    let bytes = serde_json::to_vec(message)?;
    if bytes.is_empty() || bytes.len() > MAX_CONTROL_FRAME { anyhow::bail!("Control frame exceeds 1 MiB"); }
    Ok(bytes)
}

pub fn decode_control(bytes: &[u8]) -> anyhow::Result<WireMessage> {
    if bytes.is_empty() || bytes.len() > MAX_CONTROL_FRAME { anyhow::bail!("Control frame length is invalid"); }
    let message: WireMessage = serde_json::from_slice(bytes)?;
    message.validate()?;
    Ok(message)
}

fn validate_hash(hash: &str) -> anyhow::Result<()> {
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) { anyhow::bail!("Malformed BLAKE3 hash"); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trip() {
        let msg = WireMessage::GetPiece { request_id: "req_123".into(), artifact_hash: "ab".repeat(32), index: 9 };
        let encoded = encode_control(&msg).unwrap();
        assert_eq!(decode_control(&encoded).unwrap(), msg);
    }

    #[test]
    fn rejects_invalid_request_id_and_hash() {
        let bad_id = WireMessage::Ping { request_id: "../secret".into() };
        assert!(encode_control(&bad_id).is_err());
        let bad_hash = WireMessage::GetManifest { request_id: "r1".into(), artifact_hash: "xyz".into() };
        assert!(encode_control(&bad_hash).is_err());
    }

    #[test]
    fn rejects_oversized_manifest_message() {
        let msg = WireMessage::Manifest { request_id: "r2".into(), manifest_json: "x".repeat(MAX_CONTROL_FRAME + 1) };
        assert!(msg.validate().is_err());
    }

    #[test]
    fn rejects_oversized_binary_piece_header() {
        let msg = WireMessage::PieceHeader { request_id: "r3".into(), artifact_hash: "cd".repeat(32), index: 0, length: 4 * 1024 * 1024 + 1, piece_hash: "ef".repeat(32) };
        assert!(msg.validate().is_err());
    }
}
