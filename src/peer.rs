//! Bounded, authenticated peer handshake primitives for the NEXORA wire layer.
//! These functions deliberately do not open sockets; transports must call them
//! after establishing an encrypted channel (for example, Noise/TLS).
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

pub const PEER_PROTOCOL: &str = "/nexora/peer/1.0.0";
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
pub const NONCE_BYTES: usize = 32;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerHello {
    pub protocol: String,
    pub public_key: String,
    pub peer_id: String,
    pub nonce: String,
    pub signature: String,
}

impl PeerHello {
    /// Create a signed hello bound to the caller-provided fresh 32-byte nonce.
    pub fn create(key: &SigningKey, nonce: [u8; NONCE_BYTES]) -> Self {
        let public_key = hex::encode(key.verifying_key().as_bytes());
        let peer_id = blake3::hash(key.verifying_key().as_bytes()).to_hex().to_string();
        let nonce = hex::encode(nonce);
        let transcript = transcript(&public_key, &peer_id, &nonce);
        let signature = hex::encode(ed25519_dalek::Signer::sign(key, &transcript).to_bytes());
        Self { protocol: PEER_PROTOCOL.into(), public_key, peer_id, nonce, signature }
    }

    /// Verify key-to-peer-id binding, nonce freshness, protocol and signature.
    pub fn verify(&self, expected_nonce: &[u8; NONCE_BYTES]) -> anyhow::Result<()> {
        if self.protocol != PEER_PROTOCOL { anyhow::bail!("Unsupported peer protocol"); }
        let key_bytes = hex::decode(&self.public_key)?;
        let key_array: [u8; 32] = key_bytes.as_slice().try_into()
            .map_err(|_| anyhow::anyhow!("Invalid Ed25519 public key length"))?;
        let key = VerifyingKey::from_bytes(&key_array)?;
        let expected_peer_id = blake3::hash(key.as_bytes()).to_hex().to_string();
        if self.peer_id != expected_peer_id { anyhow::bail!("Peer ID does not match public key"); }
        let nonce = hex::decode(&self.nonce)?;
        if nonce.as_slice() != expected_nonce { anyhow::bail!("Peer nonce mismatch"); }
        let signature = ed25519_dalek::Signature::from_slice(&hex::decode(&self.signature)?)?;
        let message = transcript(&self.public_key, &self.peer_id, &self.nonce);
        ed25519_dalek::Verifier::verify(&key, &message, &signature)?;
        Ok(())
    }
}

fn transcript(public_key: &str, peer_id: &str, nonce: &str) -> Vec<u8> {
    format!("NEXORA-PEER-HELLO\\0{}\\0{}\\0{}\\0{}", PEER_PROTOCOL, public_key, peer_id, nonce).into_bytes()
}

/// Read a four-byte big-endian length-prefixed JSON frame with a hard size cap.
pub fn read_frame<R: Read, T: for<'de> Deserialize<'de>>(reader: &mut R) -> anyhow::Result<T> {
    let mut prefix = [0u8; 4];
    reader.read_exact(&mut prefix)?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length == 0 || length > MAX_FRAME_BYTES { anyhow::bail!("Peer frame length is invalid or exceeds 1 MiB"); }
    let mut payload = vec![0u8; length];
    reader.read_exact(&mut payload)?;
    Ok(serde_json::from_slice(&payload)?)
}

/// Write a JSON frame, refusing oversized payloads before sending any bytes.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, value: &T) -> anyhow::Result<()> {
    let payload = serde_json::to_vec(value)?;
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES { anyhow::bail!("Peer frame exceeds 1 MiB"); }
    writer.write_all(&(payload.len() as u32).to_be_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn hello_authenticates_key_and_nonce() {
        let key = SigningKey::generate(&mut OsRng);
        let nonce = [7u8; NONCE_BYTES];
        let hello = PeerHello::create(&key, nonce);
        assert!(hello.verify(&nonce).is_ok());
        assert!(hello.verify(&[8u8; NONCE_BYTES]).is_err());
    }

    #[test]
    fn rejects_peer_id_tampering() {
        let key = SigningKey::generate(&mut OsRng);
        let mut hello = PeerHello::create(&key, [3u8; NONCE_BYTES]);
        hello.peer_id = "00".repeat(32);
        assert!(hello.verify(&[3u8; NONCE_BYTES]).is_err());
    }

    #[test]
    fn bounded_frame_round_trip() {
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &vec![1u8, 2, 3]).unwrap();
        let decoded: Vec<u8> = read_frame(&mut bytes.as_slice()).unwrap();
        assert_eq!(decoded, vec![1, 2, 3]);
    }

    #[test]
    fn rejects_oversized_frame_before_allocating_payload() {
        let prefix = ((MAX_FRAME_BYTES + 1) as u32).to_be_bytes();
        assert!(read_frame::<_, serde_json::Value>(&mut prefix.as_slice()).is_err());
    }
}
