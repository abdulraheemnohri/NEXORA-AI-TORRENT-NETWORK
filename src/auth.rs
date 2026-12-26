//! Bind a Noise XX static key to a NEXORA Ed25519 identity and local trust policy.
use crate::{identity, trust::{PeerTrustStore,TrustDecision}};
use ed25519_dalek::SigningKey;
use serde::{Deserialize,Serialize};

pub const IDENTITY_BINDING_DOMAIN:&str="NEXORA-NOISE-IDENTITY-BINDING-v1";
pub const IDENTITY_BINDING_PROTOCOL:&str="/nexora/identity-binding/1.0.0";

#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
pub struct IdentityBinding {
    pub protocol:String,
    pub noise_static_key_hex:String,
    pub ed25519_public_key_hex:String,
    pub peer_id:String,
    pub handshake_hash_hex:String,
    pub signature_hex:String,
}

/// A peer accepted only after signature, key mapping, session binding and local trust checks.
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct AuthenticatedPeer {
    peer_id:String,
    ed25519_public_key_hex:String,
    noise_static_key:[u8;32],
}
impl AuthenticatedPeer {
    pub fn peer_id(&self)->&str { &self.peer_id }
    pub fn ed25519_public_key_hex(&self)->&str { &self.ed25519_public_key_hex }
    pub fn noise_static_key(&self)->&[u8;32] { &self.noise_static_key }
}

impl IdentityBinding {
    /// Sign a binding for this exact Noise session. Exchange this object inside Noise encryption.
    pub fn create(signing_key:&SigningKey,noise_static_key:&[u8],handshake_hash:&[u8;32])->anyhow::Result<Self> {
        let noise:[u8;32]=noise_static_key.try_into().map_err(|_|anyhow::anyhow!("Noise static key must be 32 bytes"))?;
        let public=hex::encode(signing_key.verifying_key().as_bytes());
        let peer_id=blake3::hash(signing_key.verifying_key().as_bytes()).to_hex().to_string();
        let noise_hex=hex::encode(noise);
        let hash_hex=hex::encode(handshake_hash);
        let payload=transcript(&noise_hex,&public,&peer_id,&hash_hex);
        Ok(Self {
            protocol:IDENTITY_BINDING_PROTOCOL.into(),
            noise_static_key_hex:noise_hex,
            ed25519_public_key_hex:public,
            peer_id,
            handshake_hash_hex:hash_hex,
            signature_hex:identity::sign(signing_key,&payload),
        })
    }

    /// Verify the remote binding against the Noise-authenticated static key and this session hash,
    /// then enforce the persistent local allow-list. Remote identity fields are never trusted alone.
    pub fn verify_and_authorize(&self,expected_noise_static:&[u8],expected_handshake_hash:&[u8;32],trust:&PeerTrustStore)->anyhow::Result<AuthenticatedPeer> {
        if self.protocol!=IDENTITY_BINDING_PROTOCOL { anyhow::bail!("Unsupported identity binding protocol"); }
        let noise:[u8;32]=expected_noise_static.try_into().map_err(|_|anyhow::anyhow!("Expected Noise static key must be 32 bytes"))?;
        if self.noise_static_key_hex!=hex::encode(noise) { anyhow::bail!("Identity binding Noise key does not match handshake"); }
        if self.handshake_hash_hex!=hex::encode(expected_handshake_hash) { anyhow::bail!("Identity binding belongs to another Noise session"); }
        if self.ed25519_public_key_hex.len()!=64 || self.peer_id.len()!=64 { anyhow::bail!("Invalid application identity encoding"); }
        let public=hex::decode(&self.ed25519_public_key_hex)?;
        let peer_id=blake3::hash(&public).to_hex().to_string();
        if peer_id!=self.peer_id { anyhow::bail!("Peer ID does not match Ed25519 public key"); }
        let payload=transcript(&self.noise_static_key_hex,&self.ed25519_public_key_hex,&self.peer_id,&self.handshake_hash_hex);
        identity::verify(&self.ed25519_public_key_hex,&payload,&self.signature_hex)?;
        match trust.decision(&self.peer_id,&self.ed25519_public_key_hex)? {
            TrustDecision::Allowed=>Ok(AuthenticatedPeer {
                peer_id:self.peer_id.clone(),
                ed25519_public_key_hex:self.ed25519_public_key_hex.clone(),
                noise_static_key:noise,
            }),
            TrustDecision::Unknown=>anyhow::bail!("Peer requires explicit local approval"),
            TrustDecision::Blocked=>anyhow::bail!("Peer is blocked by local trust policy"),
            TrustDecision::Revoked=>anyhow::bail!("Peer identity has been revoked"),
        }
    }
}

fn transcript(noise:&str,public:&str,peer_id:&str,handshake_hash:&str)->Vec<u8> {
    format!("{IDENTITY_BINDING_DOMAIN}\0{IDENTITY_BINDING_PROTOCOL}\0{noise}\0{public}\0{peer_id}\0{handshake_hash}").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::noise_transport::generate_static_keypair;
    use rand::rngs::OsRng;

    #[test]
    fn binding_requires_matching_session_and_explicit_trust() {
        let signing=SigningKey::generate(&mut OsRng);
        let noise=generate_static_keypair().unwrap();
        let hash=[9u8;32];
        let binding=IdentityBinding::create(&signing,&noise.public,&hash).unwrap();
        let dir=tempfile::tempdir().unwrap();
        let mut trust=PeerTrustStore::open(dir.path().join("trust.json")).unwrap();
        assert!(binding.verify_and_authorize(&noise.public,&hash,&trust).is_err());
        assert!(binding.verify_and_authorize(&noise.public,&[8u8;32],&trust).is_err());
        trust.set(&hex::encode(signing.verifying_key().as_bytes()),crate::trust::TrustState::Allowed,None).unwrap();
        let peer=binding.verify_and_authorize(&noise.public,&hash,&trust).unwrap();
        assert_eq!(peer.peer_id(),blake3::hash(signing.verifying_key().as_bytes()).to_hex().as_str());
    }

    #[test]
    fn rejects_modified_noise_key_and_signature() {
        let signing=SigningKey::generate(&mut OsRng);
        let noise=generate_static_keypair().unwrap();
        let binding=IdentityBinding::create(&signing,&noise.public,&[1u8;32]).unwrap();
        let dir=tempfile::tempdir().unwrap();
        let trust=PeerTrustStore::open(dir.path().join("trust.json")).unwrap();
        let mut changed=binding.clone();
        changed.signature_hex="00".repeat(64);
        assert!(changed.verify_and_authorize(&noise.public,&[1u8;32],&trust).is_err());
        assert!(binding.verify_and_authorize(&[0u8;32],&[1u8;32],&trust).is_err());
    }
}
