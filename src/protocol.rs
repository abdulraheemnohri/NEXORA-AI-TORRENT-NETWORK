//! NEXORA Message Envelope Protocol (NMEP) v1.
//! Application-level signed envelope for routing metadata and payload integrity.
//! Confidentiality is provided by the authenticated transport, not by this envelope.
use ed25519_dalek::{Signer,SigningKey,Signature,VerifyingKey,Verifier};
use serde::{Deserialize,Serialize};
use std::collections::{HashMap,HashSet};

pub const NMEP_PROTOCOL:&str="/nexora/nmep/1.0.0";
pub const MAX_ENVELOPE_BYTES:usize=256*1024;
pub const MAX_PAYLOAD_BYTES:usize=240*1024;
pub const MAX_TTL_SECONDS:u64=300;
pub const CLOCK_SKEW_SECONDS:u64=60;
pub const MAX_REPLAY_ENTRIES:usize=65_536;

#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
pub struct Envelope {
    pub protocol:String,
    pub network_id:String,
    pub sender_peer_id:String,
    pub sender_public_key_hex:String,
    pub message_id:String,
    pub correlation_id:Option<String>,
    pub sequence:u64,
    pub issued_unix:u64,
    pub expires_unix:u64,
    pub hop_limit:u8,
    pub message_type:String,
    pub payload:Vec<u8>,
    pub payload_hash:String,
    pub signature_hex:String,
}

impl Envelope {
    pub fn sign(
        key:&SigningKey,network_id:&str,message_id:&str,correlation_id:Option<String>,
        sequence:u64,issued_unix:u64,ttl_seconds:u64,hop_limit:u8,
        message_type:&str,payload:Vec<u8>,
    )->anyhow::Result<Self>{
        if ttl_seconds==0||ttl_seconds>MAX_TTL_SECONDS { anyhow::bail!("Envelope TTL is invalid"); }
        let expires_unix=issued_unix.checked_add(ttl_seconds).ok_or_else(||anyhow::anyhow!("Envelope expiry overflow"))?;
        let sender_public_key_hex=hex::encode(key.verifying_key().as_bytes());
        let sender_peer_id=blake3::hash(key.verifying_key().as_bytes()).to_hex().to_string();
        let payload_hash=blake3::hash(&payload).to_hex().to_string();
        let mut envelope=Self{
            protocol:NMEP_PROTOCOL.into(),network_id:network_id.into(),sender_peer_id,
            sender_public_key_hex,message_id:message_id.into(),correlation_id,sequence,
            issued_unix,expires_unix,hop_limit,message_type:message_type.into(),payload,
            payload_hash,signature_hex:"00".repeat(64),
        };
        envelope.validate_shape()?;
        envelope.signature_hex=hex::encode(key.sign(&envelope.transcript()).to_bytes());
        Ok(envelope)
    }

    pub fn verify(&self,expected_network:&str,now:u64)->anyhow::Result<()> {
        self.validate_shape()?;
        if self.network_id!=expected_network { anyhow::bail!("Envelope belongs to another network"); }
        if self.issued_unix>now.saturating_add(CLOCK_SKEW_SECONDS) { anyhow::bail!("Envelope issue time is in the future"); }
        if self.expires_unix<=now||self.expires_unix.saturating_sub(self.issued_unix)>MAX_TTL_SECONDS {
            anyhow::bail!("Envelope expired or TTL exceeds limit");
        }
        if blake3::hash(&self.payload).to_hex().as_str()!=self.payload_hash { anyhow::bail!("Envelope payload hash mismatch"); }
        let public=hex::decode(&self.sender_public_key_hex)?;
        let bytes:[u8;32]=public.as_slice().try_into().map_err(|_|anyhow::anyhow!("Invalid envelope public key"))?;
        let key=VerifyingKey::from_bytes(&bytes)?;
        if blake3::hash(&public).to_hex().as_str()!=self.sender_peer_id { anyhow::bail!("Envelope peer ID mismatch"); }
        let signature=Signature::from_slice(&hex::decode(&self.signature_hex)?)?;
        key.verify(&self.transcript(),&signature)?;
        Ok(())
    }

    pub fn encode(&self)->anyhow::Result<Vec<u8>> {
        self.validate_shape()?;
        let bytes=serde_json::to_vec(self)?;
        if bytes.len()>MAX_ENVELOPE_BYTES { anyhow::bail!("Encoded envelope exceeds limit"); }
        Ok(bytes)
    }

    pub fn decode(bytes:&[u8])->anyhow::Result<Self> {
        if bytes.is_empty()||bytes.len()>MAX_ENVELOPE_BYTES { anyhow::bail!("Envelope frame length is invalid"); }
        let value:Self=serde_json::from_slice(bytes)?;
        value.validate_shape()?;
        Ok(value)
    }

    pub fn decrement_hop(&mut self)->anyhow::Result<()> {
        self.hop_limit=self.hop_limit.checked_sub(1).ok_or_else(||anyhow::anyhow!("Envelope hop limit exhausted"))?;
        Ok(())
    }

    fn validate_shape(&self)->anyhow::Result<()> {
        if self.protocol!=NMEP_PROTOCOL { anyhow::bail!("Unsupported NMEP protocol version"); }
        if !valid_token(&self.network_id,64)||!valid_token(&self.message_id,96)
            ||self.correlation_id.as_ref().is_some_and(|v|!valid_token(v,96))
            ||!valid_token(&self.message_type,64) {
            anyhow::bail!("Envelope identifier contains invalid characters or length");
        }
        if self.sender_peer_id.len()!=64||!lower_hex(&self.sender_peer_id)
            ||self.sender_public_key_hex.len()!=64||!lower_hex(&self.sender_public_key_hex) {
            anyhow::bail!("Envelope identity encoding is invalid");
        }
        if self.payload.len()>MAX_PAYLOAD_BYTES { anyhow::bail!("Envelope payload exceeds limit"); }
        if self.hop_limit>32 { anyhow::bail!("Envelope hop limit exceeds protocol maximum"); }
        if self.expires_unix<=self.issued_unix||self.expires_unix-self.issued_unix>MAX_TTL_SECONDS {
            anyhow::bail!("Envelope lifetime is invalid");
        }
        if self.payload_hash.len()!=64||!lower_hex(&self.payload_hash) { anyhow::bail!("Payload hash encoding is invalid"); }
        if self.signature_hex.len()!=128||!lower_hex(&self.signature_hex) { anyhow::bail!("Signature encoding is invalid"); }
        Ok(())
    }

    fn transcript(&self)->Vec<u8>{
        let mut out=Vec::with_capacity(256+self.payload.len());
        out.extend_from_slice(b"NEXORA-NMEP-SIGNED-ENVELOPE-v1\0");
        put(&mut out,self.protocol.as_bytes());
        put(&mut out,self.network_id.as_bytes());
        put(&mut out,self.sender_peer_id.as_bytes());
        put(&mut out,self.sender_public_key_hex.as_bytes());
        put(&mut out,self.message_id.as_bytes());
        match &self.correlation_id {Some(v)=>{out.push(1);put(&mut out,v.as_bytes());},None=>out.push(0)}
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.issued_unix.to_be_bytes());
        out.extend_from_slice(&self.expires_unix.to_be_bytes());
        out.push(self.hop_limit);
        put(&mut out,self.message_type.as_bytes());
        put(&mut out,self.payload_hash.as_bytes());
        out.extend_from_slice(&(self.payload.len() as u64).to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }
}

/// A 64-message sliding replay window. Bit zero represents the highest sequence
/// observed; older in-window sequences occupy progressively higher bits.
#[derive(Debug,Clone,Copy,Default)]
struct SequenceWindow {
    highest:u64,
    bitmap:u64,
    initialized:bool,
}
impl SequenceWindow {
    fn accept(&mut self,sequence:u64)->anyhow::Result<()> {
        if !self.initialized {
            self.highest=sequence;
            self.bitmap=1;
            self.initialized=true;
            return Ok(());
        }
        if sequence>self.highest {
            let shift=sequence-self.highest;
            self.bitmap=if shift>=64 {1} else {(self.bitmap<<shift)|1};
            self.highest=sequence;
            return Ok(());
        }
        let distance=self.highest-sequence;
        if distance>=64 { anyhow::bail!("Envelope sequence is outside replay window"); }
        let mask=1u64<<distance;
        if self.bitmap&mask!=0 { anyhow::bail!("Envelope sequence replay"); }
        self.bitmap|=mask;
        Ok(())
    }
}

#[derive(Default)]
pub struct ReplayGuard {
    seen:HashSet<(String,String)>,
    order:Vec<(String,String)>,
    windows:HashMap<String,SequenceWindow>,
}
impl ReplayGuard {
    /// Accepts authenticated, signature-verified envelopes. Callers must authorize
    /// the peer at the transport/session layer before sharing a guard across sessions.
    pub fn accept(&mut self,envelope:&Envelope)->anyhow::Result<()> {
        let key=(envelope.sender_peer_id.clone(),envelope.message_id.clone());
        if self.seen.contains(&key) { anyhow::bail!("Duplicate envelope message ID"); }
        if self.seen.len()>=MAX_REPLAY_ENTRIES {
            let remove=self.order.len().min(MAX_REPLAY_ENTRIES/4);
            for old in self.order.drain(..remove) {self.seen.remove(&old);}
        }
        if self.seen.len()>=MAX_REPLAY_ENTRIES { anyhow::bail!("Replay guard capacity reached"); }
        if !self.windows.contains_key(&envelope.sender_peer_id) && self.windows.len()>=MAX_REPLAY_ENTRIES {
            anyhow::bail!("Replay guard peer capacity reached");
        }
        let window=self.windows.entry(envelope.sender_peer_id.clone()).or_default();
        window.accept(envelope.sequence)?;
        self.seen.insert(key.clone());
        self.order.push(key);
        Ok(())
    }
}

fn put(out:&mut Vec<u8>,value:&[u8]){
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}
fn valid_token(value:&str,max:usize)->bool {
    !value.is_empty()&&value.len()<=max&&value.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,45|95|46|58))
}
fn lower_hex(value:&str)->bool {
    value.bytes().all(|b|b.is_ascii_digit()||(b>=b'a'&&b<=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn signed_envelope_round_trip_and_replay_guard(){
        let key=SigningKey::generate(&mut OsRng);
        let now=1_800_000_000;
        let envelope=Envelope::sign(&key,"mainnet","message-1",None,1,now,120,8,"dht.find_node",b"target".to_vec()).unwrap();
        envelope.verify("mainnet",now).unwrap();
        let decoded=Envelope::decode(&envelope.encode().unwrap()).unwrap();
        assert_eq!(decoded,envelope);
        let mut guard=ReplayGuard::default();
        guard.accept(&decoded).unwrap();
        assert!(guard.accept(&decoded).is_err());
    }

 
    #[test]
    fn replay_window_allows_bounded_reordering_and_rejects_replays() {
        let key=SigningKey::generate(&mut OsRng);
        let now=1_800_000_000;
        let make=|sequence,message_id:&str| Envelope::sign(
            &key,"mainnet",message_id,None,sequence,now,120,8,"dht.message",vec![]
        ).unwrap();
        let mut guard=ReplayGuard::default();
        let seq10=make(10,"m10");
        let seq8=make(8,"m8");
        let seq9=make(9,"m9");
        guard.accept(&seq10).unwrap();
        guard.accept(&seq8).unwrap();
        guard.accept(&seq9).unwrap();
        assert!(guard.accept(&seq8).is_err());
        assert!(guard.accept(&make(10,"different-id-same-seq")).is_err());
        guard.accept(&make(75,"m75")).unwrap();
        assert!(guard.accept(&make(10,"outside-window")).is_err());
        assert!(guard.accept(&make(1,"too-old")).is_err());
    }

    #[test]
    fn rejects_wrong_network_tampering_and_hop_exhaustion(){
        let key=SigningKey::generate(&mut OsRng);
        let now=1_800_000_000;
        let mut envelope=Envelope::sign(&key,"mainnet","message-2",None,1,now,120,1,"artifact.get",vec![1,2,3]).unwrap();
        assert!(envelope.verify("testnet",now).is_err());
        envelope.payload[0]=9;
        assert!(envelope.verify("mainnet",now).is_err());
        envelope.hop_limit=0;
        assert!(envelope.decrement_hop().is_err());
    }

    #[test]
    fn rejects_expired_and_oversized_payload(){
        let key=SigningKey::generate(&mut OsRng);
        let now=1_800_000_000;
        let envelope=Envelope::sign(&key,"mainnet","message-3",None,1,now,10,2,"ping",vec![]).unwrap();
        assert!(envelope.verify("mainnet",now+10).is_err());
        assert!(Envelope::sign(&key,"mainnet","message-4",None,2,now,10,2,"ping",vec![0;MAX_PAYLOAD_BYTES+1]).is_err());
    }
}
