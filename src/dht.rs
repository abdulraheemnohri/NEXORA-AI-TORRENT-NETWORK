//! Bounded DHT message contract and authenticated peer-record service.
use crate::{auth::AuthenticatedPeer,discovery::{PeerRecord,RoutingTable}};
use serde::{Deserialize,Serialize};
use ed25519_dalek::SigningKey;
use crate::protocol::{Envelope,ReplayGuard};

pub const DHT_PROTOCOL:&str="/nexora/dht/1.0.0";
pub const MAX_DHT_FRAME_BYTES:usize=256*1024;
pub const MAX_DHT_RECORDS:usize=20;

#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(tag="type",rename_all="snake_case")]
pub enum DhtMessage {
    Ping{request_id:String},
    Pong{request_id:String},
    FindNode{request_id:String,target_peer_id:String},
    Nodes{request_id:String,records:Vec<PeerRecord>},
    Announce{request_id:String,record:PeerRecord},
    AnnounceAck{request_id:String,accepted:bool},
    Error{request_id:String,reason:String},
}

impl DhtMessage {
    pub fn validate(&self)->anyhow::Result<()> {
        let id=match self {
            Self::Ping{request_id}|Self::Pong{request_id}|Self::FindNode{request_id,..}
            |Self::Nodes{request_id,..}|Self::Announce{request_id,..}
            |Self::AnnounceAck{request_id,..}|Self::Error{request_id,..}=>request_id,
        };
        if id.is_empty()||id.len()>64||!id.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_') {
            anyhow::bail!("Invalid DHT request ID");
        }
        match self {
            Self::FindNode{target_peer_id,..}=>{
                if !valid_peer_id(target_peer_id) { anyhow::bail!("Invalid DHT target peer ID"); }
            }
            Self::Nodes{records,..}=>{
                if records.len()>MAX_DHT_RECORDS { anyhow::bail!("Too many peer records in DHT response"); }
                let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
                for record in records { record.verify(now)?; }
            }
            Self::Announce{record,..}=>{
                let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
                record.verify(now)?;
            }
            Self::Error{reason,..}=>{
                if reason.len()>256 { anyhow::bail!("DHT error text exceeds limit"); }
            }
            _=>{}
        }
        let encoded=serde_json::to_vec(self)?;
        if encoded.len()>MAX_DHT_FRAME_BYTES { anyhow::bail!("DHT frame exceeds size limit"); }
        Ok(())
    }
}

pub struct DhtService { routing:RoutingTable }
impl DhtService {
    pub fn new(local_peer_id:String)->anyhow::Result<Self> {
        Ok(Self{routing:RoutingTable::new(local_peer_id)?})
    }

    pub fn handle(&mut self,authenticated:&AuthenticatedPeer,message:DhtMessage)->DhtMessage {
        let request_id=request_id(&message).to_owned();
        if message.validate().is_err() {
            return DhtMessage::Error{request_id,reason:"Invalid DHT request".into()};
        }
        match message {
            DhtMessage::Ping{request_id}=>DhtMessage::Pong{request_id},
            DhtMessage::FindNode{request_id,target_peer_id}=>{
                match self.routing.closest(&target_peer_id,MAX_DHT_RECORDS) {
                    Ok(records)=>DhtMessage::Nodes{request_id,records},
                    Err(_)=>DhtMessage::Error{request_id,reason:"Routing lookup failed".into()},
                }
            }
            DhtMessage::Announce{request_id,record}=>{
                if record.peer_id!=authenticated.peer_id()
                    || record.public_key_hex!=authenticated.ed25519_public_key_hex() {
                    return DhtMessage::Error{request_id,reason:"Announcement identity differs from authenticated peer".into()};
                }
                match self.routing.insert(record) {
                    Ok(())=>DhtMessage::AnnounceAck{request_id,accepted:true},
                    Err(_)=>DhtMessage::AnnounceAck{request_id,accepted:false},
                }
            }
            _=>DhtMessage::Error{request_id,reason:"Message is not a DHT request".into()},
        }
    }

    pub fn closest(&mut self,target:&str,count:usize)->anyhow::Result<Vec<PeerRecord>> {
        self.routing.closest(target,count.min(MAX_DHT_RECORDS))
    }
}


/// Encode a DHT message inside a signed NMEP envelope.
pub fn encode_enveloped(
    message:&DhtMessage,key:&SigningKey,network_id:&str,message_id:&str,
    sequence:u64,now:u64,ttl_seconds:u64,hop_limit:u8,
)->anyhow::Result<Vec<u8>> {
    let payload=encode(message)?;
    let envelope=Envelope::sign(key,network_id,message_id,None,sequence,now,ttl_seconds,
        hop_limit,"dht.message",payload)?;
    envelope.encode()
}

/// Verify network scope, signature, expiry and replay state before decoding DHT content.
pub fn decode_enveloped(
    bytes:&[u8],expected_network:&str,now:u64,replay:&mut ReplayGuard,
)->anyhow::Result<(Envelope,DhtMessage)> {
    let envelope=Envelope::decode(bytes)?;
    envelope.verify(expected_network,now)?;
    if envelope.message_type!="dht.message" { anyhow::bail!("Unexpected NMEP message type for DHT"); }
    replay.accept(&envelope)?;
    let message=decode(&envelope.payload)?;
    Ok((envelope,message))
}

pub fn encode(message:&DhtMessage)->anyhow::Result<Vec<u8>> {
    message.validate()?;
    Ok(serde_json::to_vec(message)?)
}
pub fn decode(bytes:&[u8])->anyhow::Result<DhtMessage> {
    if bytes.is_empty()||bytes.len()>MAX_DHT_FRAME_BYTES { anyhow::bail!("DHT frame length is invalid"); }
    let message:DhtMessage=serde_json::from_slice(bytes)?;
    message.validate()?;
    Ok(message)
}
fn request_id(message:&DhtMessage)->&str {
    match message {
        DhtMessage::Ping{request_id}|DhtMessage::Pong{request_id}
        |DhtMessage::FindNode{request_id,..}|DhtMessage::Nodes{request_id,..}
        |DhtMessage::Announce{request_id,..}|DhtMessage::AnnounceAck{request_id,..}
        |DhtMessage::Error{request_id,..}=>request_id,
    }
}
fn valid_peer_id(value:&str)->bool {
    value.len()==64&&value.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dht_ping_round_trip() {
        let message=DhtMessage::Ping{request_id:"ping-1".into()};
        assert_eq!(decode(&encode(&message).unwrap()).unwrap(),message);
    }

    #[test]
    fn dht_message_requires_valid_signed_nmep_envelope() {
        use rand::rngs::OsRng;
        use ed25519_dalek::SigningKey;
        let key=SigningKey::generate(&mut OsRng);
        let now=1_800_000_000;
        let message=DhtMessage::Ping{request_id:"ping-envelope".into()};
        let bytes=encode_enveloped(&message,&key,"mainnet","dht-msg-1",1,now,120,4).unwrap();
        let mut replay=ReplayGuard::default();
        let (envelope,decoded)=decode_enveloped(&bytes,"mainnet",now,&mut replay).unwrap();
        assert_eq!(envelope.sender_peer_id,blake3::hash(key.verifying_key().as_bytes()).to_hex().to_string());
        assert_eq!(decoded,message);
        assert!(decode_enveloped(&bytes,"mainnet",now,&mut replay).is_err());
        assert!(decode_enveloped(&bytes,"testnet",now,&mut ReplayGuard::default()).is_err());
    }

    #[test]
    fn rejects_invalid_target_and_large_node_list() {
        assert!(encode(&DhtMessage::FindNode{request_id:"f1".into(),target_peer_id:"bad".into()}).is_err());
        let message=DhtMessage::Nodes{request_id:"n1".into(),records:Vec::new()};
        assert!(encode(&message).is_ok());
    }
}
