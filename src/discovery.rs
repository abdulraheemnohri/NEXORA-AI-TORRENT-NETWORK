//! Signed peer advertisements and a bounded XOR-distance routing table.
//! This is the local discovery data layer; it does not open sockets or implement a DHT overlay.
use ed25519_dalek::{Signer,SigningKey,Signature,VerifyingKey,Verifier};
use serde::{Deserialize,Serialize};
use std::{collections::BTreeMap,net::SocketAddr,time::{SystemTime,UNIX_EPOCH}};

pub const DISCOVERY_PROTOCOL:&str="/nexora/discovery/1.0.0";
pub const MAX_PEER_ADDRESSES:usize=8;
pub const MAX_PEER_RECORDS:usize=1024;
pub const MAX_RECORD_TTL_SECONDS:u64=24*60*60;
pub const MAX_BUCKET_SIZE:usize=20;
pub const MAX_PEERS_PER_PREFIX:usize=2;

#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
pub struct PeerRecord {
    pub protocol:String,
    pub peer_id:String,
    pub public_key_hex:String,
    pub addresses:Vec<String>,
    pub sequence:u64,
    pub expires_unix:u64,
    pub signature_hex:String,
}

impl PeerRecord {
    pub fn create(key:&SigningKey,addresses:Vec<SocketAddr>,sequence:u64,ttl_seconds:u64)->anyhow::Result<Self> {
        if addresses.is_empty()||addresses.len()>MAX_PEER_ADDRESSES { anyhow::bail!("Peer address count is invalid"); }
        if ttl_seconds==0||ttl_seconds>MAX_RECORD_TTL_SECONDS { anyhow::bail!("Peer record TTL is invalid"); }
        let now=now_unix()?;
        let expires_unix=now.checked_add(ttl_seconds).ok_or_else(||anyhow::anyhow!("Peer record expiry overflow"))?;
        let public_key_hex=hex::encode(key.verifying_key().as_bytes());
        let peer_id=blake3::hash(key.verifying_key().as_bytes()).to_hex().to_string();
        let addresses=addresses.into_iter().map(|a|a.to_string()).collect::<Vec<_>>();
        validate_addresses(&addresses)?;
        let bytes=record_transcript(&peer_id,&public_key_hex,&addresses,sequence,expires_unix);
        Ok(Self{protocol:DISCOVERY_PROTOCOL.into(),peer_id,public_key_hex,addresses,sequence,expires_unix,signature_hex:hex::encode(key.sign(&bytes).to_bytes())})
    }

    pub fn verify(&self,now:u64)->anyhow::Result<()> {
        if self.protocol!=DISCOVERY_PROTOCOL { anyhow::bail!("Unsupported peer discovery protocol"); }
        if self.peer_id.len()!=64||self.public_key_hex.len()!=64 { anyhow::bail!("Invalid peer identity encoding"); }
        let public=hex::decode(&self.public_key_hex)?;
        let key_bytes:[u8;32]=public.as_slice().try_into().map_err(|_|anyhow::anyhow!("Invalid Ed25519 public key"))?;
        let key=VerifyingKey::from_bytes(&key_bytes)?;
        if blake3::hash(&public).to_hex().as_str()!=self.peer_id { anyhow::bail!("Peer ID does not match public key"); }
        if self.addresses.is_empty()||self.addresses.len()>MAX_PEER_ADDRESSES { anyhow::bail!("Peer address count is invalid"); }
        validate_addresses(&self.addresses)?;
        if self.expires_unix<=now||self.expires_unix.saturating_sub(now)>MAX_RECORD_TTL_SECONDS { anyhow::bail!("Peer record expired or TTL exceeds limit"); }
        let payload=record_transcript(&self.peer_id,&self.public_key_hex,&self.addresses,self.sequence,self.expires_unix);
        let signature=Signature::from_slice(&hex::decode(&self.signature_hex)?)?;
        key.verify(&payload,&signature)?;
        Ok(())
    }
}

#[derive(Debug,Clone)]
pub struct RoutingTable {
    local_peer_id:String,
    records:BTreeMap<String,PeerRecord>,
    max_records:usize,
}
impl RoutingTable {
    pub fn new(local_peer_id:String)->anyhow::Result<Self> {
        if !valid_peer_id(&local_peer_id) { anyhow::bail!("Invalid local peer ID"); }
        Ok(Self{local_peer_id,records:BTreeMap::new(),max_records:MAX_PEER_RECORDS})
    }

    pub fn insert(&mut self,record:PeerRecord)->anyhow::Result<()> {
        record.verify(now_unix()?)?;
        if record.peer_id==self.local_peer_id { anyhow::bail!("Cannot add local node to its own routing table"); }
        if let Some(old)=self.records.get(&record.peer_id) {
            if record.sequence<=old.sequence { anyhow::bail!("Peer record sequence must increase"); }
        } else {
            self.prune_expired()?;
            if self.records.len()>=self.max_records { anyhow::bail!("Routing table capacity reached"); }
            let candidate_prefixes=address_prefixes(&record);
            for prefix in candidate_prefixes {
                let peers_in_prefix=self.records.values()
                    .filter(|existing|address_prefixes(existing).contains(&prefix))
                    .count();
                if peers_in_prefix>=MAX_PEERS_PER_PREFIX {
                    anyhow::bail!("Routing table subnet-diversity limit reached");
                }
            }
        }
        self.records.insert(record.peer_id.clone(),record);
        Ok(())
    }

    pub fn get(&mut self,peer_id:&str)->anyhow::Result<Option<&PeerRecord>> {
        self.prune_expired()?;
        Ok(self.records.get(peer_id))
    }

    pub fn closest(&mut self,target:&str,count:usize)->anyhow::Result<Vec<PeerRecord>> {
        if !valid_peer_id(target) { anyhow::bail!("Invalid target peer ID"); }
        self.prune_expired()?;
        let mut records=self.records.values().cloned().collect::<Vec<_>>();
        records.sort_by(|a,b|xor_distance_cmp(&a.peer_id,&b.peer_id,target));
        records.truncate(count.min(MAX_BUCKET_SIZE));
        Ok(records)
    }

    pub fn len(&mut self)->anyhow::Result<usize> { self.prune_expired()?; Ok(self.records.len()) }
    pub fn is_empty(&mut self)->anyhow::Result<bool> { self.prune_expired()?; Ok(self.records.is_empty()) }

    fn prune_expired(&mut self)->anyhow::Result<()> {
        let now=now_unix()?;
        self.records.retain(|_,r|r.expires_unix>now);
        Ok(())
    }
}

fn address_prefixes(record:&PeerRecord)->std::collections::BTreeSet<String> {
    record.addresses.iter().filter_map(|value| {
        let address:SocketAddr=value.parse().ok()?;
        Some(match address.ip() {
            std::net::IpAddr::V4(ip)=>format!("v4:{}/24",u32::from(ip)>>8),
            std::net::IpAddr::V6(ip)=>format!("v6:{}/48",u128::from(ip)>>80),
        })
    }).collect()
}
fn validate_addresses(addresses:&[String])->anyhow::Result<()> {
    for value in addresses {
        let address:SocketAddr=value.parse()?;
        if address.ip().is_unspecified()||address.ip().is_multicast() { anyhow::bail!("Unspecified or multicast peer addresses are not allowed"); }
        if value.len()>128 { anyhow::bail!("Peer address is too long"); }
    }
    Ok(())
}
fn valid_peer_id(value:&str)->bool { value.len()==64&&value.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()) }
fn record_transcript(id:&str,key:&str,addresses:&[String],sequence:u64,expires:u64)->Vec<u8> {
    format!("NEXORA-PEER-RECORD-v1\\0{DISCOVERY_PROTOCOL}\\0{id}\\0{key}\\0{}\\0{sequence}\\0{expires}",addresses.join(",")).into_bytes()
}
fn xor_distance_cmp(a:&str,b:&str,target:&str)->std::cmp::Ordering {
    let aa=hex::decode(a).unwrap_or_default();
    let bb=hex::decode(b).unwrap_or_default();
    let tt=hex::decode(target).unwrap_or_default();
    for i in 0..32 {
        let da=aa.get(i).copied().unwrap_or(0)^tt.get(i).copied().unwrap_or(0);
        let db=bb.get(i).copied().unwrap_or(0)^tt.get(i).copied().unwrap_or(0);
        match da.cmp(&db) { std::cmp::Ordering::Equal=>{}, other=>return other }
    }
    std::cmp::Ordering::Equal
}
fn now_unix()->anyhow::Result<u64> { Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs()) }

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;
    fn address()->SocketAddr { "127.0.0.1:4242".parse().unwrap() }

    #[test]
    fn signed_peer_record_round_trip_and_routing() {
        let local=SigningKey::generate(&mut OsRng);
        let remote=SigningKey::generate(&mut OsRng);
        let local_id=blake3::hash(local.verifying_key().as_bytes()).to_hex().to_string();
        let record=PeerRecord::create(&remote,vec![address()],1,300).unwrap();
        record.verify(now_unix().unwrap()).unwrap();
        let mut table=RoutingTable::new(local_id).unwrap();
        table.insert(record.clone()).unwrap();
        assert_eq!(table.len().unwrap(),1);
        assert_eq!(table.closest(&record.peer_id,1).unwrap()[0].peer_id,record.peer_id);
    }

    #[test]
    fn routing_table_limits_same_subnet_concentration() {
        let local=SigningKey::generate(&mut OsRng);
        let local_id=blake3::hash(local.verifying_key().as_bytes()).to_hex().to_string();
        let mut table=RoutingTable::new(local_id).unwrap();
        for port in 4000..4000+MAX_PEERS_PER_PREFIX {
            let key=SigningKey::generate(&mut OsRng);
            let addr:SocketAddr=format!("127.0.0.{}:{}",port-3999,port).parse().unwrap();
            table.insert(PeerRecord::create(&key,vec![addr],1,300).unwrap()).unwrap();
        }
        let third=SigningKey::generate(&mut OsRng);
        let addr:SocketAddr="127.0.0.99:4999".parse().unwrap();
        assert!(table.insert(PeerRecord::create(&third,vec![addr],1,300).unwrap()).is_err());
    }

    #[test]
    fn rejects_record_tampering_and_expiry() {
        let key=SigningKey::generate(&mut OsRng);
        let mut record=PeerRecord::create(&key,vec![address()],1,300).unwrap();
        record.addresses[0]="0.0.0.0:1".into();
        assert!(record.verify(now_unix().unwrap()).is_err());
        let record=PeerRecord::create(&key,vec![address()],1,1).unwrap();
        assert!(record.verify(record.expires_unix).is_err());
    }

    #[test]
    fn rejects_sequence_replay() {
        let a=SigningKey::generate(&mut OsRng);
        let b=SigningKey::generate(&mut OsRng);
        let local=blake3::hash(a.verifying_key().as_bytes()).to_hex().to_string();
        let record=PeerRecord::create(&b,vec![address()],4,300).unwrap();
        let mut table=RoutingTable::new(local).unwrap();
        table.insert(record.clone()).unwrap();
        assert!(table.insert(record).is_err());
    }
}
