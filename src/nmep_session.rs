//! Authenticated NMEP application channel over an already-authorized Noise session.
//! Large application frames are fragmented into bounded signed envelopes.
use crate::{auth::AuthenticatedPeer,protocol::{Envelope,ReplayGuard,MAX_ENVELOPE_BYTES},tcp_transport::NoiseTcpSession};
use ed25519_dalek::SigningKey;
use std::time::{SystemTime,UNIX_EPOCH};

pub const DEFAULT_NETWORK_ID:&str="nexora-mainnet";
pub const MAX_APPLICATION_MESSAGE_BYTES:usize=1024*1024;
pub const FRAGMENT_DATA_BYTES:usize=12*1024;
const FRAGMENT_HEADER_BYTES:usize=12;
const CONTROL_TYPE:&str="aitorrent.control";
const PIECE_TYPE:&str="aitorrent.piece_chunk";

pub struct NmepChannel {
    session:NoiseTcpSession,
    local_key:SigningKey,
    remote_peer_id:String,
    remote_public_key_hex:String,
    network_id:String,
    send_sequence:u64,
    replay:ReplayGuard,
}

impl NmepChannel {
    pub fn new(session:NoiseTcpSession,local_key:SigningKey,remote:&AuthenticatedPeer,network_id:&str)->anyhow::Result<Self>{
        if network_id.is_empty()||network_id.len()>64 {anyhow::bail!("NMEP network ID is invalid");}
        Ok(Self{session,local_key,remote_peer_id:remote.peer_id().to_owned(),
            remote_public_key_hex:remote.ed25519_public_key_hex().to_owned(),
            network_id:network_id.to_owned(),send_sequence:0,replay:ReplayGuard::default()})
    }

    pub fn send_control(&mut self,bytes:&[u8])->anyhow::Result<()> { self.send_message(CONTROL_TYPE,bytes) }
    pub fn receive_control(&mut self)->anyhow::Result<Vec<u8>> { self.receive_message(CONTROL_TYPE) }
    pub fn send_piece_chunk(&mut self,bytes:&[u8])->anyhow::Result<()> { self.send_message(PIECE_TYPE,bytes) }
    pub fn receive_piece_chunk(&mut self)->anyhow::Result<Vec<u8>> { self.receive_message(PIECE_TYPE) }

    fn send_message(&mut self,message_type:&str,bytes:&[u8])->anyhow::Result<()> {
        if bytes.is_empty()||bytes.len()>MAX_APPLICATION_MESSAGE_BYTES {anyhow::bail!("NMEP application message size is invalid");}
        let count=bytes.len().div_ceil(FRAGMENT_DATA_BYTES);
        if count>u32::MAX as usize {anyhow::bail!("NMEP fragment count overflow");}
        let first_sequence=self.send_sequence.checked_add(1).ok_or_else(||anyhow::anyhow!("NMEP send sequence exhausted"))?;
        let group_id=format!("group-{}-{}",blake3::hash(self.local_key.verifying_key().as_bytes()).to_hex(),first_sequence);
        for (index,chunk) in bytes.chunks(FRAGMENT_DATA_BYTES).enumerate() {
            self.send_sequence=self.send_sequence.checked_add(1).ok_or_else(||anyhow::anyhow!("NMEP send sequence exhausted"))?;
            let mut payload=Vec::with_capacity(FRAGMENT_HEADER_BYTES+chunk.len());
            payload.extend_from_slice(&(index as u32).to_be_bytes());
            payload.extend_from_slice(&(count as u32).to_be_bytes());
            payload.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            payload.extend_from_slice(chunk);
            let now=unix_time()?;
            let message_id=format!("{}-{}",blake3::hash(self.local_key.verifying_key().as_bytes()).to_hex(),self.send_sequence);
            let envelope=Envelope::sign(&self.local_key,&self.network_id,&message_id,Some(group_id.clone()),
                self.send_sequence,now,crate::protocol::MAX_TTL_SECONDS.min(120),8,message_type,payload)?;
            let encoded=envelope.encode()?;
            if encoded.len()>MAX_ENVELOPE_BYTES {anyhow::bail!("NMEP encoded fragment exceeds envelope limit");}
            self.session.send(&encoded)?;
        }
        Ok(())
    }

    fn receive_message(&mut self,expected_type:&str)->anyhow::Result<Vec<u8>> {
        let first=self.receive_envelope(expected_type)?;
        let (count,total)=fragment_shape(&first)?;
        let group_id=first.correlation_id.clone().ok_or_else(||anyhow::anyhow!("NMEP fragment group ID is missing"))?;
        let mut output=Vec::with_capacity(total);
        append_fragment(&mut output,&first,0,count,total)?;
        for index in 1..count {
            let next=self.receive_envelope(expected_type)?;
            let (next_count,next_total)=fragment_shape(&next)?;
            if next_count!=count||next_total!=total||next.correlation_id.as_deref()!=Some(group_id.as_str()) {
                anyhow::bail!("NMEP fragment metadata or group ID changed mid-message");
            }
            append_fragment(&mut output,&next,index,count,total)?;
        }
        if output.len()!=total {anyhow::bail!("NMEP reassembled message length mismatch");}
        Ok(output)
    }

    fn receive_envelope(&mut self,expected_type:&str)->anyhow::Result<Envelope> {
        let frame=self.session.receive()?;
        let envelope=Envelope::decode(&frame)?;
        envelope.verify(&self.network_id,unix_time()?)?;
        if envelope.message_type!=expected_type {anyhow::bail!("Unexpected NMEP application message type");}
        if envelope.sender_peer_id!=self.remote_peer_id||envelope.sender_public_key_hex!=self.remote_public_key_hex {
            anyhow::bail!("NMEP sender does not match authenticated Noise peer");
        }
        self.replay.accept(&envelope)?;
        Ok(envelope)
    }

    pub fn shutdown(&self)->anyhow::Result<()> { self.session.shutdown() }
}

fn fragment_shape(envelope:&Envelope)->anyhow::Result<(usize,usize)> {
    if envelope.payload.len()<=FRAGMENT_HEADER_BYTES {anyhow::bail!("NMEP fragment is empty");}
    let count=u32::from_be_bytes(envelope.payload[4..8].try_into()?) as usize;
    let total=u32::from_be_bytes(envelope.payload[8..12].try_into()?) as usize;
    if count==0||total==0||total>MAX_APPLICATION_MESSAGE_BYTES
        ||count!=total.div_ceil(FRAGMENT_DATA_BYTES) {
        anyhow::bail!("NMEP fragment bounds are invalid");
    }
    Ok((count,total))
}

fn append_fragment(output:&mut Vec<u8>,envelope:&Envelope,index:usize,count:usize,total:usize)->anyhow::Result<()> {
    let actual_index=u32::from_be_bytes(envelope.payload[0..4].try_into()?) as usize;
    if actual_index!=index {anyhow::bail!("NMEP fragment order is invalid");}
    let expected_len=if index+1<count {FRAGMENT_DATA_BYTES} else {total-index*FRAGMENT_DATA_BYTES};
    let data=&envelope.payload[FRAGMENT_HEADER_BYTES..];
    let new_len=output.len().checked_add(data.len())
        .ok_or_else(||anyhow::anyhow!("NMEP reassembly length overflow"))?;
    if data.len()!=expected_len||new_len>total {
        anyhow::bail!("NMEP fragment length is invalid");
    }
    output.extend_from_slice(data);
    Ok(())
}

fn unix_time()->anyhow::Result<u64>{
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maximum_fragment_fits_one_noise_transport_frame() {
        use rand::rngs::OsRng;
        let key=SigningKey::generate(&mut OsRng);
        let mut payload=Vec::with_capacity(FRAGMENT_HEADER_BYTES+FRAGMENT_DATA_BYTES);
        payload.extend_from_slice(&0u32.to_be_bytes());
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&(FRAGMENT_DATA_BYTES as u32).to_be_bytes());
        payload.extend(std::iter::repeat_n(255u8,FRAGMENT_DATA_BYTES));
        let envelope=Envelope::sign(&key,DEFAULT_NETWORK_ID,"fragment-test",Some("group-test".into()),
            1,unix_time().unwrap(),60,8,CONTROL_TYPE,payload).unwrap();
        let encoded=envelope.encode().unwrap();
        assert!(encoded.len()<=crate::noise_transport::MAX_NOISE_PLAINTEXT_BYTES);
    }

    #[test]
    fn fragment_shape_and_order_are_strict() {
        let payload=[0u8;FRAGMENT_HEADER_BYTES+FRAGMENT_DATA_BYTES];
        let mut envelope=Envelope{
            protocol:crate::protocol::NMEP_PROTOCOL.into(),network_id:DEFAULT_NETWORK_ID.into(),
            sender_peer_id:"00".repeat(32),sender_public_key_hex:"00".repeat(32),
            message_id:"m1".into(),correlation_id:None,sequence:1,issued_unix:1,expires_unix:2,
            hop_limit:1,message_type:CONTROL_TYPE.into(),payload:payload.to_vec(),
            payload_hash:blake3::hash(&payload).to_hex().to_string(),signature_hex:"00".repeat(64)
        };
        envelope.payload[4..8].copy_from_slice(&2u32.to_be_bytes());
        envelope.payload[8..12].copy_from_slice(&((FRAGMENT_DATA_BYTES+1) as u32).to_be_bytes());
        let (count,total)=fragment_shape(&envelope).unwrap();
        assert_eq!(count,2);
        assert_eq!(total,FRAGMENT_DATA_BYTES+1);
        let mut out=Vec::new();
        assert!(append_fragment(&mut out,&envelope,1,count,total).is_err());
    }
}
