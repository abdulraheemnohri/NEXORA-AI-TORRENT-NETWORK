//! Outbound authenticated AI-Torrent exchange client.
use crate::{
    auth::{AuthenticatedPeer,IdentityBinding},
    noise_transport::NoiseTcpSession,
    nmep_session::{NmepChannel,DEFAULT_NETWORK_ID},
    session::receive_piece_chunks,
    transfer::{PiecePacket,TransferManifest},
    trust::PeerTrustStore,
    wire::{decode_control,encode_control,WireMessage},
};
use ed25519_dalek::SigningKey;
use std::{
    net::{SocketAddr,TcpStream},
    sync::atomic::{AtomicU64,Ordering},
    time::Duration,
};

static NEXT_REQUEST_ID:AtomicU64=AtomicU64::new(1);

pub struct ExchangeClient {
    session:NmepChannel,
    peer:AuthenticatedPeer,
}

impl ExchangeClient {
    pub fn connect(
        address:SocketAddr,
        local_noise_private:&[u8],
        local_noise_public:&[u8],
        local_signing_key:&SigningKey,
        trust:&PeerTrustStore,
        timeout:Duration,
    )->anyhow::Result<Self> {
        let stream=TcpStream::connect_timeout(&address,timeout)?;
        let mut session=NoiseTcpSession::connect(stream,local_noise_private,timeout)?;
        let binding=IdentityBinding::create(local_signing_key,local_noise_public,session.handshake_hash())?;
        session.send(&serde_json::to_vec(&binding)?)?;
        let remote_bytes=session.receive()?;
        if remote_bytes.len()>16*1024 { anyhow::bail!("Identity binding exceeds limit"); }
        let remote:IdentityBinding=serde_json::from_slice(&remote_bytes)?;
        let peer=remote.verify_and_authorize(session.remote_static_key(),session.handshake_hash(),trust)?;
        let channel=NmepChannel::new(session,local_signing_key.clone(),&peer,DEFAULT_NETWORK_ID)?;
        Ok(Self{session:channel,peer})
    }

    pub fn peer(&self)->&AuthenticatedPeer { &self.peer }

    pub fn ping(&mut self)->anyhow::Result<()> {
        let id=next_request_id();
        self.session.send_control(&encode_control(&WireMessage::Ping{request_id:id.clone()})?)?;
        match self.receive_control()? {
            WireMessage::Pong{request_id} if request_id==id=>Ok(()),
            other=>anyhow::bail!("Unexpected ping response: {other:?}"),
        }
    }

    pub fn get_manifest(&mut self,artifact_hash:&str)->anyhow::Result<TransferManifest> {
        let id=next_request_id();
        self.session.send_control(&encode_control(&WireMessage::GetManifest{
            request_id:id.clone(),artifact_hash:artifact_hash.into()
        })?)?;
        match self.receive_control()? {
            WireMessage::Manifest{request_id,manifest_json} if request_id==id=>{
                let manifest:TransferManifest=serde_json::from_str(&manifest_json)?;
                manifest.validate()?;
                if manifest.artifact_hash!=artifact_hash { anyhow::bail!("Remote manifest hash does not match requested artifact"); }
                Ok(manifest)
            }
            WireMessage::Error{request_id,code,message} if request_id==id=>{
                anyhow::bail!("Remote exchange error {code:?}: {message}");
            }
            other=>anyhow::bail!("Unexpected manifest response: {other:?}"),
        }
    }

    pub fn get_piece(&mut self,manifest:&TransferManifest,index:u64)->anyhow::Result<PiecePacket> {
        manifest.validate()?;
        let expected_length=manifest.expected_piece_len(index)?;
        let id=next_request_id();
        self.session.send_control(&encode_control(&WireMessage::GetPiece{
            request_id:id.clone(),artifact_hash:manifest.artifact_hash.clone(),index
        })?)?;
        let header=self.receive_control()?;
        match header {
            WireMessage::PieceHeader{request_id,artifact_hash,index:reply_index,length,piece_hash}=>{
                if request_id!=id || artifact_hash!=manifest.artifact_hash || reply_index!=index {
                    anyhow::bail!("Piece response does not match request");
                }
                if length as usize!=expected_length || piece_hash!=manifest.piece_hashes[index as usize] {
                    anyhow::bail!("Piece response header does not match manifest");
                }
                let data=receive_piece_chunks(&mut self.session,expected_length)?;
                let packet=PiecePacket{artifact_hash,index,data};
                manifest.verify_piece(&packet)?;
                Ok(packet)
            }
            WireMessage::Error{request_id,code,message} if request_id==id=>{
                anyhow::bail!("Remote exchange error {code:?}: {message}");
            }
            other=>anyhow::bail!("Unexpected piece response: {other:?}"),
        }
    }

    fn receive_control(&mut self)->anyhow::Result<WireMessage> {
        let frame=self.session.receive_control()?;
        decode_control(&frame)
    }
}

fn next_request_id()->String {
    format!("{}-{}",std::process::id(),NEXT_REQUEST_ID.fetch_add(1,Ordering::Relaxed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_ids_match_wire_constraints() {
        let id=next_request_id();
        assert!(!id.is_empty());
        assert!(id.len()<=crate::wire::MAX_REQUEST_ID);
        assert!(id.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_'));
    }
}
