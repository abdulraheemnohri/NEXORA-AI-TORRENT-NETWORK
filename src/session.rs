//! Authenticated Noise session to AI-Torrent exchange protocol bridge.
use crate::{
    auth::{AuthenticatedPeer,IdentityBinding},
    exchange::{ExchangeReply,ExchangeService},
    tcp_transport::NoiseTcpSession,
    nmep_session::{NmepChannel,DEFAULT_NETWORK_ID},
    transfer::PiecePacket,
    trust::PeerTrustStore,
    wire::{decode_control,encode_control,WireMessage},
};
use ed25519_dalek::SigningKey;

pub const PIECE_CHUNK_PREFIX_BYTES:usize=8;
pub const MAX_PIECE_CHUNK_BYTES:usize=crate::noise_transport::MAX_NOISE_PLAINTEXT_BYTES-PIECE_CHUNK_PREFIX_BYTES;

/// Exchange signed identity bindings in both directions, authorize the remote peer,
/// then serve requests until the peer closes or the connection fails.
pub fn serve_exchange_session(
    session:NoiseTcpSession,
    local_signing_key:&SigningKey,
    local_noise_public:&[u8],
    trust:&PeerTrustStore,
    exchange:&mut ExchangeService,
)->anyhow::Result<AuthenticatedPeer> {
    serve_exchange_session_with(session,local_signing_key,local_noise_public,trust,
        |peer,request| exchange.handle_trusted(trust,peer.peer_id(),peer.ed25519_public_key_hex(),request))
}

/// Variant that invokes the request handler once per message. This lets callers lock shared
/// exchange state only while handling a request, never while waiting on a network socket.
pub fn serve_exchange_session_with<F>(
    mut session:NoiseTcpSession,
    local_signing_key:&SigningKey,
    local_noise_public:&[u8],
    trust:&PeerTrustStore,
    mut handle:F,
)->anyhow::Result<AuthenticatedPeer>
where F:FnMut(&AuthenticatedPeer,WireMessage)->ExchangeReply {
    let local_binding=IdentityBinding::create(local_signing_key,local_noise_public,session.handshake_hash())?;
    let local_bytes=serde_json::to_vec(&local_binding)?;
    session.send(&local_bytes)?;
    let remote_bytes=session.receive()?;
    if remote_bytes.len()>16*1024 { anyhow::bail!("Identity binding exceeds limit"); }
    let remote_binding:IdentityBinding=serde_json::from_slice(&remote_bytes)?;
    let peer=remote_binding.verify_and_authorize(
        session.remote_static_key(),session.handshake_hash(),trust
    )?;

    let mut channel=NmepChannel::new(session,local_signing_key.clone(),&peer,DEFAULT_NETWORK_ID)?;
    loop {
        let frame=channel.receive_control()?;
        let request=match decode_control(&frame) {
            Ok(message)=>message,
            Err(error)=> {
                let _=channel.shutdown();
                return Err(error);
            }
        };
        let reply=handle(&peer,request);
        match reply {
            ExchangeReply::Control(message)=>channel.send_control(&encode_control(&message)?)?,
            ExchangeReply::Piece{header,packet}=>{
                channel.send_control(&encode_control(&header)?)?;
                send_piece_chunks(&mut channel,&packet)?;
            }
        }
    }
}

fn send_piece_chunks(channel:&mut NmepChannel,packet:&PiecePacket)->anyhow::Result<()> {
    for (index,chunk) in packet.data.chunks(MAX_PIECE_CHUNK_BYTES).enumerate() {
        let offset=(index as u64).checked_mul(MAX_PIECE_CHUNK_BYTES as u64)
            .ok_or_else(||anyhow::anyhow!("Piece chunk offset overflow"))?;
        let mut frame=Vec::with_capacity(PIECE_CHUNK_PREFIX_BYTES+chunk.len());
        frame.extend_from_slice(&offset.to_be_bytes());
        frame.extend_from_slice(chunk);
        channel.send_piece_chunk(&frame)?;
    }
    Ok(())
}

/// Receive exactly the number of chunks implied by a validated piece header.
/// The caller must first validate the header against its transfer manifest.
pub fn receive_piece_chunks(
    channel:&mut NmepChannel,
    expected_length:usize,
)->anyhow::Result<Vec<u8>> {
    if expected_length==0 || expected_length>crate::transfer::MAX_PIECE_SIZE as usize {
        anyhow::bail!("Expected piece length is outside the supported range");
    }
    let mut output=Vec::with_capacity(expected_length);
    let mut expected_offset=0usize;
    while expected_offset<expected_length {
        let frame=channel.receive_piece_chunk()?;
        if frame.len()<=PIECE_CHUNK_PREFIX_BYTES { anyhow::bail!("Piece chunk is empty"); }
        let offset=u64::from_be_bytes(frame[..8].try_into()?);
        if offset!=expected_offset as u64 { anyhow::bail!("Piece chunk offset is not contiguous"); }
        let chunk=&frame[PIECE_CHUNK_PREFIX_BYTES..];
        let remaining=expected_length-expected_offset;
        if chunk.len()>MAX_PIECE_CHUNK_BYTES || chunk.len()>remaining {
            anyhow::bail!("Piece chunk exceeds expected length");
        }
        output.extend_from_slice(chunk);
        expected_offset=expected_offset.checked_add(chunk.len())
            .ok_or_else(||anyhow::anyhow!("Piece length overflow"))?;
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn piece_chunk_boundaries_cover_maximum_piece() {
        let total=crate::transfer::MAX_PIECE_SIZE as usize;
        let chunks=total.div_ceil(MAX_PIECE_CHUNK_BYTES);
        assert!(chunks>1);
        assert_eq!((chunks-1)*MAX_PIECE_CHUNK_BYTES,total-MAX_PIECE_CHUNK_BYTES*(chunks-1));
    }

    #[test]
    fn chunk_prefix_is_fixed_width() {
        assert_eq!(PIECE_CHUNK_PREFIX_BYTES,8);
    }
}
