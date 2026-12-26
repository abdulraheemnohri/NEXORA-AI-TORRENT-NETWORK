//! Bounded TCP adapter for Noise XX sessions.
//! This module does not authorize application peers; callers must verify remote identity
//! and the local trust decision before passing application traffic to exchange services.
use crate::noise_transport::{NoiseHandshake, NoiseTransport, MAX_NOISE_MESSAGE_BYTES, MAX_NOISE_PLAINTEXT_BYTES};
use std::{io::{Read,Write}, net::TcpStream, time::Duration};

pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_HANDSHAKE_FRAME_BYTES: usize = MAX_NOISE_MESSAGE_BYTES;

pub struct NoiseTcpSession {
    stream: TcpStream,
    crypto: NoiseTransport,
}

impl NoiseTcpSession {
    /// Perform the initiator side of Noise XX on an already-connected TCP stream.
    pub fn connect(mut stream:TcpStream, local_static_private:&[u8], timeout:Duration)->anyhow::Result<Self> {
        configure(&stream,timeout)?;
        let mut handshake=NoiseHandshake::initiator(local_static_private)?;
        let first=handshake.write_message(b"")?;
        write_frame(&mut stream,&first,MAX_HANDSHAKE_FRAME_BYTES)?;
        let second=read_frame(&mut stream,MAX_HANDSHAKE_FRAME_BYTES)?;
        handshake.read_message(&second)?;
        let third=handshake.write_message(b"")?;
        write_frame(&mut stream,&third,MAX_HANDSHAKE_FRAME_BYTES)?;
        if !handshake.is_finished() { anyhow::bail!("Noise initiator handshake did not finish"); }
        let crypto=handshake.into_transport()?;
        Ok(Self{stream,crypto})
    }

    /// Perform the responder side of Noise XX on an accepted TCP stream.
    pub fn accept(mut stream:TcpStream, local_static_private:&[u8], timeout:Duration)->anyhow::Result<Self> {
        configure(&stream,timeout)?;
        let mut handshake=NoiseHandshake::responder(local_static_private)?;
        let first=read_frame(&mut stream,MAX_HANDSHAKE_FRAME_BYTES)?;
        handshake.read_message(&first)?;
        let second=handshake.write_message(b"")?;
        write_frame(&mut stream,&second,MAX_HANDSHAKE_FRAME_BYTES)?;
        let third=read_frame(&mut stream,MAX_HANDSHAKE_FRAME_BYTES)?;
        handshake.read_message(&third)?;
        if !handshake.is_finished() { anyhow::bail!("Noise responder handshake did not finish"); }
        let crypto=handshake.into_transport()?;
        Ok(Self{stream,crypto})
    }

    pub fn remote_static_key(&self)->&[u8] { self.crypto.remote_static_key() }
    pub fn handshake_hash(&self)->&[u8;32] { self.crypto.handshake_hash() }

    /// Send exactly one encrypted application frame.
    pub fn send(&mut self, plaintext:&[u8])->anyhow::Result<()> {
        if plaintext.len()>MAX_NOISE_PLAINTEXT_BYTES { anyhow::bail!("TCP plaintext frame exceeds limit"); }
        let ciphertext=self.crypto.encrypt(plaintext)?;
        write_frame(&mut self.stream,&ciphertext,MAX_NOISE_MESSAGE_BYTES)
    }

    /// Receive and authenticate exactly one encrypted application frame.
    /// Any framing or authentication error should cause the caller to drop this session.
    pub fn receive(&mut self)->anyhow::Result<Vec<u8>> {
        let ciphertext=read_frame(&mut self.stream,MAX_NOISE_MESSAGE_BYTES)?;
        self.crypto.decrypt(&ciphertext)
    }

    pub fn shutdown(&self)->anyhow::Result<()> {
        self.stream.shutdown(std::net::Shutdown::Both)?;
        Ok(())
    }
}

fn configure(stream:&TcpStream,timeout:Duration)->anyhow::Result<()> {
    if timeout.is_zero() { anyhow::bail!("TCP I/O timeout must be positive"); }
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.set_nodelay(true)?;
    Ok(())
}

fn write_frame<W:Write>(writer:&mut W,payload:&[u8],max:usize)->anyhow::Result<()> {
    if payload.is_empty() || payload.len()>max || payload.len()>u32::MAX as usize {
        anyhow::bail!("TCP frame length is invalid");
    }
    writer.write_all(&(payload.len() as u32).to_be_bytes())?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

fn read_frame<R:Read>(reader:&mut R,max:usize)->anyhow::Result<Vec<u8>> {
    let mut prefix=[0u8;4];
    reader.read_exact(&mut prefix)?;
    let length=u32::from_be_bytes(prefix) as usize;
    if length==0 || length>max { anyhow::bail!("TCP frame length is invalid"); }
    let mut payload=vec![0u8;length];
    reader.read_exact(&mut payload)?;
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::noise_transport::generate_static_keypair;
    use std::{net::TcpListener,thread};

    #[test]
    fn tcp_noise_handshake_and_bidirectional_encryption() {
        let listener=TcpListener::bind("127.0.0.1:0").unwrap();
        let address=listener.local_addr().unwrap();
        let responder_key=generate_static_keypair().unwrap();
        let responder_private=responder_key.private.clone();
        let server=thread::spawn(move|| {
            let (stream,_)=listener.accept().unwrap();
            let mut session=NoiseTcpSession::accept(stream,&responder_private,Duration::from_secs(3)).unwrap();
            assert_eq!(session.receive().unwrap(),b"hello responder");
            session.send(b"hello initiator").unwrap();
        });
        let initiator_key=generate_static_keypair().unwrap();
        let stream=TcpStream::connect(address).unwrap();
        let mut session=NoiseTcpSession::connect(stream,&initiator_key.private,Duration::from_secs(3)).unwrap();
        session.send(b"hello responder").unwrap();
        assert_eq!(session.receive().unwrap(),b"hello initiator");
        server.join().unwrap();
    }

    #[test]
    fn rejects_zero_timeout() {
        let listener=TcpListener::bind("127.0.0.1:0").unwrap();
        let stream=TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let key=generate_static_keypair().unwrap();
        assert!(NoiseTcpSession::connect(stream,&key.private,Duration::ZERO).is_err());
    }
}
