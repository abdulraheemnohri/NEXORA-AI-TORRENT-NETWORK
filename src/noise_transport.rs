//! Noise XX authenticated encrypted transport primitives.
//! The caller must bind the remote Noise static key to an approved application identity.
use snow::{params::NoiseParams, Builder, HandshakeState, TransportState};

pub const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
pub const MAX_NOISE_MESSAGE_BYTES: usize = 65_535;
pub const MAX_NOISE_PLAINTEXT_BYTES: usize = MAX_NOISE_MESSAGE_BYTES - 16;

fn params() -> anyhow::Result<NoiseParams> {
    Ok(NOISE_PATTERN.parse()?)
}

/// Generate a fresh X25519 static keypair. Protect the private key as a long-term secret.
pub fn generate_static_keypair() -> anyhow::Result<snow::Keypair> {
    Ok(Builder::new(params()?).generate_keypair()?)
}

pub struct NoiseHandshake { state: HandshakeState }

impl NoiseHandshake {
    pub fn initiator(local_static_private: &[u8]) -> anyhow::Result<Self> {
        let state=Builder::new(params()?).local_private_key(local_static_private).build_initiator()?;
        Ok(Self { state })
    }

    pub fn responder(local_static_private: &[u8]) -> anyhow::Result<Self> {
        let state=Builder::new(params()?).local_private_key(local_static_private).build_responder()?;
        Ok(Self { state })
    }

    /// Advance the Noise handshake. The protocol's XX pattern requires three messages.
    pub fn write_message(&mut self, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
        if payload.len()>MAX_NOISE_PLAINTEXT_BYTES { anyhow::bail!("Noise handshake payload exceeds limit"); }
        let mut output=vec![0u8;MAX_NOISE_MESSAGE_BYTES];
        let written=self.state.write_message(payload,&mut output)?;
        output.truncate(written);
        Ok(output)
    }

    pub fn read_message(&mut self, message: &[u8]) -> anyhow::Result<Vec<u8>> {
        if message.is_empty() || message.len()>MAX_NOISE_MESSAGE_BYTES {
            anyhow::bail!("Noise handshake message length is invalid");
        }
        let mut output=vec![0u8;MAX_NOISE_MESSAGE_BYTES];
        let read=self.state.read_message(message,&mut output)?;
        output.truncate(read);
        Ok(output)
    }

    pub fn is_finished(&self)->bool { self.state.is_handshake_finished() }

    /// Convert a completed handshake into an encrypted session and expose the authenticated
    /// remote Noise static key so the caller can verify its signed application-identity binding.
    pub fn into_transport(self)->anyhow::Result<NoiseTransport> {
        if !self.state.is_handshake_finished() { anyhow::bail!("Noise handshake is not complete"); }
        let remote_static=self.state.get_remote_static()
            .ok_or_else(||anyhow::anyhow!("Remote static key is missing"))?.to_vec();
        let handshake_hash: [u8; 32] = self.state.get_handshake_hash().try_into()
            .map_err(|_| anyhow::anyhow!("Unexpected Noise handshake hash length"))?;
        let transport=self.state.into_transport_mode()?;
        Ok(NoiseTransport { state:transport, remote_static, handshake_hash })
    }
}

pub struct NoiseTransport {
    state: TransportState,
    remote_static: Vec<u8>,
    handshake_hash: [u8; 32],
}

impl NoiseTransport {
    pub fn remote_static_key(&self)->&[u8] { &self.remote_static }
    /// Session-specific Noise handshake hash for signed application identity binding.
    pub fn handshake_hash(&self)->&[u8; 32] { &self.handshake_hash }

    /// Encrypt one application frame. Noise maintains independent directional nonces.
    pub fn encrypt(&mut self, plaintext:&[u8])->anyhow::Result<Vec<u8>> {
        if plaintext.len()>MAX_NOISE_PLAINTEXT_BYTES { anyhow::bail!("Noise plaintext exceeds message limit"); }
        let mut output=vec![0u8;plaintext.len()+16];
        let written=self.state.write_message(plaintext,&mut output)?;
        output.truncate(written);
        Ok(output)
    }

    /// Authenticate and decrypt one frame. Replayed or out-of-order ciphertext is rejected by
    /// the Noise transport nonce state; callers must close the session on authentication failure.
    pub fn decrypt(&mut self, ciphertext:&[u8])->anyhow::Result<Vec<u8>> {
        if ciphertext.len()<16 || ciphertext.len()>MAX_NOISE_MESSAGE_BYTES {
            anyhow::bail!("Noise ciphertext length is invalid");
        }
        let mut output=vec![0u8;ciphertext.len()];
        let read=self.state.read_message(ciphertext,&mut output)?;
        output.truncate(read);
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connected()->(NoiseTransport,NoiseTransport) {
        let initiator_key=generate_static_keypair().unwrap();
        let responder_key=generate_static_keypair().unwrap();
        let mut initiator=NoiseHandshake::initiator(&initiator_key.private).unwrap();
        let mut responder=NoiseHandshake::responder(&responder_key.private).unwrap();

        let message1=initiator.write_message(b"").unwrap();
        responder.read_message(&message1).unwrap();
        let message2=responder.write_message(b"").unwrap();
        initiator.read_message(&message2).unwrap();
        let message3=initiator.write_message(b"").unwrap();
        responder.read_message(&message3).unwrap();

        assert!(initiator.is_finished());
        assert!(responder.is_finished());
        (initiator.into_transport().unwrap(),responder.into_transport().unwrap())
    }

    #[test]
    fn xx_handshake_establishes_encrypted_session() {
        let (mut a,mut b)=connected();
        let ciphertext=a.encrypt(b"nexora secure payload").unwrap();
        assert_ne!(ciphertext,b"nexora secure payload");
        assert_eq!(b.decrypt(&ciphertext).unwrap(),b"nexora secure payload");
    }

    #[test]
    fn rejects_replayed_ciphertext() {
        let (mut a,mut b)=connected();
        let ciphertext=a.encrypt(b"one time").unwrap();
        assert_eq!(b.decrypt(&ciphertext).unwrap(),b"one time");
        assert!(b.decrypt(&ciphertext).is_err());
    }

    #[test]
    fn rejects_modified_ciphertext() {
        let (mut a,mut b)=connected();
        let mut ciphertext=a.encrypt(b"authenticated").unwrap();
        ciphertext[0]^=1;
        assert!(b.decrypt(&ciphertext).is_err());
    }

    #[test]
    fn rejects_incomplete_handshake_conversion() {
        let key=generate_static_keypair().unwrap();
        let handshake=NoiseHandshake::initiator(&key.private).unwrap();
        assert!(handshake.into_transport().is_err());
    }

    #[test]
    fn peers_observe_each_others_noise_static_keys() {
        let initiator_key=generate_static_keypair().unwrap();
        let responder_key=generate_static_keypair().unwrap();
        let expected_i=initiator_key.public.clone();
        let expected_r=responder_key.public.clone();
        let mut i=NoiseHandshake::initiator(&initiator_key.private).unwrap();
        let mut r=NoiseHandshake::responder(&responder_key.private).unwrap();
        let m1=i.write_message(b"").unwrap(); r.read_message(&m1).unwrap();
        let m2=r.write_message(b"").unwrap(); i.read_message(&m2).unwrap();
        let m3=i.write_message(b"").unwrap(); r.read_message(&m3).unwrap();
        assert_eq!(i.into_transport().unwrap().remote_static_key(),expected_r.as_slice());
        assert_eq!(r.into_transport().unwrap().remote_static_key(),expected_i.as_slice());
    }
}
