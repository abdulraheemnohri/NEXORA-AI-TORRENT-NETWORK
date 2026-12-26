# Noise XX encrypted transport primitives

Module: `src/noise_transport.rs`

## Cipher suite

`Noise_XX_25519_ChaChaPoly_BLAKE2s`

- XX handshake with ephemeral X25519 DH.
- ChaCha20-Poly1305 authenticated encryption.
- BLAKE2s handshake hash.
- Independent directional transport nonce counters managed by the Noise implementation.
- Completed handshake exposes the remote Noise static public key.

## Handshake order

1. Initiator creates `NoiseHandshake::initiator(local_private)`.
2. Responder creates `NoiseHandshake::responder(local_private)`.
3. Initiator writes message 1; responder reads it.
4. Responder writes message 2; initiator reads it.
5. Initiator writes message 3; responder reads it.
6. Both sides require `is_finished()`, then call `into_transport()`.
7. Use `NoiseTransport::encrypt` and `decrypt` for application frames.

Handshake payloads are available for application-level identity binding. This module does not implement that binding automatically.

## Mandatory identity binding before trust

Noise static keys are X25519 keys. The existing local trust database identifies peers using Ed25519 public keys. These key types are not interchangeable.

Before accepting a session, the future transport adapter MUST:
- Obtain the authenticated remote Noise static key from the completed session.
- Verify a signed binding statement from the remote Ed25519 identity that includes the Noise static public key, Ed25519 public key, peer ID, protocol identifier, and a fresh session/channel binding.
- Verify Ed25519 signature and peer-ID derivation.
- Require `PeerTrustStore::decision(...) == TrustDecision::Allowed`.
- Bind the authenticated result to the exchange handler; never accept a peer-ID string supplied by the remote party as proof of identity.

A plain signature over only the static key is insufficient against cross-session replay. The binding must include fresh session-specific transcript material.

## Limits and failure handling

- Maximum Noise message: 65,535 bytes.
- Maximum plaintext frame: 65,519 bytes.
- Empty or oversized ciphertext is rejected.
- Authentication failure, replay, or out-of-order ciphertext must terminate the session. Do not continue using a failed transport state.
- The caller must add socket read/write deadlines, bounded connection admission, backpressure, and shutdown handling.
- Protect long-term Noise static private keys at rest. Do not log private keys, plaintext secrets, or handshake payloads containing credentials.

## Scope

This module provides cryptographic session primitives only. It does not open sockets, discover peers, persist keys, enforce the trust database by itself, or enable network access. Network remains disabled by default until the authenticated transport adapter and integration tests exist.
