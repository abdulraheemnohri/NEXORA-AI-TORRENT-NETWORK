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


## TCP adapter

Module: `src/tcp_transport.rs`

The adapter runs the three-message Noise XX handshake over an already-connected `TcpStream`, then exposes length-prefixed encrypted frames through `NoiseTcpSession::send` and `receive`. Both read and write deadlines are configured, Nagle buffering is disabled, and frame lengths are checked before allocation. The default I/O timeout is 10 seconds; callers choose the actual timeout for `connect` or `accept`.

This is a socket adapter, not a complete network node: it does not bind/listen, dial peer addresses, cap total concurrent accepted sockets, discover peers, or connect the exchange service. The caller must implement listener admission and shutdown policy.

**Identity authorization is still mandatory and not implemented by the adapter.** After the handshake, compare `remote_static_key()` against a fresh signed binding to the remote Ed25519 identity, verify the peer ID and signature, and require an explicit `TrustDecision::Allowed` before exposing the session to exchange handlers. Until that adapter exists, do not treat a successful Noise handshake as an approved NEXORA peer.


## Signed application identity binding

Module: `src/auth.rs`.

After the Noise XX handshake, each side creates an `IdentityBinding` using its Ed25519 signing key, its own Noise static public key, and the exact 32-byte Noise handshake hash. Send the serialized binding inside the encrypted Noise channel. The receiver calls `verify_and_authorize` with the remote Noise static key learned from the handshake, the local session handshake hash, and its persistent `PeerTrustStore`.

The signature covers a domain-separated protocol identifier, Noise static key, Ed25519 public key, derived peer ID, and session handshake hash. A valid signature from an unknown peer is still rejected: the peer must first be explicitly set to `Allowed` in the local trust store. The returned `AuthenticatedPeer` has private fields and can only be constructed by successful verification and trust authorization.

Both sides must independently exchange and verify bindings. Do not accept peer IDs or public keys from unencrypted handshake payloads, and do not call the low-level exchange handler with unverified values. This module provides the identity/trust gate; it does not yet automatically wire a TCP session to the exchange service.


## TCP listener and connection admission

Module: `src/tcp_listener.rs`.

`TcpNodeListener::bind` creates a non-blocking TCP listener and starts a dedicated accept loop. It caps active accepted sessions at the configured maximum (default recommendation: 64), uses one worker thread per admitted connection, performs the Noise XX responder handshake with configured I/O deadlines, and drops excess connections before starting a handshake. Dropping the listener or calling `shutdown` stops admission and joins the listener and active workers.

The callback receives a Noise-encrypted session, not an authorized NEXORA identity. It must exchange an `IdentityBinding` over the encrypted channel and call `verify_and_authorize` against the session's remote static key, handshake hash and local trust store before dispatching exchange messages. The listener intentionally does not auto-approve peers or invoke the low-level exchange handler.

The callback is responsible for closing idle sessions and must not block forever: orderly shutdown waits for active callbacks. This thread-per-connection implementation is a conservative initial adapter; an async runtime or bounded worker pool can replace it after load testing.


## Authenticated exchange session bridge

Module: `src/session.rs`.

`serve_exchange_session` sends the local signed identity binding, receives and verifies the remote binding against the Noise remote static key and handshake hash, and requires the remote identity to be locally allowed before entering the request loop. Every exchange request is then passed through the trust-enforcing handler.

Control messages use the versioned JSON wire codec. A piece response consists of a validated `PieceHeader` followed by encrypted binary chunks. Each chunk carries an 8-byte big-endian offset; offsets must be contiguous and each encrypted frame remains within the Noise plaintext ceiling. The receiver helper bounds the expected piece to the protocol's maximum piece size.

The session function returns when the socket closes or a transport/protocol error occurs. A caller should treat such errors as connection termination. This bridge does not yet provide a complete peer-discovery service or persistent client download scheduler.
