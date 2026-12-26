# Security model and hardening status

## Trust boundaries
All peer messages, remote manifests, artifact bytes, agent task descriptions, and downloaded packages are untrusted input. A valid Ed25519 signature proves control of a signing key; it does not prove that the publisher or artifact is safe. BLAKE3 checks byte integrity, not malware safety.

## Implemented controls
- Ed25519 signed peer hello with public-key-to-peer-ID binding and a caller-supplied 32-byte challenge nonce.
- Bounded length-prefixed peer frames (1 MiB maximum).
- Signed artifact manifests and BLAKE3 artifact/piece integrity checks.
- Exchange requests require a canonical 64-character lowercase hexadecimal peer ID.
- Per-peer request rate limits with expired-entry cleanup and a hard 4,096-peer tracking-table ceiling.
- Per-peer request-ID replay rejection within the active rate-limit window; replay entries are bounded by the per-peer request quota and cleared on window expiry.
- Exchange refuses artifacts larger than its configured memory ceiling (512 MiB default) until streaming store I/O is implemented.
- Piece offset arithmetic uses checked operations and address-space conversion.
- Persistent local peer trust database supports allow, block, and terminal revoke states; public keys are bound to BLAKE3 peer IDs, database records are validated on load, and writes use restrictive Unix permissions plus atomic replacement.
- Unknown peers are not implicitly trusted by the trust-store API; callers must explicitly require `TrustDecision::Allowed`.
- Noise XX transport primitives use X25519, ChaChaPoly, and BLAKE2s; completed sessions provide authenticated encryption and Noise-managed directional nonces.
- Noise transport exposes the remote static key; the session bridge verifies a signed Ed25519 identity binding against the session transcript and explicit local trust store.
- NMEP v1 signed envelopes bind network ID, sender identity, message ID, correlation ID, sequence, expiry, hop limit and payload hash. DHT has an envelope codec; authenticated TCP artifact exchange wraps control messages and piece chunks in NMEP after identity binding and trust authorization. Large messages use bounded 12 KiB signed fragments with correlation checks and a 1 MiB reassembly ceiling.
- NMEP replay protection uses a 64-sequence sliding window per sender, accepts bounded out-of-order delivery, rejects duplicate/stale sequence values, and bounds both message-ID and sender state to 65,536 entries with fail-closed capacity behavior. Replay state is volatile and resets on process restart.
- Network remains disabled by default; remote agent execution remains unavailable.

## Required before public network exposure
1. Persist replay state or define a restart-safe session epoch before relying on replay checks across process restarts. The current NMEP channel scopes replay state to one authenticated TCP session; session restart creates a fresh channel.
2. Bind the transport-authenticated peer identity to the exchange handler; the current peer-ID string parameter is not authentication. Add connection and handshake timeouts and inbound connection limits. Request-ID replay checks currently cover only the local service window, not transport-level packet replay.
3. Replace whole-file reads with streaming piece I/O; configure independent disk, bandwidth, and per-peer quotas.
4. Add signed key rotation and network-wide revocation distribution; current revocation is local to one node and key changes require explicit re-enrollment.
5. Add fuzzing for every wire decoder, malformed manifest tests, dependency auditing, and independent security review.
6. Implement OS-level sandboxing before any downloaded agent code can execute. Never run an artifact automatically.

## Operational warning
Do not expose the experimental network to unrestricted public use yet. A bounded TCP listener, Noise session bridge and explicit identity trust exist, but live DHT routing, NMEP integration for DHT, discovery and agent-task paths, distributed revocation, QUIC, NAT traversal, streaming storage and external audit are incomplete. Keep networking disabled unless testing in a controlled environment.


## Local identity key files

The Ed25519 application identity is created without overwriting an existing file and stored as a 32-byte private key. On Unix-like systems it is restricted to owner-only permissions (0600); loading rejects symlinks, non-regular files, wrong lengths and group/world-readable permissions.

The Noise X25519 transport identity is stored separately as a versioned JSON file containing private and public key bytes. It is written with owner-only Unix permissions, rejects symlinks and validates the keypair by completing a local Noise handshake. Windows ACL enforcement and OS-native secure key-store integrations are still pending; protect the identity directory manually on Windows.

Never copy private identity files to another node. Exchange only the Ed25519 public key and approve it locally using the trust command. Trust is directional: both peers must approve one another.
