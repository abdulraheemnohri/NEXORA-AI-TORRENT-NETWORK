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
- Network remains disabled by default; remote agent execution remains unavailable.

## Required before public network exposure
1. Put peer authentication inside an encrypted, forward-secret Noise or TLS 1.3 channel. The current handshake is not encryption.
2. Bind the transport-authenticated peer identity to the exchange handler; the current peer-ID string parameter is not authentication. Add connection and handshake timeouts and inbound connection limits. Request-ID replay checks currently cover only the local service window, not transport-level packet replay.
3. Replace whole-file reads with streaming piece I/O; configure independent disk, bandwidth, and per-peer quotas.
4. Add signed key rotation and network-wide revocation distribution; current revocation is local to one node and key changes require explicit re-enrollment.
5. Add fuzzing for every wire decoder, malformed manifest tests, dependency auditing, and independent security review.
6. Implement OS-level sandboxing before any downloaded agent code can execute. Never run an artifact automatically.

## Operational warning
Do not expose a raw TCP/QUIC listener or remote execution endpoint to the public internet yet. The exchange service is transport-independent and does not itself create encrypted network connections. Keep networking disabled until the encrypted transport and its tests are implemented.
