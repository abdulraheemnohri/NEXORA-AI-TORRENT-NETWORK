# AI-Torrent exchange service

`src/exchange.rs` implements the server-side request handler over the existing bounded wire message types.

Supported requests:
- `Ping` returns `Pong`.
- `GetManifest` reads a content-addressed artifact, rechecks its BLAKE3 hash, and returns a bounded transfer manifest.
- `GetPiece` reads one requested piece, checks its expected range and BLAKE3 digest, and returns a piece header plus binary packet.
- Unsupported response-direction messages are rejected.
- Per-peer request counts are bounded by a configurable fixed window.

The service deliberately does not listen on a socket. It is a transport-independent handler and must only be called by a future authenticated, encrypted transport adapter. The in-memory quota map is process-local and resets on restart; production transport must add global connection limits, bounded peer cardinality, persistent abuse controls, timeouts and backpressure.


## Local trust enforcement

Use `ExchangeService::handle_trusted` at the authenticated transport boundary. It requires a peer identity whose public key hashes to the supplied peer ID and whose local trust record is explicitly `allowed`. Unknown, blocked, revoked, and mismatched identities are rejected before exchange service work. The transport must still prove that the connection owns that key over an encrypted authenticated channel. The lower-level `handle` method is a policy-bypassing primitive and must not be exposed directly to untrusted network input.


## Authenticated network integration

The `session` module is the inbound bridge: it verifies the remote session-bound Ed25519 binding and local trust decision before dispatching exchange requests. The `client` module provides the outbound counterpart. `ExchangeClient::connect` establishes Noise XX, exchanges signed identity bindings in both directions, and refuses peers not explicitly allowed by the local trust store.

The client supports ping, manifest retrieval and piece retrieval. It checks request IDs, artifact hash, piece index, expected length and manifest piece hash. Piece payloads are transferred as offset-prefixed encrypted chunks so pieces larger than one Noise frame remain bounded. The caller must persist verified pieces and resume state using the transfer/store APIs.

A peer must have been explicitly added to the local trust store before either client or server authorization succeeds. There is no automatic trust-on-first-use.


## Resumable multi-peer download

The `download` module accepts a validated transfer manifest and an ordered list of already authenticated `ExchangeClient` connections. It requests missing pieces, retries another peer after a failed request, verifies every piece before writing, persists resume state after each successful piece, and re-verifies marked pieces from disk after restart. Final verification streams the complete artifact through BLAKE3 and independently checks each piece hash.

The initial scheduler is sequential and failover-oriented, not parallel. It intentionally does not trust the resume bitmap without checking the corresponding bytes on disk.
