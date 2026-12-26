# AI-Torrent exchange service

`src/exchange.rs` implements the server-side request handler over the existing bounded wire message types.

Supported requests:
- `Ping` returns `Pong`.
- `GetManifest` reads a content-addressed artifact, rechecks its BLAKE3 hash, and returns a bounded transfer manifest.
- `GetPiece` reads one requested piece, checks its expected range and BLAKE3 digest, and returns a piece header plus binary packet.
- Unsupported response-direction messages are rejected.
- Per-peer request counts are bounded by a configurable fixed window.

The service deliberately does not listen on a socket. It is a transport-independent handler and must only be called by a future authenticated, encrypted transport adapter. The in-memory quota map is process-local and resets on restart; production transport must add global connection limits, bounded peer cardinality, persistent abuse controls, timeouts and backpressure.
