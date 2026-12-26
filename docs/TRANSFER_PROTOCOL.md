# AI Torrent Transfer Core v1

This document specifies the local transfer-core data contract and the first authenticated peer wire primitives. A complete peer-to-peer network is **not** implemented yet.

## Manifest

A transfer manifest contains:
- protocol identifier: `aitorrent/transfer/1.0.0`
- whole-artifact BLAKE3 hash
- exact artifact byte length
- piece size (1 byte through 4 MiB; default 1 MiB)
- ordered BLAKE3 hash for every piece

Empty artifacts contain zero pieces and still have a whole-artifact hash. Piece count is capped at 1,000,000.

## Piece validation

A piece packet contains the artifact hash, zero-based index, and bytes. Receivers must check:
1. The packet artifact hash matches the selected manifest.
2. The index is in range.
3. The payload length is exactly the expected length (including the final short piece).
4. The payload BLAKE3 hash matches the manifest entry.

The complete assembled artifact must be checked again against its exact size and whole-artifact hash before it is imported or exposed to model runtimes.

## Resume state

Resume state is bound to the artifact hash, piece count, and protocol version. A state file for another artifact must be rejected. Mark a piece complete only after its bytes have passed piece verification and have been durably written.

## Peer identity handshake primitives

The `/nexora/peer/1.0.0` hello carries the Ed25519 public key, BLAKE3-derived peer ID, a 32-byte challenge nonce, and a signature over a domain-separated transcript. The verifier checks protocol, key length, peer-ID binding, exact expected nonce, and signature. The nonce must be generated freshly by the verifier for each handshake and must never be reused.

The peer module also provides four-byte big-endian length-prefixed JSON framing. Frames must be non-empty and no larger than 1 MiB; the reader checks the length before allocating the payload buffer.

**Transport security requirement:** these primitives do not encrypt traffic or prevent an active network observer. Run them only inside an authenticated encrypted channel (such as a correctly configured Noise or TLS session). Do not expose a raw TCP listener using this handshake alone.

## Transport requirements (not implemented yet)

A future network layer must add encrypted transport, peer dialing/listening, connection and request timeouts, bounded concurrent connections, per-peer request limits, rate limiting, duplicate-request suppression, storage quotas, abuse controls, peer discovery/DHT, and actual manifest/piece exchange. Never deserialize unbounded network payloads directly into memory. Never execute downloaded content automatically.

## AI-Torrent exchange message contract

The `/aitorrent/exchange/1.0.0` control protocol defines versioned JSON messages: `ping`, `pong`, `get_manifest`, `manifest`, `get_piece`, `piece_header`, and bounded `error`. Request IDs are 1–64 ASCII alphanumeric, hyphen, or underscore characters. Artifact and piece hashes must be 64 hexadecimal characters. Manifest control payloads are limited to 1 MiB. Piece headers declare a binary payload length from 1 byte through 4 MiB and carry the expected BLAKE3 hash. Piece bytes are intentionally separate from JSON control messages to avoid JSON byte-array expansion.

The current `wire` module validates and encodes/decodes these control messages. It is a protocol contract, not a socket implementation. Message handlers must still enforce request timeouts, per-peer quotas, manifest validation, piece verification, and authorization before serving stored data.
