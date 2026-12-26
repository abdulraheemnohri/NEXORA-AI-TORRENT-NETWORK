# AI Torrent Transfer Core v1

This document specifies the local transfer-core data contract. It does **not** claim that peer networking is implemented.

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

## Transport requirements (not implemented yet)

A future network layer must add authenticated peer identity, encrypted transport, bounded message framing, connection and request timeouts, per-peer concurrency limits, rate limiting, duplicate-request suppression, storage quotas, and abuse controls. Never deserialize unbounded network payloads directly into memory. Never execute downloaded content automatically.
