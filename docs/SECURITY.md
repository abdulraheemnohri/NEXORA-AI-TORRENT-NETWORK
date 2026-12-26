# Security model

Remote peers, files, manifests, task descriptions, and agent packages are untrusted. Ed25519 signatures establish signed provenance; BLAKE3 establishes byte integrity. Neither proves software is safe.

Controls: local private key with Unix owner-only permissions, signed manifests, strict config validation, no automatic execution of downloads, sandbox mandatory for future remote workers, explicit permission approvals.

Known gaps: no P2P transport, sandbox worker, OS keychain integration, key rotation, revocation distribution, or protocol fuzzing. Do not expose remote execution in production until these exist and are audited.
