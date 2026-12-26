# Runtime components

This document describes implemented local primitives, not a claim that a complete P2P network is operational.

## Capability grants
`src/capability.rs` defines explicit subject-bound grants with optional Unix expiry. Authorization is deny-by-default: subject, capability and expiry must all match. The grant is a local policy primitive; signed remote delegation and revocation distribution are not implemented.

## Quota accounting
`src/quota.rs` provides checked storage and active-transfer accounting. The caller must persist snapshots and reconcile them after crashes. It is not a bandwidth limiter and does not replace filesystem quota enforcement.

## Piece scheduler
`src/scheduler.rs` assigns each piece at most once while in flight, supports retry and records completion. It is transport-independent and does not open sockets or discover peers.

## Security boundary
No remote task is executed by these modules. Do not connect untrusted peers or expose execution endpoints until encrypted transport, peer authorization, sandbox isolation, resource limits and audit logging are implemented and independently reviewed.


## Agent-Torrent signed metadata and leases

`agent_protocol` signs agent descriptors and task manifests with Ed25519 domain separation. Descriptor signatures bind the publisher key, agent metadata, capability list and package hash. Task manifest signatures bind the task requirements and approval policy. Task leases bind a signed task-manifest hash to one assignee peer ID and a bounded expiry.

The local lease book rejects duplicate active leases and leases assigned to another peer. These are authorization and scheduling primitives only. They do not download, install or execute agent code. A future worker must verify the package, require explicit user approval for sensitive capabilities, and run in an OS-enforced sandbox before execution.
