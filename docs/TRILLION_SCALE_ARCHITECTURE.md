# NEXORA Decentralized Network: trillion-identity architecture

Status: long-range architecture target. A design target is not evidence of demonstrated capacity.

## 1. Define the target

"1 trillion users" means a theoretical namespace/identity capacity of 10^12, not one trillion devices connected simultaneously. Measure separately: registered identities, monthly active devices, concurrent peers, transfer sessions, DHT queries per second, stored bytes, transferred bytes and agent compute-hours.

No current implementation can claim trillion-user capacity.

## 2. Decentralized topology

- Edge peers: phones, desktops, servers and embedded nodes. They store content, download pieces and optionally relay.
- Reachable peers: independently operated nodes that help route and relay.
- Routing cells: logical groups formed by XOR identifier ranges and latency-aware neighbor sets. A cell is not an authority or trust domain.
- Bridge peers: maintain routes between distant identifier regions and partitions. Multiple operators and paths are required.
- Optional relays: opaque encrypted forwarding for NAT-restricted devices.
- Bootstrap sources: replaceable signed peer lists distributed through independent channels. No single bootstrap is mandatory.

Cells are routing optimizations, not centralized shards controlling identity, content or membership.

## 3. Identifier and routing model

- 256-bit self-certifying peer IDs derived from public-key material using a domain-separated hash.
- 256-bit content IDs derived from BLAKE3 artifact bytes.
- XOR distance for deterministic Kademlia-style lookup.
- Replicate signed, expiring records across nearest peers (initial research target k=20).
- Parallel lookup alpha=3 initially; adapt to measured loss and latency under hard request budgets.
- Bounded routing tables, bucket refresh, stale-peer eviction and diversity constraints across network prefixes/operators.
- Multiple independent paths reduce eclipse risk.

A flat DHT is not suitable for every workload. Use DHT for discovery and metadata, not bulk artifact bytes.

## 4. Storage and artifact plane

- Immutable content-addressed manifests and chunk hashes.
- Verify each piece before disk commit.
- Replication based on demand, availability, retention commitments and storage contribution.
- Optional erasure coding for cold content, benchmarked against replication.
- Signed availability leases, not permanent promises.
- Recipient encryption for private content.
- Storage nodes choose local quotas and may reject work.

## 5. Security and abuse resistance

The network faces Sybil, eclipse, spam, resource exhaustion, routing poisoning, malicious model packages and malicious agent tasks.

Mitigations include self-certifying identity, optional trust communities, adjustable anti-spam puzzles, per-identity/per-prefix/per-connection quotas, address diversity, signed expiring records, replay guards, privacy-conscious reputation with decay and appeal, local allow/block/revoke lists, capability tokens and OS sandboxing.

Identity alone is not proof of good behavior. No global reputation score grants privileges or allows a small operator group to blacklist the network.

## 6. User identity security

A user may own many devices and rotate device keys without losing their root identity:
- Root identity key kept offline or in secure hardware.
- Device signing keys delegated with narrow scopes and expiry.
- Ephemeral session keys per connection.
- Optional recovery keys chosen by the owner.
- Signed key-transition records replicated through multiple peers.

Avoid centralized username databases. Human-readable handles are optional signed claims and may collide; cryptographic peer ID remains authoritative. Minimize public metadata and rotate transport addresses where practical.

## 7. Transport

- Current compatibility: TCP + Noise XX.
- Future preferred transport: QUIC v1 + TLS 1.3.
- IPv6 where available, IPv4 NAT traversal, optional relay fallback.
- Multipath scheduling only after congestion and fairness behavior is measured.
- Never invent a new encryption primitive or custom congestion-control algorithm.

## 8. Illustrative capacity arithmetic

If 10^12 identities each have 20 peer-record replica placements over time, that implies 2×10^13 placements, not that all records or peers are simultaneously online. If 1% are active in a month, that is 10^10 monthly active identities. Every node must maintain a small bounded routing view, not a global directory. DHT nodes store metadata, not model binaries.

No credible throughput or server count follows from identity count alone. Workload, churn, bandwidth, availability, popularity and failure assumptions are required. Build a simulator before claiming capacity.

## 9. Required scale tests

1. Deterministic DHT simulation with 10^3, 10^4, 10^5 and 10^6 virtual peers.
2. Churn, NAT, loss, partitions, eclipse and malicious-peer simulations.
3. Lookup success, p50/p95/p99 latency, hop count and bytes per lookup.
4. Replication durability and cold-content retrieval.
5. Sybil and prefix-diversity tests.
6. Per-node CPU, memory, disk and network budget.
7. Mobile/desktop/server connectivity and battery impact.
8. Recovery after all original bootstrap nodes disappear.

Publish measured values only with reproducible code and configuration.

## 10. Phases

A. NMEP envelope, protocol registry, version negotiation and security tests.
B. Live DHT queries, iterative lookup, record replication and anti-eclipse routing.
C. QUIC transport, NAT traversal and relay protocol.
D. Streaming multi-source transfer and availability leases.
E. User key hierarchy, rotation, recovery and revocation distribution.
F. Agent discovery and sandboxed task execution.
G. Simulation, chaos tests, external audit and staged public network.
