# NEXORA Network Protocol Suite (NNPS) v0.1

Status: experimental design and reference implementation. Not an Internet standard and not independently audited.

## Goals and protocol family

NNPS defines decentralized protocols for exchanging content-addressed artifacts, model metadata, peer records, agent tasks and bounded control messages. No central account server, tracker, identity provider or global database is mandatory.

| Layer | Protocol | Responsibility | Status |
|---|---|---|---|
| Secure transport | Noise XX over TCP | Encrypted channel | Implemented |
| Future transport | QUIC v1 + TLS 1.3 | Multiplexing, flow control, migration | Planned |
| Identity | NEXORA identity binding v1 | Bind transport key to Ed25519 identity and local trust | Implemented |
| Message envelope | NMEP /nexora/nmep/1.0.0 | Signed messages, network scope, replay metadata, hop budget | Integrated into TCP artifact exchange |
| Discovery | /nexora/discovery/1.0.0 | Signed expiring peer advertisements | Local layer |
| DHT | /nexora/dht/1.0.0 | Find-node and peer-record exchange | Message contract + bounded iterative lookup state machine; live overlay pending |
| Artifact exchange | /aitorrent/exchange/1.0.0 | Manifest and verified pieces | TCP session implementation |
| Agent tasks | /agenttorrent/task/1.0.0 | Signed task manifests and leases | Local contracts |
| Group coordination | MLS profile | Secure group task coordination | Planned; use RFC 9420 implementation |

## NMEP v1 signed envelope

The Rust type is protocol::Envelope. The first wire encoding is bounded JSON. A future binary codec requires an explicitly negotiated protocol version.

Fields include protocol version, network ID, sender peer ID and public key, message ID, optional correlation ID, sequence, issue and expiry times, hop limit, message type, payload, BLAKE3 payload hash and Ed25519 signature.

The signature covers a domain-separated, length-prefixed transcript. Validation enforces a 240 KiB payload limit, 256 KiB envelope limit, maximum 300-second TTL, 60-second clock skew, canonical lowercase hex and hop limit <= 32. Forwarders decrement hop_limit. Expired, malformed, wrong-network, tampered or invalidly signed envelopes are rejected.

The authenticated TCP artifact-exchange path now wraps control messages and piece chunks in NMEP. Large application messages are split into 12 KiB payload fragments, each independently signed and sequenced; fragments share a correlation ID and are reassembled under a 1 MiB application-message ceiling. The JSON byte-array encoding is intentionally kept below the Noise frame limit by this fragment size. The current exchange profile uses the fixed network ID `nexora-mainnet`; configurable multi-network negotiation is not implemented. NMEP provides origin authentication and integrity, not confidentiality. Private content requires encrypted transport. ReplayGuard uses a bounded 64-sequence sliding window per sender, allowing limited out-of-order delivery while rejecting duplicate and stale sequence values. Its message-ID cache and sender-window table are memory-bounded and fail closed at capacity. Replay state is process-local and resets on restart; durable replay protection and distributed revocation remain required. Apply it only after transport identity authorization and envelope signature verification.

## Identity and trust

Peer identity is self-certifying and derived from Ed25519 public-key material. No central registration is required. Local trust is explicit and directional. Unknown peers are untrusted; blocked and revoked peers are rejected.

Key rotation requires a signed transition from old key to new key, monotonic sequence and expiry. Recovery keys are selected by the owner. No universal recovery authority exists. Device keys should be delegated with narrow scope and expiry; session keys should be ephemeral.

## Transport profile

Initial profile: Noise XX with X25519, ChaChaPoly and BLAKE2s over bounded TCP frames, followed by signed application identity binding and local trust authorization.

Future preferred profile: QUIC v1 with TLS 1.3 for multiplexed streams, congestion control, connection migration and stream-level flow control. Application identity still requires a signed binding. Do not layer Noise over QUIC without a reviewed reason; negotiate one secure channel profile per connection.

NAT traversal uses direct IPv4/IPv6, authenticated hole punching and optional relays. Relays forward opaque encrypted frames and must not receive artifact keys. Some NATs require relays.

## DHT and routing

Use Kademlia-style XOR distance over 256-bit peer and content identifiers. The `kademlia` module implements a transport-independent lookup state machine: it validates signed peer records, caps the candidate shortlist at 256, schedules at most alpha=3 concurrent queries, tracks in-flight/queried/failed peers, and returns the nearest k=20 candidates. The local discovery routing table also caps concentration at two peer identities per IPv4 /24 or IPv6 /48 prefix. This is a coarse Sybil/eclipsing mitigation only; it is not proof of independent ownership or a substitute for stronger diversity scoring. The caller remains responsible for authenticated network requests, deadlines, bootstrap peers and passing responses to the state machine. These are experimental defaults, not proven global-scale settings.

DHT values are hints, not truth. Verify peer signatures, sequence, expiry, address policy and transport identity. Outbound dialing policy must reject loopback, link-local, private and otherwise disallowed destinations in public-network mode; local-network mode must be explicit. Current `PeerRecord` validation rejects unspecified and multicast addresses but still accepts loopback/private addresses, so this dialing-policy enforcement remains incomplete.

Artifacts are immutable and addressed by BLAKE3. Mutable names resolve through signed, sequence-numbered owner records with expiry and conflict rules. Verify content hashes and publisher signatures before use.

## AI Torrent data plane

Artifacts are chunked into independently verified pieces. Verify each piece before committing it to storage. Manifests commit to artifact size, piece size, piece hashes and root digest. Multiple peers can supply different pieces. Score peers using observed verified throughput, availability and protocol correctness, not self-reported reputation.

A model package is data, never executable authority. Model metadata, tokenizer files and weights are untrusted. Agent code is a separate, disabled-by-default capability.

## Agent Torrent control plane

Task manifests declare task ID, input hashes, required capabilities, resource ceilings, expiry and output contract. Task leases are signed, short-lived and bound to a worker identity. Workers must execute in OS-enforced sandboxes with no network or filesystem access by default. Capabilities are explicit, scoped, expiring and revocable. User approval is required for external side effects.

## Governance and security invariants

Protocol changes require a public specification, reference implementation, test vectors, interoperability tests and independent security review. Nodes adopt versions independently. Bootstrap peers are replaceable hints distributed through independent channels.

1. No plaintext private content on untrusted links.
2. No implicit peer trust.
3. No remote task execution without explicit capabilities and OS sandboxing.
4. No unbounded frame, record, queue, connection or storage allocation.
5. No DHT record is trusted without signature and expiry validation.
6. No artifact is trusted without cryptographic content verification.
7. No replayed request or stale mutable record may overwrite newer state.
8. No global user directory or single identity provider.
9. No silent protocol downgrade.
10. Security failures close the affected session without logging secrets.

## References

- QUIC v1 RFC 9000, TLS integration RFC 9001, HTTP/3 RFC 9114.
- Ed25519 RFC 8032 and X25519 RFC 7748.
- HPKE RFC 9180 for future recipient encryption.
- MLS RFC 9420 and architecture RFC 9750 for group coordination.
- BitTorrent BEP 5 as a deployed Kademlia-style DHT reference.
- libp2p hole-punching design for AutoNAT, relays and direct connectivity.

## Status warning

NMEP v1 is a prototype, not a production cryptographic certification. TCP artifact exchange now uses NMEP after the Noise identity binding and local trust check. The DHT has message and local service contracts plus a bounded iterative lookup state machine, but no live network query orchestration or global overlay. QUIC, MLS, HPKE, key rotation, distributed revocation, NAT traversal, canonical binary codec and external audit remain future work.
