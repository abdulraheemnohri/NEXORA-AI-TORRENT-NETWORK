# NEXORA AI-TORRENT NETWORK

Cross-platform decentralized AI artifact and autonomous-agent distribution project. See the repository architecture in this README and the detailed docs.

## Build
Install Rust stable, then run `cargo build --release`.

## Quick start
```sh
cargo run -- init
cargo run -- config validate
cargo run -- identity create
cargo run -- identity show
cargo run -- store add ./your-model.gguf
cargo run -- manifest create ./your-model.gguf --name sample-model --format GGUF
cargo run -- manifest verify artifact.manifest.json ./your-model.gguf
cargo run -- node status

# Enable networking in nexora.toml, then create a persistent Noise identity on first node start
cargo run -- node listen --bind 0.0.0.0:9443

# On the connecting node, explicitly approve the remote Ed25519 public key first
cargo run -- trust allow <REMOTE_PUBLIC_KEY_HEX>
cargo run -- node connect 192.0.2.10:9443 --hash <BLAKE3_ARTIFACT_HASH> --output model.gguf

# Local piece-transfer manifest and verification (no network required)
cargo run -- transfer create ./your-model.gguf --output model.transfer.json
cargo run -- transfer verify model.transfer.json ./your-model.gguf
cargo run -- transfer resume-init model.transfer.json --output model.resume.json
cargo run -- transfer resume-status model.transfer.json model.resume.json
```

## Test
```sh
cargo fmt --all
cargo clippy --all-targets --all-features
cargo test
```

## Current implementation
The MVP implements local configuration, Ed25519 identity, signed artifact manifests, BLAKE3 integrity checks, local content-addressed import, a local AI-Torrent transfer core, capability-grant checks, quota accounting, and a deterministic piece scheduler, and a local server-side exchange request handler that serves verified manifests and pieces with per-peer request quotas. The exchange service is connected to bounded Noise XX/TCP sessions through signed Ed25519 identity binding and explicit local trust authorization. The outbound client supports ping, manifest and verified piece retrieval. Resumable failover downloads can use an ordered set of authenticated peers. Signed peer advertisements, an XOR-distance routing table with coarse subnet diversity, and a bounded iterative Kademlia lookup state machine provide the current local discovery layer; authenticated live DHT queries and peer bootstrap are still pending. The transfer core builds piece manifests, validates individual pieces, verifies completed artifacts, writes verified pieces to disk, and tracks resumable progress. See [Transfer Protocol](docs/TRANSFER_PROTOCOL.md), [Runtime Components](docs/RUNTIME_COMPONENTS.md), [Exchange Service](docs/EXCHANGE_SERVICE.md), [Node Operations](docs/NODE_OPERATIONS.md), and [Native Builds](docs/NATIVE_BUILDS.md).

A bounded TCP P2P exchange path is implemented, with persistent Noise identity files, explicit peer trust commands, signed session identity binding, inbound node listener, outbound authenticated client, and resumable verified failover downloads. Signed peer advertisements, an XOR routing table, DHT message/service primitives and a bounded iterative Kademlia lookup state machine are present. Live authenticated query orchestration, automated bootstrap, record replication, anti-eclipse routing, parallel transfers, remote agent execution, sandbox workers, and native OS applications remain incomplete. The OS matrix is a target, not a support claim.

## Architecture
Two protocols share one Rust core:
- AI-TORRENT distributes models, adapters, datasets, and authorized artifacts.
- AGENT-TORRENT distributes signed agent descriptors, skills, and task manifests.

No mandatory cloud service is planned. Network features remain disabled by default. Enable them explicitly in nexora.toml only after reviewing the security configuration and approving peer identities.

## Settings
Copy `config/nexora.example.toml` to `nexora.toml`. Local UI/download/privacy defaults are in `settings/defaults.toml`. Keep identity keys and local config private.

## Platform strategy
Rust core with initial platform build/service templates for Windows, Linux, macOS, Android, iOS, BSD and embedded Linux. Native desktop/mobile UIs, platform lifecycle integration and signed packaging remain incomplete. See `docs/PLATFORM_SUPPORT.md`.

## Safety
Downloaded content is never executed automatically. Remote tasks require sandboxing and explicit permissions. Distribute only artifacts you are authorized to share.

## No GitHub Actions
This project intentionally contains no GitHub Actions workflow files.

## Network protocol and scale architecture

- [NEXORA Network Protocol Suite v0.1](docs/NEXORA_NETWORK_PROTOCOL.md)
- [Trillion-identity decentralized architecture](docs/TRILLION_SCALE_ARCHITECTURE.md)
- NMEP v1 signed envelope reference implementation: `src/protocol.rs`; authenticated fragmented TCP application channel: `src/nmep_session.rs`; DHT envelope codec: `src/dht.rs`; iterative lookup state machine: `src/kademlia.rs`.

These are experimental designs. The trillion-identity target is an architecture goal, not a measured capacity claim. Live global DHT, NMEP integration into discovery and agent protocols, QUIC, NAT traversal, distributed revocation and external security review remain incomplete.
