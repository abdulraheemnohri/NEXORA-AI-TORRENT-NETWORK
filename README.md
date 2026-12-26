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

# Local piece-transfer manifest and verification (no network required)
cargo run -- transfer create ./your-model.gguf --output model.transfer.json
cargo run -- transfer verify model.transfer.json ./your-model.gguf
cargo run -- transfer resume-init model.transfer.json --output model.resume.json
cargo run -- transfer resume-status model.transfer.json model.resume.json
```

## Test
```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```

## Current implementation
The MVP implements local configuration, Ed25519 identity, signed artifact manifests, BLAKE3 integrity checks, local content-addressed import, a local AI-Torrent transfer core, capability-grant checks, quota accounting, and a deterministic piece scheduler, and a local server-side exchange request handler that serves verified manifests and pieces with per-peer request quotas. The exchange service is connected to bounded Noise XX/TCP sessions through signed Ed25519 identity binding and explicit local trust authorization. The outbound client supports ping, manifest and verified piece retrieval. Resumable failover downloads can use an ordered set of authenticated peers. Signed peer advertisements and an XOR-distance routing table provide a local discovery data layer; a live DHT overlay and peer bootstrap network are still pending. The transfer core builds piece manifests, validates individual pieces, verifies completed artifacts, writes verified pieces to disk, and tracks resumable progress. See [Transfer Protocol](docs/TRANSFER_PROTOCOL.md) and [Runtime Components](docs/RUNTIME_COMPONENTS.md) and [Exchange Service](docs/EXCHANGE_SERVICE.md).

A bounded TCP P2P exchange path is implemented, but a live DHT overlay, automated peer bootstrap, parallel multi-peer scheduling, remote agent execution, sandbox workers, and native OS applications are not implemented yet. The OS matrix is a target, not a support claim.

## Architecture
Two protocols share one Rust core:
- AI-TORRENT distributes models, adapters, datasets, and authorized artifacts.
- AGENT-TORRENT distributes signed agent descriptors, skills, and task manifests.

No mandatory cloud service is planned. Network features remain disabled until their transport and security controls are implemented.

## Settings
Copy `config/nexora.example.toml` to `nexora.toml`. Local UI/download/privacy defaults are in `settings/defaults.toml`. Keep identity keys and local config private.

## Platform strategy
Rust core with native adapters: Windows service, Linux daemon, macOS launchd helper, Android foreground service, iOS app constrained by Apple background APIs, plus BSD and embedded Linux profiles. See `docs/PLATFORM_SUPPORT.md`.

## Safety
Downloaded content is never executed automatically. Remote tasks require sandboxing and explicit permissions. Distribute only artifacts you are authorized to share.

## No GitHub Actions
This project intentionally contains no GitHub Actions workflow files.
