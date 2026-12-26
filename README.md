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
```

## Current implementation
The current MVP implements local configuration, Ed25519 identity, signed artifact manifests, BLAKE3 integrity checks, and local content-addressed import. P2P networking, remote agent execution, sandbox workers, and native OS applications are not implemented yet. The OS matrix is a target, not a support claim.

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
