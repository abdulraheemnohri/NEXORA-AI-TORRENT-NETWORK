# NEXORA AI-TORRENT NETWORK

A decentralized, cross-platform network for distributing AI models, agent packages, skills, datasets, and verifiable agent tasks over peer-to-peer connections.

**Status:** Initial architecture specification. This repository currently contains only a minimal README; the platform matrix below is a target, not a claim that all adapters are implemented.

## Vision

Two interoperable protocols share one portable Rust networking core:

- **AI-TORRENT:** content-addressed distribution of AI models, adapters, datasets, runtime packages, and authorized artifacts.
- **AGENT-TORRENT:** discovery, publication, delegation, execution, and verification of agent tasks, skills, and workflows.

No central hosting service is required. Bootstrap peers, relays, indexes, and optional coordination services may be operated by users or communities, but remain replaceable and non-authoritative.

## Universal operating-system support

| Platform | Target integration | Important constraints |
|---|---|---|
| Windows 10/11 x64 and ARM64 | Native service, CLI, desktop UI | Windows Service, named pipes, firewall-aware networking |
| Linux x64/ARM64 | systemd/OpenRC daemon, CLI, desktop UI | distro packaging, namespaces/seccomp where available |
| macOS Intel/Apple Silicon | launchd helper, signed app | notarization, sandbox and background-task limits |
| Android | Kotlin/Compose app + Rust JNI library | foreground service, scoped storage, battery/network policy |
| iOS/iPadOS | Swift app + Rust FFI library | background transfer and execution limited by Apple APIs |
| ChromeOS | Android app and/or Linux package | device and policy dependent |
| FreeBSD | portable daemon + CLI | jail and service integration |
| OpenBSD / NetBSD | portable core + CLI | platform-specific networking and sandbox adapters |
| Raspberry Pi OS | Linux ARM builds | low-memory and low-power profile |
| Embedded Linux / OpenWrt | headless Rust daemon | feature-reduced build and strict resource limits |

### Support tiers

- **Tier 1:** Windows, mainstream Linux, macOS, Android.
- **Tier 2:** iOS/iPadOS, ChromeOS, FreeBSD.
- **Tier 3:** OpenBSD, NetBSD, embedded Linux/OpenWrt and other POSIX-like systems.

A platform becomes supported only after CI builds, integration/network tests, packaging, and lifecycle tests pass. OS policies can restrict background work; the application must respect those limits.

## Architecture

    Native UI / CLI / OS Service
                |
         Platform Adapter
                |
          NEXORA Rust Core
                |
       +--------+---------+
       |                  |
    AI-TORRENT        AGENT-TORRENT
    artifact store    agent identities
    piece exchange    task protocol
    model registry    skill registry
       |                  |
       +--- Shared P2P ---+
                |
      libp2p / DHT / QUIC / TCP
                |
      Content-addressed storage
                |
      OS sandbox / permission broker
                |
      Optional local AI runtimes

### Core principles

1. Portable Rust protocol logic; no UI or OS assumptions in protocol crates.
2. Thin native adapters for services, storage, notifications, permissions, and lifecycle.
3. Offline-first operation and local metadata.
4. No mandatory cloud, hosted database, paid API, or central server.
5. Verify artifact bytes and publisher provenance before use.
6. Approval-controlled autonomy for sensitive actions.
7. Downloaded agent packages remain inert data until explicitly installed and authorized.

## AI-TORRENT

Distributes:
- GGUF, SafeTensors, ONNX, and registered model formats.
- LoRA/adapters, tokenizer assets, metadata, and runtime bundles.
- Datasets and embeddings where redistribution is permitted.
- Applications and skill artifacts.

Required features:
- Content-addressed manifests and piece hashes.
- Parallel peer exchange, rarity-aware scheduling, resume, seeding, bandwidth limits.
- Publisher signatures and version lineage.
- Optional encrypted private swarms.
- License, provenance, dependency, and compatibility metadata.
- Disk-space reservation and integrity verification.
- Model-aware piece priorities without assuming arbitrary partial models are loadable.

Manifests must define protocol version, artifact ID, name/version, format, total size, piece size, piece hashes or Merkle root, publisher key, signature, license, provenance, dependencies, and compatibility constraints.

## AGENT-TORRENT

Distributes and coordinates:
- Agent descriptors and signed skill packages.
- MCP/tool manifests and workflow definitions.
- Task advertisements, capability requirements, acceptance, leases, heartbeats, results, and verification receipts.

Task lifecycle:
1. Publish a signed task manifest.
2. Discover peers advertising compatible capabilities.
3. Negotiate a bounded lease and resource budget.
4. Verify identity, package provenance, and policy.
5. Execute in an isolated worker with explicit capabilities.
6. Return a signed result and execution receipt.
7. Verify output using task-specific checks.
8. Record local history and optionally publish privacy-preserving reputation events.

Reputation is an abuse signal, not a replacement for signatures, sandboxing, or result verification. No cryptocurrency or token is required.

## Initial protocol namespaces

- /nexora/discovery/1.0.0
- /aitorrent/manifest/1.0.0
- /aitorrent/piece/1.0.0
- /agenttorrent/identity/1.0.0
- /agenttorrent/task/1.0.0
- /agenttorrent/result/1.0.0

Message families: HELLO, IDENTITY_ANNOUNCE, PEER_DISCOVER, CONTENT_ANNOUNCE, MANIFEST_REQUEST/RESPONSE, PIECE_REQUEST/RESPONSE, TASK_PUBLISH, TASK_ACCEPT/REJECT, TASK_HEARTBEAT, TASK_RESULT, TASK_VERIFY, and IDENTITY_REVOKE.

Wire schemas must be versioned, bounded, canonicalized before signing, and define framing, limits, timeouts, replay protection, negotiation, error codes, and compatibility rules.

## Security model

- Ed25519 identities and signed canonical manifests.
- BLAKE3 or SHA-256 content integrity; algorithm identifiers are explicit.
- QUIC/TLS transport security plus independent peer identity authentication.
- Replay protection, bounded messages, rate limits, and connection quotas.
- Sandboxed execution with least privilege; deny network and filesystem access by default.
- OS permission broker for filesystem, network, device, and process capabilities.
- OS keychain/keystore integration for secrets.
- Revocation and blocklists, with no claim of instant global revocation.
- Never automatically execute downloaded binaries, scripts, MCP servers, or agent packages.
- Distribute only content the publisher is authorized to share.

## Proposed workspace

    crates/
      protocol-types/    shared versioned schemas
      identity/          keys, signatures, identity documents
      content-store/     content addressing and verified storage
      p2p/               transports, peer discovery, DHT
      aitorrent/         artifact manifests and piece exchange
      agenttorrent/      agent discovery and task protocol
      scheduler/         download and task scheduling
      policy/            permissions and approvals
      sandbox/           platform sandbox abstraction
      runtime-adapters/  optional model/agent runtimes
      storage/           SQLite metadata and migrations
      observability/     logs, metrics, trace events
    apps/
      cli/
      daemon/
      desktop/
      android/
      ios/
    platform/
      windows/
      linux/
      macos/
      android/
      ios/
      freebsd/
    docs/

## Recommended technology

- Core/daemon: Rust stable and Tokio.
- P2P: libp2p with DHT and negotiated transports.
- Serialization: CBOR with explicit schema/version rules.
- Identity: Ed25519; content hashes: BLAKE3 with algorithm agility.
- Storage: SQLite metadata plus content-addressed files.
- Desktop: Tauri; daemon remains independently usable.
- Android: Kotlin + Jetpack Compose + Rust JNI + foreground service.
- iOS: SwiftUI + narrow Rust FFI, respecting background limits.
- CLI: Rust with structured output.
- Optional AI runtimes: llama.cpp, Ollama, LiteRT-LM, ONNX Runtime.

Dependencies must be feature-gated so headless and embedded builds can omit UI and heavy runtime integrations.

## Roadmap

### P0 — Specification and repository foundation
- Freeze threat model, terminology, protocol versioning, and compatibility policy.
- Add Rust workspace, formatting/linting, tests, CI, and security policy.
- Define canonical manifest and message schemas.

### P1 — Portable P2P foundation
- Identity, peer discovery, transport negotiation, and content store.
- Two-node and multi-node integration tests.
- Network interruption, hostile peer, and corrupted-piece tests.

### P2 — AI-TORRENT MVP
- Signed manifests, piece exchange, resume, seeding, and CLI.
- Model metadata and license/provenance display.
- Local runtime registration; no automatic model execution.

### P3 — AGENT-TORRENT MVP
- Agent descriptors, skill packages, task lifecycle, leases, signed results.
- Local worker, sandbox policy, approval broker, and audit receipts.

### P4 — Cross-platform adapters
- Windows, Linux, macOS, and Android first.
- Then iOS/iPadOS, BSD, ChromeOS, and embedded Linux.
- Build, package, lifecycle, and networking test matrix per OS.

### P5 — Interoperability and hardening
- Independent implementation tests and fuzzing.
- Protocol conformance suite, security audit, reproducible builds, signed releases.
- Release only after declared support tiers pass acceptance criteria.

## Development rules

- Keep protocol logic platform-independent.
- Compilation alone does not establish OS support.
- No mandatory Docker, cloud account, hosted database, paid API, or central server.
- Never commit API keys, private keys, tokens, user data, model weights, or generated binaries.
- Do not auto-merge, publish releases, or perform destructive actions without explicit maintainer approval.
- Prefer small, testable changes with CI evidence.

## Current status

This README defines the architecture and planned roadmap. It does not claim that the listed features or OS adapters are already implemented. OS support must be reported only when verified by automated and device-level tests.
