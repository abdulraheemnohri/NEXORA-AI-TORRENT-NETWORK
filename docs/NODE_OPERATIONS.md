# Node Operations

## Prerequisites

1. Build the Rust CLI with a current stable Rust toolchain.
2. Run `nexora --config nexora.toml init` or copy `config/nexora.example.toml`.
3. Create the Ed25519 application identity: `nexora identity create`.
4. Obtain each node's public key with `nexora identity show`.
5. On each node, explicitly allow the other node's public key using `nexora trust allow <PUBLIC_KEY_HEX>`.

Trust is local and directional: both nodes must approve each other independently. Never share the private identity key files.

## Enable the network

Networking is disabled by default. Set this in the local configuration only after reviewing exposure:

```toml
[network]
enabled = true
```

The first node start creates a persistent Noise X25519 identity at the configured `security.noise_identity_file`. On Unix-like systems the file is written with mode 0600. The Ed25519 identity and Noise identity are separate keys and both must be backed up securely.

## Listen

```sh
nexora node listen --bind 0.0.0.0:9443
```

Use a firewall to restrict inbound TCP access to intended peers. Do not expose the listener to the public internet without a deployment-specific threat review, rate limits and monitoring.

## Connect and download

```sh
nexora node connect 192.0.2.10:9443
nexora node connect 192.0.2.10:9443 --hash <64-character-lowercase-blake3-hash> --output model.gguf
```

The client authenticates the remote Noise static key using the signed Ed25519 session binding, checks the local trust database, then sends a ping. When an artifact hash is supplied, it retrieves and validates the transfer manifest and downloads verified pieces. The resume file is written beside the output using the `.resume.json` extension.

The current CLI uses one peer connection per download. The library download engine accepts multiple authenticated clients and retries failed pieces across them, but automatic peer discovery and parallel piece scheduling are not yet wired into the CLI.

## Trust administration

```sh
nexora trust allow <PUBLIC_KEY_HEX>
nexora trust block <PUBLIC_KEY_HEX>
nexora trust revoke <PUBLIC_KEY_HEX>
nexora trust list
```

Revocation is terminal in the current trust API. A blocked or revoked peer cannot serve or request exchange data.

## Operational limitations

- DHT records and message handlers exist, but live DHT routing/bootstrap is not connected to the TCP listener.
- Agent descriptors, task manifests and leases are signed metadata only; remote code execution is not implemented.
- The listener uses bounded worker threads and a configured I/O timeout; production deployments still need platform service supervision and operational monitoring.
- Network access is never enabled automatically.
