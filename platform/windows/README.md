# Windows 10/11 adapter

Target architectures: x86_64-pc-windows-msvc and aarch64-pc-windows-msvc.

Planned: Windows Service host, named-pipe control endpoint with ACLs, DPAPI/CNG key protection, firewall integration with user consent, signed installer. Current Rust CLI/core is portable but the service wrapper is not implemented. Build with the stable MSVC Rust toolchain.
