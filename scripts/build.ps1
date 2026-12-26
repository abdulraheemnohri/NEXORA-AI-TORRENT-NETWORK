$ErrorActionPreference = "Stop"
cargo build --release
if ($LASTEXITCODE -ne 0) { throw "Rust build failed" }
Write-Host "NEXORA Windows binary: target/release/nexora.exe"
Write-Host "Native libraries: target/release/nexora.dll and nexora.lib (toolchain dependent)"
