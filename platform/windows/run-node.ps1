param(
  [string]$Config = ".\nexora.toml",
  [string]$Bind = "127.0.0.1:9443"
)
$ErrorActionPreference = "Stop"
if (-not (Test-Path $Config)) {
  throw "Configuration not found: $Config. Run nexora.exe --config $Config init first."
}
Write-Host "Starting NEXORA node on $Bind. Stop with Ctrl+C."
& .\target\release\nexora.exe --config $Config node listen --bind $Bind
if ($LASTEXITCODE -ne 0) { throw "NEXORA node exited with code $LASTEXITCODE" }
