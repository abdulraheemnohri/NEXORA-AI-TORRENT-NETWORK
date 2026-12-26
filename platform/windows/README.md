# Windows integration

Build the CLI and native library with:

```powershell
./scripts/build.ps1
```

Run a node in a console with:

```powershell
./platform/windows/run-node.ps1 -Config .\nexora.toml -Bind 127.0.0.1:9443
```

Not yet included: Windows Service Control Manager host, named-pipe management API, DPAPI/CNG key-store integration, GUI, MSIX installer or code signing. Protect the identity directory with a restrictive Windows ACL.
