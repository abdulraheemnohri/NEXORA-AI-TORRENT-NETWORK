# iOS integration

On macOS with Xcode and Rust targets installed:

```sh
bash scripts/build-ios.sh
```

Targets: aarch64 device, aarch64 simulator and x86_64 simulator. The Rust library exports the C ABI in `include/nexora.h`.

Not yet included: SwiftUI application, module map, Swift wrapper, app entitlements, background transfer integration, signing or App Store packaging. iOS background execution must follow Apple's permitted background APIs.
