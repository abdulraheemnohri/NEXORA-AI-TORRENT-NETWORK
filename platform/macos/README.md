# macOS integration

Build the native CLI and libraries with `bash scripts/build-macos.sh`. A launchd user-agent template is provided at `platform/macos/com.nexora.node.plist`.

The template binds to loopback by default and is not enabled automatically. Review the plist, config path, file permissions and firewall policy before loading it.

Not yet included: signed/notarized .app bundle, menu-bar UI, Keychain integration, hardened runtime configuration or automatic updater.
