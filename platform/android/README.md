# Android integration

Build the Rust core shared library from macOS or Linux with Android NDK installed:

```sh
cargo install cargo-ndk
export ANDROID_NDK_HOME=/path/to/android-ndk
bash scripts/build-android.sh
```

Targets: arm64-v8a, armeabi-v7a and x86_64.

The output is `libnexora.so`. The stable C ABI is declared in `include/nexora.h` and currently exposes ABI version, version string, TOML validation and BLAKE3 hashing.

Not yet included: Android Studio project, Kotlin/Compose screens, JNI registration, foreground service, Android Keystore bridge, SAF file picker, APK packaging or Play signing. Do not treat the shared library build as an Android app.
