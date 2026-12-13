# PryWarp Android

Personal Android application for local per-domain and per-app network routing (`VpnService`, user-space `mihomo` core).

## Releases

Download the latest build from [Releases](https://github.com/pryanus/PryWarp-WARP-for-Android/releases/latest):

- `*-arm64.apk` — 64-bit Android devices (`arm64-v8a`, Android 8.0+)
- `*-universal.apk` — universal build (`arm64-v8a` + `armeabi-v7a`)

## Build from source

Requirements: Go 1.24+, `gomobile`, JDK 17, Android SDK 35, Android NDK 27, Gradle 8.11+.

```bash
cd core
go test ./...
gomobile bind -target="android/arm64,android/arm" -androidapi 26 -tags "with_gvisor,cmfa" -ldflags "-s -w" -o ../app/libs/prywarpcore.aar .

cd ..
gradle testDebugUnitTest lintRelease assembleRelease
```

## Privacy & Credits

- Local-only operation; no analytics or telemetry (see [PRIVACY.md](PRIVACY.md)).
- Built with [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo), [google/gvisor](https://github.com/google/gvisor), `gomobile`, and Jetpack Compose.
