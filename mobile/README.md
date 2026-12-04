# kpenv Mobile — KMP / Android preview

The common Kotlin module implements strict protocol messages, frame limits,
credential identity and one-use session state. Android provides Jetpack Compose,
QR scanning, TLS/Keystore adapters and biometric credential protection. The CLI
remains Rust; both sides share [the v1 contract](../docs/protocol/PROTOCOL.md) and
JSON fixtures instead of sharing Rust through FFI.

User setup: [docs/MOBILE.md](../docs/MOBILE.md).

## Build

Open `mobile/` in Android Studio or use its bundled JDK. Validated locally with
JBR 25, Gradle 9.9.2, Kotlin 2.4.21, AGP 9.5.3, SDK 37.2 (app) and SDK 36 (shared).
Android minimum is API 30. `local.properties` may set `sdk.dir` and is ignored.

```sh
cd mobile
./gradlew :shared:jvmTest :androidApp:assembleDebug :androidApp:assembleDebugAndroidTest
./gradlew :androidApp:installDebug
```

The APK is `androidApp/build/outputs/apk/debug/androidApp-debug.apk`.
Shared iOS ARM64 targets can be enabled with `-PenableIos=true`; they require
Xcode/Kotlin Native downloads. No iOS app or security adapters are implemented.

## Implemented

- Pair PC and phone by temporary QR, TLS 1.3 and explicit PC-side confirmation.
- Pin identities by SHA-256 of SPKI; mobile private identity stays in Keystore.
- Register multiple KDBX passwords by PC identity + vault UUID.
- Store passwords under independent AES-GCM keys requiring strong biometric
  authentication per operation. No plaintext getter for display/logging.
- Review a request, approve with fingerprint or reject. Deliver over the existing
  authenticated session; acknowledge reception and never resend automatically.
- List/remove PC authorizations and vault credentials. Backup is disabled and
  FLAG_SECURE protects screens. Leaving the app cancels pending operations.
- Foreground Android NSD discovery lists current requests from paired PCs addressed
  to this phone. It stops on leaving the app; there are no notifications or
  background services. QR remains a fallback.
- Native TLS, NSD and biometric access are Android-specific; common hint validation
  and protocol code can be reused by the future iOS client.

## Android interface

The Compose interface has three destinations: **Inicio** for requests and QR,
**Bóvedas** for registered credentials, and **Equipos** for trusted computers.
First-run setup explains pairing and registration. Manual QR entry is under
**Pegar contenido del QR** on Inicio. Verified requests show the destination PC,
vault and a monotonic countdown; approval disables repeat taps. Local removal
requires confirmation. The visual style uses Dropbox’s core blue (`#0061FE`), Coconut (`#F7F5F2`)
and Graphite (`#1E1919`), with rectangular buttons, restrained borders and blue
navigation accents (reference: https://brand.dropbox.com/color). The interface
follows the system light/dark appearance,
allows scrolling and constrains content width on larger displays.

Presentation code is in `MobileScreen.kt` and `MobileTheme.kt`; network,
biometric and credential operations remain in the existing adapters.
`ScreenDesignTest` uses fictitious metadata, never credentials, to check first-run
controls, navigation, deletion confirmation and single approval. Its five PNG
previews are written to the app's external `files/design-previews/` directory.
The real app retains `FLAG_SECURE`; previews use only the instrumentation host.
Gradle may uninstall the app after testing, so run instrumentation directly when
collecting those previews.

## Tests

`shared:jvmTest` executes session tests and the same JSON fixtures as Rust.
Standard instrumented UI/biometric tests:

```sh
./gradlew :androidApp:connectedDebugAndroidTest \
  -Pandroid.testInstrumentationRunnerArguments.class=dev.kpenv.mobile.StageOneTest,dev.kpenv.mobile.BiometricStoreTest
```

Use an unlocked **disposable** emulator with a PIN and enrolled fingerprint.
During biometric tests, send sensor events via the emulator controls or
`adb -s SERIAL emu finger touch 1`. `BiometricStoreTest` skips if strong biometrics
are unavailable; a skipped result does not validate biometric storage. Never
change a personal emulator's PIN to run the tests.

The host-driven interoperability test uses only generated fake passwords/KDBX
files. On macOS, build the Rust CLI, fixture example and both APKs first:

```sh
cargo build --locked --bin kpenv --example create_mobile_test_vaults
python3 mobile/scripts/interop.py \
  --adb "$ANDROID_HOME/platform-tools/adb" \
  --serial emulator-5556 --bind 192.168.1.20
```

Pass an assigned private LAN address for this Mac. The test uses `/usr/bin/script`
for PC confirmation/manual prompts, creates disposable files in a temporary
directory and installs the debug APKs on the selected emulator. It automatically
sends simulated fingerprint events. Do not target a physical/personal device.
The direct instrumentation class `LanInteropTest` skips without host-provided
connection hints; use the host script for meaningful interoperability coverage.

## Results verified on 2026-12-03

- 32 Rust tests, Clippy and formatting pass, including trusted/untrusted/absent client TLS keys,
  profile selection, migration and inherited local factors.
- 9 Kotlin/JVM tests pass, including the same 11 JSON fixtures consumed by Rust.
- 10 Android discovery, QR, UI and biometric instrumentation tests pass without skips.
- Android UI workflow paired with a real Rust CLI, registered and unlocked two
  KDBX files with different passwords; one also required a PC-local key file.
- Timeout fallback obtained a password through the PC terminal and closed its
  listener. Without a terminal the command failed clearly. Rejection cancelled;
  credential unavailable selected the manual fallback.
- Tests used an API 37.0 ARM64 emulator with simulated strong fingerprint. These
  results do not establish hardware security, physical YubiKey access, iOS support
  or native Windows/Linux behavior. Extended security validation remains stage 6.

Reports: `shared/build/reports/tests/jvmTest/`, plus Gradle connected-test reports
when using the Gradle runner. The host script reports each real interoperability
stage explicitly and checks final CLI secret output without printing passwords.

## Scanner fix — 0.2.1-mobile-preview

The scanner uses ZXing Android Embedded locally, not the system camera app's QR
reader. It now alternates normal/inverted decoding for light/dark terminal themes,
accepts sensor orientation instead of forcing landscape, uses a square viewfinder
and displays cancellation/permission status near the top of the main screen.

Seven scanner/UI instrumentation tests passed on the emulator: camera preview
startup, sensor/mixed-mode configuration, dense normal/inverted/rotated QR decode,
a regression reproducing the old normal-only failure, and the existing UI checks.
A physical camera reading the user's actual display still requires verification.

The CLI also accepts `--qr-output image.svg` for pairing, registration and unlock
connection hints. This is the reliable alternative when a terminal font inserts
gaps between Unicode block rows; scanner polarity changes cannot repair lost
finder-pattern continuity in the displayed image.

## Foreground discovery — 0.3.0-mobile-preview

The CLI advertises only while its worker is waiting. Android lists offers and
verifies TLS when **Ver solicitud** is selected; approval still requires a
fingerprint. Update both CLI and APK. No re-pairing is needed for existing keys.

Tests: `DiscoveryTest` validates real platform NSD registration/resolution,
recipient/paired-PC filtering and stop/clear behavior. Shared tests validate the
hint schema and expiry; a common target-tag fixture is checked by Rust and Android.

On macOS, verify actual worker publication and withdrawal through native Bonjour:

```sh
python3 mobile/scripts/discovery_smoke.py --bind 192.168.1.20
```

The full disposable Android/CLI workflow supports `--discovery`; this passes no
unlock QR or endpoint to Android. The app must discover each real worker, select
it in the UI, verify TLS and approve with simulated fingerprint:

```sh
python3 mobile/scripts/interop.py --adb "$ANDROID_HOME/platform-tools/adb"   --serial emulator-5556 --bind 192.168.1.20 --discovery
```

The test was exercised with two different KDBX passwords and a local key-file
factor, plus manual timeout, rejection and unavailable-credential cases. Confirm
discovery on the physical phone and intended LAN as network multicast policies
vary. These tests do not establish every stage-6 security/hardware guarantee.
