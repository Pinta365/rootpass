# rootpass: the Android app

`apps/android` is the Android client (package `guru.k56.rootpass`, debug builds `guru.k56.rootpass.debug`,
Android 11 / API 30 and newer). It runs the Rust core through UniFFI (`crates/rootpass-ffi`), keeps the device half
`D` under an Android Keystore key behind biometrics or the screen lock ([DEV-4]), syncs with rootpassd
(`https://pass.56k.guru` by default) and fills logins, cards, identities and one-time codes through the Android
Autofill Service ([CLI-9]). Test builds only: no real passwords before the external review (issue #4).

## Build

Needs the Android SDK (platform 37.2, build tools 37.0.0, NDK 30), JDK 17 or newer, the Rust targets
`aarch64-linux-android` and `x86_64-linux-android`, and `cargo-ndk`.

```bash
rustup target add aarch64-linux-android x86_64-linux-android
cargo install cargo-ndk --version 4.1.2 --locked
export ANDROID_HOME=~/Android/Sdk          # or wherever the SDK is
cd apps/android
sh scripts/build-rust.sh                   # the core for arm64 and x86_64, and its Kotlin binding, into app/generated
(cd ../.. && cargo build -p rootpass-ffi --release)   # the core for the host, for the JVM tests of the binding
./gradlew testDebugUnitTest lintDebug assembleDebug
```

`SyncFlowTest` runs the app's sync against a local rootpassd when `ROOTPASS_TEST_SERVER=http://127.0.0.1:<port>` and
`ROOTPASS_TEST_IDENTITY` (the output of `cargo run -p rootpass-ffi --example test_identity`) are set, as CI does.

Instrumented tests (`app/src/androidTest`) run on an emulator or a phone with a screen-lock PIN of `1234`:
`./gradlew -Pe2e connectedE2eAndroidTest`. The `e2e` build type (package `guru.k56.rootpass.e2e`, never shipped) also
allows http to `127.0.0.1`, so `EndToEndTest` can set up, unlock, save and sync against a rootcard dev host and
rootpassd forwarded with `adb reverse` (instrumentation arguments `rootcardHost`, `rootcardHandle`,
`rootcardPassword`, `rootpassServer`; skipped without them). With `rootcardFresh`, the URL of
`scripts/e2e-fresh.py` on the host, it ends by making a `fresh` rootcard instance and checks that the phone writes `R`
back after the user confirms ([RC-5]). They check the core through JNA on the device, direct sync's WebRTC between two WebViews, the Keystore key behind `D`
([DEV-4]: no export, user verification for every use, the system prompt answered with the PIN) and the setup screen.
CI's job `android-device` runs them on an API 36 x86_64 emulator, cold-booted each time. It is skipped only when a
change touches nothing but `apps/extension/`, `docs/`, `packages/`, `fuzz/` or top-level Markdown. With another PIN only the prompt test fails.

The release and `e2e` builds are minified with R8 (review A9): unused library code is removed, names are kept, and
`app/proguard-rules.pro` keeps the app's classes and JNA, which UniFFI's binding reaches by reflection. Because the
emulator tests run against the minified `e2e` build, they also check those rules; `app/proguard-e2e.pro` adds, for
that build only, the libraries the test APK calls into (AndroidX, Kotlin). A failing emulator run saves the
device's log as `logcat.txt` in the reports artifact. The release build is not
debuggable; the debug build is.

The APK is `app/build/outputs/apk/debug/app-debug.apk`. CI builds the same and uploads it as the artifact
`rootpass-android-debug` on every push to main.

**Dependency verification** (review CI2): Gradle checks every plugin and library it downloads against the SHA-256
in `gradle/verification-metadata.xml` and refuses one that differs or is not listed. After changing a version in
`gradle/libs.versions.toml` or the build files, regenerate the entries with the tasks CI runs, then review the diff:

```bash
./gradlew --write-verification-metadata sha256 testDebugUnitTest lintDebug assembleDebug lintRelease bundleRelease assembleRelease
./gradlew -Pe2e --write-verification-metadata sha256 assembleE2e assembleE2eAndroidTest
```

Gradle writes only the files of the machine it runs on; `aapt2` has one per system, and its macOS and Windows entries
were added by hand from Google's Maven repository. Update them with the version.

## Install a test build

1. Open the newest successful CI run on main (Actions → CI), download `rootpass-android-debug` and unzip it.
2. On the phone, open `app-debug.apk` and allow installing from that app when Android asks; or, with USB debugging,
   `adb install -r app-debug.apk`.
3. In rootpass: set up with your rootcard host, handle and password. Choose *Start a new rootpass*, or *Add this phone*
   to join a rootpass you have in the extension (approve the code there under Devices; a phone shows it as a QR code
   too, which another phone scans under Settings → Add a device), or *Recover with my kit*.
4. Settings → Autofill → *Turn on autofill* and choose rootpass. In Chrome, also turn on Settings → Autofill services
   → *Autofill using another service*; Firefox uses the system service directly.
5. To bring in passwords from another manager: Settings → Advanced settings → Import → *Choose export file* (Bitwarden, Proton Pass,
   KeePassXC, KeePass, Chrome, Edge or Firefox, unencrypted), then delete that file.

An APK signed with another key does not install over the old one: Android refuses, and uninstalling erases the
phone's rootpass data. Builds signed with one stable key (below) update in place.

## Signing

Every build is signed. Without a key of its own, Gradle signs debug builds with the machine's debug key, which differs
on every CI runner. CI signs only the release build on main with the project's key, so install the release APK
(`rootpass-X.Y.Z.apk` or the CI artifact `rootpass-android-release`) to update in place; a debug APK from CI is for a
quick test only. To set the key up:

1. **Create the key** once, on a computer you trust, and keep a backup offline (losing it means a fresh install on every
   phone):

   ```bash
   keytool -genkeypair -v -keystore rootpass.jks -storetype PKCS12 -alias rootpass \
     -keyalg RSA -keysize 4096 -validity 10000 -dname "CN=rootpass, O=rootcard"
   ```

   PKCS12 uses one password for the store and the key. RSA 4096 because Google Play App Signing takes RSA keys;
   10 000 days is past Play's minimum validity.
2. **Add it to CI** as secrets of the environment `android-signing`, never as repository secrets: a repository secret
   is readable by any workflow run of any branch in the repository, a pull request's included, while an environment
   secret is given only to a job the environment admits (review CI1). In Settings → Environments → `android-signing`
   (the first run on main creates it; or *New environment*):
   - *Deployment branches and tags*: *Selected branches and tags*, with the one rule `main`.
   - *Environment secrets*:
     - `ROOTPASS_ANDROID_KEYSTORE`: `base64 -w0 rootpass.jks`
     - `ROOTPASS_ANDROID_KEYSTORE_PASSWORD`: the password
     - `ROOTPASS_ANDROID_KEY_ALIAS`: `rootpass`

   Then delete the repository secrets of the same names (Settings → Secrets and variables → Actions). Only the CI job
   `android-release` uses the environment; it runs on pushes to main only, decodes the key into the runner's temp
   directory, signs, and deletes it. Pull requests build unsigned: their debug APK carries the runner's own debug key. Locally, set the environment
   variables `ROOTPASS_KEYSTORE` (path), `ROOTPASS_KEYSTORE_PASSWORD`, `ROOTPASS_KEY_ALIAS` and, if different,
   `ROOTPASS_KEY_PASSWORD`; `./gradlew assembleRelease` then also signs the release APK.
3. **Check** an APK: `apksigner verify --print-certs app-debug.apk` shows the certificate digest; publish that digest
   with releases so users can compare.

**One key for several apps.** Android lets one key sign several apps, and it is technically fine to reuse the key of
another app (for example an earlier app of the owner's). It also ties them together: whoever gets the key can ship an
update of every app it signs, and apps from one signer can be granted each other's signature permissions. For a
password manager a key of its own is the safer choice. On Google Play, Play App Signing keeps a separate app signing
key per app and the developer only holds an upload key, so reuse matters little there. To let Play builds update
the CI test builds in place (same package and signature), give Play this key as the app signing key when the app is
created there ("Use a different key" → export with Google's PEPK tool) and register a separate upload key; if Play
generates its own app signing key, Play builds and CI builds of the same package cannot replace each other. Debug
builds use the package `guru.k56.rootpass.debug`, so they never collide with a Play install; F-Droid signs with its own key
unless the build is reproducible.

**Release bundle for Play.** On main, the CI job `android-release` runs `bundleRelease` and `assembleRelease`, verifies
both signatures and uploads the artifact `rootpass-android-release` (`app-release.aab` for Play, `app-release.apk`
for sideloading). `versionCode` is the CI run number (`ROOTPASS_VERSION_CODE`, 1 locally), so every bundle can be
uploaded over the previous one; `versionName` is the workspace version. Without the secrets the job fails, so a
main without a signed build is visible. Upload the `.aab` in Play Console (internal testing first); if Play holds this key as the app signing key and
no separate upload key is registered, the bundle is accepted as signed.

## How it fits together

| File | Role |
|---|---|
| `Vault.kt` | The unlocked state ([CLI-3]): unlock, items, sync, devices, enrollment approval, a new kit or store key ([KIT-4], [ROT-3]), export; idle lock |
| `Setup.kt` | New rootpass with the kit shown and confirmed ([KIT-2]), join through the mailbox, recovery with the kit |
| `RootcardClient.kt` | The rootcard sign-in: HTTP here, verification and signatures in the core |
| `DeviceHalf.kt` | `D` under the Keystore key, opened by the system prompt with a `CryptoObject` |
| `Sync.kt` | rootpassd client and the sync of [CLI-8], a port of the extension's `sync.js` |
| `Items.kt`, `Totp.kt` | Item fields (docs/ITEMS.md), origin matching ([ITM-4]), generator, TOTP codes |
| `peer/` | Direct sync ([PER-1]–[PER-4]): WebRTC in a hidden WebView running `assets/rtc.html` (it only moves frames), the link protocol and signals in Kotlin |
| `autofill/` | Field detection, the Autofill Service, Digital Asset Links for apps, the screen that returns a dataset and the save screen ([CLI-9]) |
| `Db.kt` | App-private files under `noBackupFilesDir`, replaced atomically; no cloud backup or device transfer |
