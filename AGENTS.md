# AGENTS.md — fdroidserver-rs

Run everything from this repository root (`/home/amartinper/fdroidserver-rs`).

## Layout and ownership

- `crates/fdroidserver-index`: `index-v2`, `index-v1`, `entry.json`, diffs.
- `crates/fdroidserver-repo`: repo materialization, atomic snapshots, `entry.jar` signing, `NativeJarSigner`.
- `crates/fdroidserver-apk`: native signature verification and build sandbox. It re-exports `aapt2-rs`; it does **not** own manifest/resources parsing anymore.
- `crates/fdroidserver-build`: bubblewrap build boundary.
- `crates/fdroidserver-adb`, `-mirror`, `-signer`, `-cli`, `purity-check`.
- `crates/fdroidserver-cli/src/main.rs` is a ~6k-line monolith containing every command handler. Search by command name before creating new modules.
- `apksigner-rs` and `aapt2-rs` are **separate Git repos** under `~/apksigner-rs` and `~/aapt2-rs`. Do not add signing/crypto or AXML/`resources.arsc` parsing back into this workspace; fix them in their repos.
- `NeoStore/backend` consumes `fdroidserver-*` by path. Re-run `cargo check --workspace` there after changing public APIs.

## Required verification

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo run -q -p purity-check -- --root .
cargo test --workspace
```

Single suite/package:

```sh
cargo test -p fdroidserver-cli --test checkupdates
cargo test -p fdroidserver-apk --test real_apk
```

The purity check must stay green with an **empty** `purity-allowlist.txt`. It allows only `git`, `rsync`, `gpg`, `sh` and `bwrap`; no Java/Android SDK tools or `.py` files may be added to `crates/*/src`.

## Tests need real fixtures

Most integration tests silently skip unless these are set:

```sh
FDROIDSERVER_TEST_APK=/home/amartinper/Proyectos/NeoLists/android/app/build/outputs/apk/release/app-release.apk
FDROIDSERVER_AAPT2=$HOME/Android/Sdk/build-tools/34.0.0/aapt2
FDROIDSERVER_APKSIGNER=$HOME/Android/Sdk/build-tools/34.0.0/apksigner
FDROIDSERVER_KEYTOOL=/usr/bin/keytool
FDROIDSERVER_TEST_JAVAC=/home/amartinper/.local/opt/jdk17/bin/javac
FDROIDSERVER_TEST_JARSIGNER=/home/amartinper/.local/opt/jdk17/bin/jarsigner
FDROIDSERVER_TEST_KEYSTORE=/home/amartinper/NeoStore/backend/target/m0/repo-signing.p12
FDROIDSERVER_TEST_STOREPASS=m0-test-password
FDROIDSERVER_TEST_KEY_ALIAS=neostore-m0
```

Published crates are Git dependencies pinned in `Cargo.lock`. After changing `apksigner-rs`/`aapt2-rs`, push them, then update the SHA:

```sh
SHA=$(git ls-remote https://github.com/alexis900/apksigner-rs refs/heads/main | awk '{print $1}')
CARGO_NET_GIT_FETCH_WITH_CLI=true cargo update -p apksigner-rs --precise "$SHA"
```

Do the same for `aapt2-rs`. Never run a blanket `cargo update`.

## Signing and HSM

- `apksigner-rs` owns JAR/APK signing, PKCS#12, ECDSA and PKCS#11. `fdroidserver-repo::NativeJarSigner` is the in-process JAR signer.
- `signapk` with a PEM key signs v1+v2+v3; with `--hsm-*` it signs v2/v3 only (minSdk 24+).
- PEM/PKCS#12 wins over HSM when both are configured in `signindex`, `publish`, `nightly` and `fdroidserver-signer`.
- HSM curves: RSA, ECDSA P-256/P-384/P-521. P-384/P-521 use APK algorithm `0x0202` (SHA-512).
- SoftHSM tests use `SOFTHSM2_CONF`, `FDROIDSERVER_HSM_*`, plus `FDROIDSERVER_HSM_EC_*`, `FDROIDSERVER_HSM_P384_*`, `FDROIDSERVER_HSM_P521_*`. They skip when unset; a green `cargo test` without these does **not** exercise HSM paths.

## Command behavior worth knowing

- `update`: requires `--address` unless `--icons` (resize `icons*` and exit) or `--create-key` (writes native `keystore.pem` + `keystore.cert.pem`) returns early. `--create-metadata`, `--delete-unknown`, `--rename-apks` are functional.
- `build`: runs the source scanner before recipe steps; use `--skip-scan` for fixtures containing prebuilt libraries. `--scan-binary` scans the built APK. The sandbox is on by default; disable with `--no-sandbox` or `FDROIDSERVER_BUILD_SANDBOX=off`.
- `deploy`: uses `rsync --checksum` by default (`--no-checksum` opts out); supports `servergitmirrors` / `--git-mirror` and force-pushes `master` or `index_only`.
- `mirror`: the URL is the F-Droid host root, not the repo itself. It fetches `{url}/repo/...`; `--archive` adds `{url}/archive/...`. Optional content is opt-in (`--src-tarballs`, `--build-logs`, `--pgp-signatures`, `--all`).
- `btlog`: `--url` performs `HEAD`/`ETag` polling and caches raw files outside the log; `--archive`, `index.xml` and `--git-remote` are supported.
- `checkupdates`: HTTP, git `Tags`, `RepoManifest`, `--auto`/`--autoonly`, `--commit`/`--merge-request`.
- `import`: local tree, `--url`/`--rev`, Flutter and React Native templates, Gradle/JNI/submodules flags, and `.fdroid.yml` when run inside a git worktree without arguments.
- `nightly`: `--ci` derives links from `GITHUB_REPOSITORY`/`GITHUB_SERVER_URL` or `CI_PROJECT_URL`; publication templates live in `.github/workflows/nightly-publish.yml` and `ci/gitlab-nightly.yml`.

## Constraints

- Never commit keys, keystores, certificates or secrets (`*.pem`, `*.p12`, `keystore*`).
- Conventional Commits; do not commit or push unless the user asks.
- `git`, `rsync`, `gpg`, `sh` and `bwrap` are intentionally external; do not wrap them in new abstractions or purity exemptions.
- CI lives in `.github/workflows/ci.yml` (format, clippy, purity, tests) and `nightly*`. `tests/parity_options.rs` asserts the upstream CLI option surface.
