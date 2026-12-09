# fdroidserver-rs

An F-Droid repository engine written in Rust. It generates `index-v2.json`,
`entry.json`, a signed `entry.jar`, incremental diffs and `index-v1.json` from
verified APKs.

It is not a complete clone of `fdroidserver` yet. It implements the repository
and publishing workflow, plus `update`, `build`, `install`, `deploy`, `server`,
`verify`, `search`, `lint` and `signindex` commands. See
[coverage](#coverage), the
[parity audit](docs/parity-audit-2.4.6.md), the
[architecture map](docs/architecture.md) and the
[100% Rust tracking issue](https://github.com/alexis900/fdroidserver-rs/issues/1).

## Crates

| Crate | Contents |
|---|---|
| `fdroidserver-index` | F-Droid `index-v2`, `entry.json`, RFC 7386 diffs and `index-v1` conversion |
| `fdroidserver-repo` | Repository materialization, atomic swap, `entry.jar` signing and verification |
| `fdroidserver-apk` | APK signature verification and a bubblewrap sandbox |
| [aapt2-rs](https://github.com/alexis900/aapt2-rs) | Native AndroidManifest.xml/`resources.arsc` parser with aapt2-like locale/density/anydpi/SDK selection (external Rust crate) |
| `fdroidserver-build` | Isolated build-server boundary: no network, read-only root, masked home and writable source/build directories |
| [apksigner-rs](https://github.com/alexis900/apksigner-rs) | Native APK Signature Scheme v2/v3 verifier (external Rust crate) |
| `fdroidserver-mirror` | Mirror discovery and concurrent `index-v2.json` health checks |
| `fdroidserver-signer` | Isolated signing process over a Unix socket |
| `fdroidserver-cli` | `fdroidserver` command-line tool |

## Install

```sh
cargo install --path crates/fdroidserver-cli
```

## Commands

The global `-v/--verbose`, `-q/--quiet` and `-W` flags are accepted for
fdroidserver compatibility. Upstream short options are accepted where they
exist (`build -a/-l/-t/-f/-s`, `update -c/-I`, `install -a/-p/-y/-n`,
`deploy -i`, `import -u/-s/-c/-l`, `rewritemeta -l/-s`, `scanner -e/-f/-r`,
`publish -e`, `init -d`). Flags that have no meaning in this implementation
(scan caching, icon resizing, forge merge requests, private-key retention)
are accepted and either warn or are documented no-ops.

### `fdroidserver init`

```sh
mkdir my-repo && cd my-repo
fdroidserver init --distinguished-name "CN=My Repo, OU=F-Droid"
```

Creates a ready-to-use repository layout:

```text
config.yml          # repo_url, repo_name, repo_description
repo/               # APKs and published indexes
metadata/           # per-package YAML
keystore.pem        # RSA-2048 PKCS#8 private key, mode 0600
keystore.cert.pem   # self-signed certificate, valid for 10 years
.gitignore          # excludes keys, repo/, build/ and unsigned/
```

`config.yml` is written with mode `0600`. The generated key pair is accepted by
`signapk`, `signindex` and `publish` (`--key`/`--cert` or
`FDROIDSERVER_REPO_KEY`/`FDROIDSERVER_REPO_CERT`). `init` refuses to overwrite
an existing `config.yml` or key pair unless `--force` is passed. `--repo-url`,
`--repo-name`, `--repo-description`, `--key` and `--cert` customise the output.

### `fdroidserver update`

Reads APKs from `repo/` and metadata YAML from `metadata/`, then writes
`index-v2.json`, `index-v1.json` and `entry.json`. It does not need PostgreSQL. When the repo timestamp is fixed (`--timestamp`)
and APK dates are pinned (`--use-date-from-apk`), `index-v2.json`,
`index-v1.json` and `entry.json` are byte-for-byte identical to
`fdroidserver 2.4.6` for single-version, multi-version,
`--create-metadata`, `--delete-unknown` and repeated runs, including the legacy
index-v1 `sig`, ordering, `suggestedVersionCode`, `repo.icon`, the
`/icons/...` file entries, preserved `added` dates and incremental
`diff/<timestamp>.json` files with their `entry.json` descriptors.

Each run writes a snapshot to `tmp/<repo>_<timestamp>.json`; up to ten previous
snapshots are diffed against the new index and exposed through `entry.diffs`.
`added`/`lastUpdated` are reused from the previous `index-v2.json` by APK hash.

```sh
fdroidserver update --repo repo --metadata metadata \
  --address https://store.example/fdroid/repo
```

It also accepts `--name`, `--description`, `--timestamp` and `--mirror`.
`config.yml` (`repo_url`, `repo_name`, `repo_description`, `mirrors`) is read
when present.

APK management flags:

- `--rename-apks`: rename each APK to `<package>_<versionCode>.apk`;
- `--create-metadata`: write the upstream skeleton `metadata/<package>.yml`
  (or render `template.yml`) for APKs that have none, then index them. The
  skeleton uses the APK label, `CurrentVersionCode: 2147483647` and the current
  directory name as category, byte-identical to `fdroidserver 2.4.6`;
- `--delete-unknown`: delete APKs with no metadata and publish an empty index
  when nothing remains;
- `--use-date-from-apk`: use each APK mtime (second resolution) for `added`
  instead of the run time; otherwise every new APK gets the processing time;
- `CurrentVersionCode` in metadata drives the legacy v1 `suggestedVersionCode`
  and marks newer versions with the `Beta` release channel;
- `--pretty`, `--clean`, `--nosign`, `--allow-disabled-algorithms`: accepted for
  CLI compatibility (JSON is always pretty, APKs are always reprocessed,
  `update` never signs and legacy signature algorithms are rejected);
- `--icons`: resizes oversized PNGs in `icons/` and `icons-<density>/` to
  `density*48/160` pixels and exits;
- `--create-key`: generates a native RSA key pair (`keystore.pem`,
  `keystore.cert.pem`), writes `repo_key`/`repo_cert`/`repo_key_alias` into
  `config.yml` and prints its fingerprint. `signindex` then uses that identity
  when no CLI/env key is provided.

`--mirror` (repeatable) writes `repo.mirrors` in `index-v2` and the URL list in
`index-v1` (excluding the primary address).

### `fdroidserver build`

Builds a local recipe from `metadata/<package>.yml` and copies the verified APK
to `repo/`.

```sh
fdroidserver build io.example.app --source path/to/source \
  --metadata metadata --repo repo
```

Supported recipe fields: `versionName`, `versionCode`, `commit`, `subdir`,
`init`, `prebuild`, `build`, `output` and `srclibs`. Without `--source`, `Repo`
is cloned into `build/<package>` and `commit` is checked out. `srclibs` are
cloned into `build/srclibs/<name>` and exported as `SRCLIB_<NAME>`; `$$name$$`
is substituted in commands. Existing clones are refreshed with `git fetch`
unless `--no-refresh` is passed. Recipe steps are preceded by the source
scanner unless `--skip-scan` is used; `--scan-binary` scans the built APK for
known non-free signatures and fails unless `--force` is set.

`--server` is **not supported**: it is accepted for option-surface parity, but
it builds in the local bubblewrap sandbox instead of talking to a remote
buildserver. Upstream uses Paramiko SSH/SFTP plus a Vagrant VM, uploads the
`fdroidserver` tree and runs `fdroid build --on-server` there. Implementing it
is tracked in
[#9](https://github.com/alexis900/fdroidserver-rs/issues/9).
`--on-server` disables the source fetch and `--refresh-scanner` reports that
scanner signatures are built in. (`--servergitmirror` is not an upstream build
flag; `servergitmirrors` remains repository configuration.)

Recipe commands get the upstream substitutions `$$SDK$$`, `$$NDK$$`,
`$$COMMIT$$`, `$$VERSION$$` and `$$VERCODE$$`. `$$SDK$$` comes from
`config.yml` `sdk_path` or `ANDROID_HOME`/`ANDROID_SDK_ROOT` (default
`~/Android/Sdk`); `$$NDK$$` is resolved from `config.yml` `ndk_paths` using the
recipe `ndk` identifier, falling back to `ANDROID_NDK_HOME`/`ANDROID_NDK` when
no `ndk` is declared. The recipe also sees `$ANDROID_HOME`,
`$ANDROID_SDK_ROOT` and `$BUILD_DIR`. Steps run with `set -eu`, so a failure
aborts the build. The resulting APK is verified for package, `versionCode` and
`versionName`.

Recipe steps run inside an isolated build-server boundary implemented with
bubblewrap: a new user/network/PID namespace (`--unshare-all`), no inherited
environment, a read-only host root, a masked `$HOME`, a private `/tmp`, and
only the source tree and build directory writable. Toolchains and the Android
SDK are mounted read-only. `git clone` and `rsync` stay in the supervisor, as
those tools are explicitly out of scope for the Rust runtime.

The sandbox is required by default and fails closed: if `bwrap` is not found,
the build aborts before running any recipe step instead of silently building
unsandboxed (issue
[#10](https://github.com/alexis900/fdroidserver-rs/issues/10)). Disable it only
on hosts without user namespaces:

```sh
FDROIDSERVER_BUILD_SANDBOX=off fdroidserver build io.example.app --source src
fdroidserver build io.example.app --source src --no-sandbox
```

Extra read-only or writable paths can be granted with
`FDROIDSERVER_BUILD_ALLOW` and `FDROIDSERVER_BUILD_ALLOW_RW`
(colon-separated).

### `fdroidserver publish`

Signs APKs from `unsigned/` with the repository key (Rust) and places them in
`repo/`, like `fdroid publish`:

```sh
fdroidserver publish --unsigned unsigned --repo repo \
  --keystore repo-signing.p12 --storepass "$STOREPASS" --key-alias repo
```

A PEM pair (`--key`/`--cert`) is also accepted, or a PKCS#11 token through
`--hsm-module`, `--hsm-token`, `--hsm-pin`, `--hsm-key` and `--hsm-cert`
(RSA or ECDSA P-256/P-384/P-521). PEM/PKCS#12 takes precedence when both are
configured.

Each APK is parsed natively, its package must exist in `metadata/`, and its
file name must be `<package>_<versionCode>.apk`; `Builds` is not required. The
per-app key alias follows upstream: `keyaliases` from `config.yml`, else
`md5(appid)[:8]`; `--key-alias` is a fallback for single-key keystores. The
signed APK is verified in Rust (v1/v2/v3 or HSM v2/v3) and its signer SHA-256
must equal the selected certificate before it is moved. An optional
`<name>_src.tar.gz` is copied next to the APK. After signing, `signer-index.json`
and a signed `signer-index.jar` are written with the repository key alias. PEM /
PKCS#12 signatures also write the APK Signature Scheme v4 sidecar
`<apk>.idsig` (Merkle tree + RSA signature).
`APPID` or `APPID:VERCODE` filters the batch, and `--error-on-failed` makes any
failure exit non-zero.

Missing aliases are generated natively: `apksigner-rs` creates an RSA 2048 key
and self-signed certificate from `keydname`, adds it with a `friendlyName` and
`localKeyId`, and rewrites the PKCS#12 with a SHA-256 MAC. `keytool` can list and
use the resulting keystore. `signer-index.jar` is signed by the native JAR signer
using jarsigner's conventions (`SHA1withRSA`, `SHA1-Digest` attributes and an
eight-character signature base name), so its entries and per-entry digests
match `jarsigner`. Byte-for-byte equality is not achievable: `jarsigner` embeds
the current time and the JDK `Created-By` string, and two `jarsigner` runs on
the same input already differ.

When `unsigned/` exists, `verify` follows the upstream reproducible-build flow:
it compares each `unsigned/<package>_<vercode>.apk` against the cached
`tmp/<package>_<vercode>.apk` (`--reuse-remote-apk`), copies the v1
`META-INF/` signature entries and the v2/v3 APK Signing Block natively without
recompressing any entry, checks the resulting APK signature, writes
`tmp/sigcp_*`, `unsigned/<apk>.json`, `unsigned/<appid>.json` and
`unsigned/verified.json` with `--output-json`, and supports
`--clean-up-verified`. The v1 transplant is verified byte-for-byte against the
signed APK (`verify_v1_transplant_restores_the_signed_apk`); upstream 2.4.6
cannot be compared on that fixture because `apksigcopier` rejects
`apksigner`-generated v1 entries with `Unsupported compresslevel`.

### `fdroidserver install`

```sh
fdroidserver install io.example.app --repo repo
```

Verifies the APK, then uses a native Rust ADB client to push and install it and
checks the installed `versionCode` through `dumpsys package`. `--all`,
`--version-code`, `--device` and `--adb-server` (default `127.0.0.1:5037`) are
available. No `adb` binary is required.

### `fdroidserver deploy`

Publishes the repository with `rsync` to one or more destinations:

```sh
fdroidserver deploy --repo repo --destination /var/www/fdroid/repo
fdroidserver deploy --repo repo \
  --destination user@host:/srv/fdroid/repo \
  --destination /srv/mirror-b \
  --check-mirrors
```

Destinations can also come from `deploy_destinations` (list) or the legacy
`deploy_destination` in `config.yml`. Every destination is attempted even if
another fails; the command exits non-zero if any copy or check fails, and each
local destination is re-validated after the copy. `rsync` runs with
`--checksum` so same-size indexes rewritten within the same second are still
transferred; pass `--no-checksum` to trade that guarantee for speed.

`servergitmirrors` (or repeated `--git-mirror`/`--servergitmirror`) publishes a
git-hosted mirror:

```yaml
servergitmirrors:
  - url: git@github.com:example/fdroid-repo.git
  - url: git@github.com:example/fdroid-index.git
    index_only: true
```

A working tree under `git-mirror/` (or `--git-mirror-dir`) is rebuilt and force
pushed to `master`; `index_only` mirrors only indexes on the `index_only`
branch. The source tree is regenerated on each deploy so the mirror has no
history bloat.

`--check-mirrors` probes `repo.address` plus every `repo.mirrors` entry from
`index-v2.json` concurrently (`--mirror-timeout`, default 10 s). A mirror is
healthy when `<url>/index-v2.json` returns a valid index with at least one
package. Deployment and mirror checks therefore share the same result format.

### `fdroidserver server`

```sh
fdroidserver server --repo repo --bind 127.0.0.1:8080
```

- `GET /health` returns `200 {"status":"ok","packages":N}` or `503` when the
  index, `entry.json` or `entry.jar` are invalid.
- `GET /health/mirrors` probes `repo.address` and all `repo.mirrors` and returns
  `200 {"status":"ok","mirrors":[...]}` or `503 {"status":"degraded",...}` with
  per-mirror `httpStatus`, `packages`, `error` and `elapsedMillis`.
- Serves indexes, `entry.jar`, APKs, diffs and icons.
- `Cache-Control: no-cache` for indexes/entry, `immutable` for APK/diffs/icons.
- Correct `Content-Type` and `X-Content-Type-Options: nosniff`.
- Blocks path traversal outside the configured directory.

### `fdroidserver verify`

```sh
fdroidserver verify --repo repo
```

Checks `index-v2.json`, `index-v1.json` and `entry.json`, the entry/index hash
and size, the hash and size of every referenced APK/icon/screenshot/diff, and
that `entry.jar` contains exactly the served `entry.json`. `--output-json`
prints a JSON result; `--clean-up-verified` and `--reuse-remote-apk` are
accepted for compatibility.

### `fdroidserver search` and `fdroidserver lint`

```sh
fdroidserver search NeoLists --repo repo
fdroidserver search lists --repo repo --json --limit 5
fdroidserver lint --metadata metadata --repo repo --strict
```

`search` queries `index-v2.json` by package, name, summary, description and
categories in any locale. `lint` validates metadata YAML (required fields,
categories, `Builds.versionCode`/`build`), warns about metadata/index mismatches
and fails on warnings with `--strict`.

### `fdroidserver readmeta`

```sh
fdroidserver readmeta --metadata metadata
fdroidserver readmeta io.example.app --metadata metadata --json
```

Parses every `metadata/*.yml`, requires `Name`, `Summary`, `Description` and
`License`, and prints the package, name, license and `versionCode`s of its
`Builds`. `--json` emits the full structured summary (categories, `SourceCode`,
`Repo`). Invalid YAML, missing fields or unknown `APPID`s exit non-zero.

### `fdroidserver rewritemeta`

```sh
fdroidserver rewritemeta --metadata metadata --list
fdroidserver rewritemeta io.example.app --metadata metadata
fdroidserver rewritemeta --stdin < metadata/io.example.app.yml
```

Rewrites `metadata/*.yml` into a deterministic canonical form: the standard
F-Droid top-level field order, canonical `Builds` key order, sorted categories
and unknown keys preserved. Files are written atomically to a temporary file
and renamed, and permissions are kept. `--list` prints the files that would
change without touching them; `--stdin` formats standard input to stdout.

Before writing, the canonical output is re-parsed and compared semantically
with the input. Invalid YAML, non-string keys, YAML tags or any output that
would drop data make the command fail and leave the original file untouched.

### `fdroidserver nightly`

```sh
fdroidserver nightly --apk app-release.apk --metadata metadata --repo repo \
  --keystore repo.p12 --storepass "$STOREPASS" --key-alias repo
```

Publishes a signed APK as a nightly build:

- parses the APK natively for package and version name;
- assigns `--version-code` (default UTC `YYYYMMDDHH`) and refuses to go
  backwards or reuse the current `CurrentVersionCode`;
- re-signs with the repository key (PKCS#12, PEM or PKCS#11 HSM RSA/ECDSA) to
  `repo/<package>_<versionCode>.apk`, or copies the APK unchanged with a warning
  when no key is supplied;
- writes or updates `metadata/<package>.yml` with `Categories` including
  `nightly`, `UpdateCheckMode: None`, `AutoUpdateMode: None`,
  `CurrentVersion`/`CurrentVersionCode` and optional name/summary/license/
  source-code/issue-tracker fields.

Existing fields and previous nightly APKs are preserved. `--dry-run` prints the
metadata and target path without writing or signing. `--archive-older N` moves
the oldest APKs of that package to the sibling `archive/` directory, keeping the
newest N. After publishing, `nightly` rsyncs `repo/` to every
`deploy_destinations` entry from `config.yml` unless `--no-deploy` is passed.
`--ci` derives `SourceCode`, `IssueTracker` and the default summary from
`GITHUB_REPOSITORY`/`GITHUB_SERVER_URL` or `CI_PROJECT_URL`.

Forge publication:

- reusable GitHub workflow `.github/workflows/nightly-publish.yml`
  (`workflow_call`): decodes the keystore secret, runs `nightly`, `update` and
  `signindex`, then pushes the repository with `deploy --git-mirror`;
- GitLab template `ci/gitlab-nightly.yml` with the same sequence.

Required secrets/variables: `keystore_base64`, `storepass`, `key_alias`,
`apk`, `repo_url` and `git_remote`. The debug-keystore SSH deploy key and
`--archive-older` are still not implemented.

### `fdroidserver btlog`

```sh
fdroidserver btlog --repo repo --git-repo binary_transparency \
  --url https://example.org/fdroid
```

Records the published repository in a git-backed binary transparency log:

- `repo/index-v2.json`, `index-v1.json` and `entry.json`, re-serialized with
  sorted keys so the log is deterministic;
- `index-v1.jar` and `entry.jar`, keeping only `META-INF/` entries;
- `filesystemlog.json` with size, ctime/mtime nanoseconds, mode, uid and gid for
  every published file;
- a README identifying the source repository.

The log is initialized as a git repository and a commit is created only when
something changed. `--dry-run` reports the files that would change without
writing or committing. Missing `index-v2.json` exits non-zero.

The log also records `index.xml` (copied verbatim). With `--url <base>` btlog
polls `/<section>/index-v2.json`, `index-v1.json`, `entry.json`, `entry.jar`
and `index.xml` using `HEAD` + `ETag`, stores the response headers as
`<file>.HTTP-headers.json` and downloads only when the ETag changes. Raw files
are cached outside the log so unchanged sections are not rewritten.
`--archive` also logs the `archive` section; a missing archive is ignored.
`--git-remote <url>` pushes the branch after committing (and on no-op runs).
Detached signatures are still not logged.

### `fdroidserver scanner`

```sh
fdroidserver scanner path/to/source
fdroidserver scanner --apk app.apk --apk another.apk
fdroidserver scanner app.apk --json --exit-code
fdroidserver scanner path/to/source --exclude app/libs --no-binaries
```

Scans source trees and APKs for common F-Droid red flags:

- `Tracking`: Firebase, Google Analytics/Measurement/Tag Manager, Crashlytics,
  Facebook events, Mixpanel, Amplitude, Segment, Flurry, AppsFlyer, Adjust,
  Braze, Sentry, Bugsnag, New Relic, Localytics, Countly, UXCam, Datadog,
  App Center, OneSignal, CleverTap and Kumulos;
- `Ads`: Google Ads, Facebook Ads, MoPub, Unity Ads, AppLovin, Chartboost,
  ironSource, Vungle, AdColony, StartApp, Amazon Ads, Smaato, InMobi, RevMob,
  Tapjoy, Supersonic, Yandex Ads and Burstly;
- `NonFreeComp`: Amazon IAP, Unity Player, Google licensing, Helpshift and
  Urban Airship;
- `NonFreeNet`: Google Play Core/GCM and AWS;
- `NonFreeAssets`: prebuilt `.a`, `.aar`, `.class`, `.dex`, `.jar`, `.so`,
  `.zip`, `.wasm` and embedded APKs (the Gradle wrapper is ignored).

For APKs (`--apk` or a `.apk` positional) the scanner inspects `classes*.dex`
and `lib/**/*.so` entries directly, matching both dotted and JVM slash forms.
For source trees it scans text files and also reads `.so`/`.dex` bytes for the
signature table. Findings include the path (or `apk!entry`) and, for text, the
line of the first match.

For APKs the scanner also enumerates the APK Signing Block and reports the
known vendor blocks: `Google Play Signature aka "Frosting"` (0x2146444E),
`Meituan payload` (0x71777777) and `Dependency metadata` (0x504B4453), matching
upstream `scanner.py`.

`--json` emits structured results; `-e/--exit-code` returns 1 when anything is
found; `--exclude` skips path prefixes and `--no-binaries` disables binary
detection. `--allow-debuggable`, `-f/--force` and `-r/--refresh` are accepted
for compatibility.

**Known licensing gap:** upstream ships the SUSS signature dataset (and optional
Exodus/ETIP tracker lists) under AGPL-3.0. This repository keeps an independent,
hand-maintained table instead of copying that dataset, so class coverage and
messages are not identical. Remote signature refresh is therefore a no-op.

### `fdroidserver import`

```sh
fdroidserver import path/to/source --repo https://example.org/app.git
fdroidserver import --url https://github.com/example/app --rev main
fdroidserver import path/to/source --license MIT --categories Games,Tools
```

Extracts a starting point for `metadata/<package>.yml` from a local source tree
or a git URL (`--url`, optional `--rev`; the clone is kept in
`build/<package>`):

- finds `AndroidManifest.xml`, reads `package`, `android:versionCode` and
  `android:versionName`;
- derives the project name from `settings.gradle`/`settings.gradle.kts`;
- reads `git config remote.origin.url` and `git rev-parse HEAD` when the source
  is a git repository (or uses the absolute path when it is not);
- sets `subdir` when the manifest is below the source root;
- writes `RepoType`, `Repo`, `CurrentVersion`, `CurrentVersionCode`,
  `AutoUpdateMode: Version`, `UpdateCheckMode: Tags` and one `Builds` entry with
  a `disable:` marker and a placeholder build command.

Templates are detected automatically:

- **Flutter** (`pubspec.yaml`): name, description, license, `homepage`,
  `repository` and `version: x.y.z+N`; generates `srclibs: [flutter@stable]`,
  the Flutter prebuild/build commands, `output`, `scandelete: [.pub-cache]` and
  `UpdateCheckData` for pubspec versions.
- **React Native** (`package.json`): name, description, license, `homepage` and
  `repository`; generates `sudo`, `init: npm install --build-from-source`,
  `scanignore` and `scandelete: [node_modules]`.

Gradle projects get `gradle: [yes]`, `jni/` adds `buildjni: [yes]` and a
`.gitmodules` file adds `submodules: true`. Running `import` inside a git
worktree without a source path writes `.fdroid.yml` instead of
`metadata/<package>.yml`, using the repository origin.

For the upstream-compatible generic path (git worktree or `--url`), versions are
read from `versionCode`/`versionName` in Gradle when the manifest omits them, and
the output is minimal: `License`, `RepoType`, `Repo`, `Builds` with
`versionName`/`versionCode`/`commit`, `AutoUpdateMode`, `UpdateCheckMode`,
`CurrentVersion` and `CurrentVersionCode`. No `Name`/`Summary`/`Description`/
`Categories`, `subdir`, `build` or `output` are invented, and the worktree case
does not add `disable:` (matching `fdroidserver 2.4.6`). Local source-path
imports keep the richer template output.

`--repo`, `--repo-type`, `--license`, `--categories`, `--subdir`, `--rev`,
`--build-dir`, `--no-disable` and `--force` are available. Files are written in
the same canonical form as `rewritemeta` and pass `readmeta`/`lint`.
`.fdroid.yml` local metadata is not implemented yet.

### `fdroidserver checkupdates`

```sh
fdroidserver checkupdates --metadata metadata
fdroidserver checkupdates io.example.app --metadata metadata --dry-run --json
```

Checks upstream metadata and writes `CurrentVersion`/`CurrentVersionCode` when a
newer version is found. Supported `UpdateCheckMode`s:

- `HTTP` with `UpdateCheckData: <url>|<code-regex>|<version-url>|<version-regex>`;
  use `.` as the version URL to reuse the first page.
- `Tags` or `Tags:<regex>` for `RepoType: git`, using `git ls-remote --tags`
  and `UpdateCheckData` regexes against the tag name. File-based
  `UpdateCheckData` for tags is rejected because it would require a checkout.
- `RepoManifest` and `RepoManifest/<branch>` for a local `RepoType: git`
  repository, reading `AndroidManifest.xml` at `HEAD` or the branch with
  `git show` (no checkout) and choosing the highest `versionCode`.

`UpdateCheckIgnore` is applied to the found version. `None`/`Static` and
unsupported modes are skipped. Metadata is rewritten in the same canonical form
as `rewritemeta`; `--dry-run` reports changes without writing, and `--json`
returns per-app results. Network, regex, git and manifest failures exit
non-zero.

`--auto` applies `AutoUpdateMode`:

- `Version` clones the latest `Builds` entry for the new `versionCode`;
- `Version+<suffix> <pattern>` appends the suffix to `versionName` and expands
  `%v`/`%c` in the commit pattern;
- `disable:` is removed from the generated build and existing fields are kept.

`--autoonly` skips apps whose mode is `None`/`Static`. `--commit` commits the
rewritten metadata to the surrounding git repository unless the worktree is
dirty (`--allow-dirty` overrides that check).

`lint` validates SPDX-style license tags and categories from `config/categories.yml`, prints upstream-compatible warnings and exits non-zero on any warning; `readmeta` only parses YAML (missing optional fields are accepted, syntax errors abort) and is silent on success like upstream; `readmeta` accepts
`--json` as a local extension but no APPID positional argument.

`--merge-request` requires exactly one APPID: it creates/checks out a branch
named after the app, commits the metadata change, pushes
`HEAD:refs/heads/<appid>` with `--force --set-upstream`, and adds GitLab
`merge_request.*` push options when running under GitLab CI. It fails when the
repository has no `origin`.

### `fdroidserver gpgsign`

```sh
fdroidserver gpgsign --repo repo
FDROIDSERVER_GPGHOME=~/.gnupg FDROIDSERVER_GPGKEY=ABCD1234 fdroidserver gpgsign
```

Adds detached ASCII-armored `.asc` signatures with GnuPG to every top-level
repository file that upstream signs: `index-v2.json`, `index-v1.json`,
`entry.json`, APKs, `altstore-index.json` and `signer-index.json` when present.
`entry.jar`, `index.jar`, `index.xml`, `index.css`, `index.html`, `index.png`
and `index_unsigned.jar` are skipped, matching `fdroidserver`. Existing
signatures are kept (`skipped`) unless `--force` is passed, which re-signs
them.

`--gpghome`/`FDROIDSERVER_GPGHOME` and `--gpgkey`/`FDROIDSERVER_GPGKEY` (or
`gpghome`/`gpgkey` in `config.yml`) select the keyring and signing key. The
`gpg` binary is external, like `git` and `rsync`; everything else stays in Rust.

### `fdroidserver mirror`

```sh
fdroidserver mirror https://mirror.example/fdroid --output-dir mirrors/example
```

Downloads a remote repository into `<output-dir>/repo` (default
`<host>/<path>/repo`). It fetches `index-v2.json`, the optional
`index-v1.json`, `entry.json`/`entry.jar` and every APK. APKs are streamed to a
temporary file and only moved into place after the declared size and SHA-256
match the index; an existing file with the right hash is skipped. `--force`
re-downloads it.

Optional content:

- `--src-tarballs`: source tarballs referenced as `src` in the index;
- `--build-logs`: `<apk>.log.gz` next to each APK;
- `--pgp-signatures`: detached `.asc` files for indexes, `entry.json`,
  `entry.jar`, APKs, source tarballs and build logs;
- `--archive`: also mirrors the `archive` section to `<output-dir>/archive`;
- `--all`: enables all four.

APKs and source tarballs are hash/size verified. Logs and `.asc` files have no
hash in the index and are fetched best-effort when present. `entry.json` must
match the index hash and size, and `entry.jar` must contain that exact
`entry.json`. Index paths are validated before use, so `..` or absolute paths
outside the mirror are rejected. Non-HTTP(S) URLs, missing required indexes,
truncated files and hash mismatches exit non-zero.

### `fdroidserver signatures`

```sh
fdroidserver signatures app.apk --json
fdroidserver signatures --repo repo --write signature-dir
fdroidserver signatures app.apk --certificates certificate-dir
```

Parses each APK natively, verifies its v2/v3 signature in Rust and prints the
package, version, signer SHA-256 and scheme list. With no arguments it scans
`repo/*.apk`; `--write` stores one JSON file per APK. `--certificates` writes the
first signer's DER certificate as
`<certificate-dir>/<package>_<versionCode>/signer-certificate.der`, matching the
`signer-certificate.der` layout used by `fdroid signatures`. APKs without a
verifiable signature make the command exit non-zero.

### `fdroidserver signindex`

```sh
FDROIDSERVER_REPO_KEYSTORE=repo.p12 \
FDROIDSERVER_REPO_STOREPASS=... \
fdroidserver signindex --repo repo
```

Signs every index present, like upstream: `index-v1.json` → `index-v1.jar`,
`index_unsigned.jar` → `index.jar`, and `entry.json` → `entry.jar` when
`entry.json` exists. Verifies the JAR contents, writes `fingerprint.txt` and
prints the SHA-256 certificate fingerprint. Options: `--key-alias`.

The JAR is signed in Rust by `apksigner-rs`. It accepts `--key`/`--cert` PEM,
a PKCS#12 `--keystore` + `--storepass`, or a PKCS#11 HSM through
`--hsm-module`, `--hsm-token`, `--hsm-pin`, `--hsm-key` and `--hsm-cert`.
No Java tooling is used.

### `fdroidserver signapk`

Signs an APK with JAR v1 and APK Signature Scheme v2/v3 in Rust:

```sh
fdroidserver signapk --input unsigned.apk --output signed.apk \
  --key key.pem --cert cert.pem --min-sdk 26

fdroidserver signapk --input unsigned.apk --output signed.apk \
  --hsm-module /usr/lib/softhsm/libsofthsm2.so --hsm-token token \
  --hsm-pin 1234 --hsm-key repo-key --hsm-cert cert.pem
```

With a PEM key it rebuilds the ZIP with `META-INF/MANIFEST.MF`, `.SF` and
`.RSA`/`.EC` signatures for all entries, then inserts the v2/v3 APK Signing
Block and computes the content digest in Rust.

With `--hsm-*` the APK is signed directly from a PKCS#11 token: APK v2/v3 only
(`minSdk` 24+), RSA or ECDSA P-256/P-384/P-521, with the private key never
leaving the HSM. P-384/P-521 use APK signature algorithm `0x0202`
(ECDSA with SHA-512). The same `apksigner-rs` path signs JARs with RSA or
ECDSA from the token.

## Environment variables

All variables use the `FDROIDSERVER_` prefix:

| Variable | Used by | Purpose |
|---|---|---|
| `FDROIDSERVER_REPO_KEYSTORE` | signer, signindex, publish | PKCS#12 keystore |
| `FDROIDSERVER_REPO_STOREPASS` | signer, signindex, publish | keystore password |
| `FDROIDSERVER_REPO_KEY_ALIAS` | signer, signindex, publish | key alias |
| `FDROIDSERVER_REPO_KEY` | signer, signindex, publish | PKCS#8 PEM private key (Rust signing) |
| `FDROIDSERVER_REPO_CERT` | signer, signindex, publish | PEM certificate (Rust signing) |
| `FDROIDSERVER_HSM_MODULE` | signer, signindex, signapk, publish, nightly | PKCS#11 module (.so) |
| `FDROIDSERVER_HSM_TOKEN` | signer, signindex, signapk, publish, nightly | token label |
| `FDROIDSERVER_HSM_PIN` | signer, signindex, signapk, publish, nightly | user PIN |
| `FDROIDSERVER_HSM_KEY` | signer, signindex, signapk, publish, nightly | private key label |
| `FDROIDSERVER_HSM_CERT` | signer, signindex, signapk, publish, nightly | certificate PEM |
| `FDROIDSERVER_ADB_SERVER` | install | ADB server address |
| `FDROIDSERVER_MIRROR_TIMEOUT` | deploy, server | mirror probe timeout in seconds |
| `FDROIDSERVER_GIT` | checkupdates | git binary for `Tags` mode |
| `FDROIDSERVER_SIGNER_SOCKET` | signer, server | Unix socket path |
| `FDROIDSERVER_DATABASE_URL` | signer guard | refused by the signer |
| `FDROIDSERVER_APK_SANDBOX` | apk | `off` disables bubblewrap |
| `FDROIDSERVER_BUILD_SANDBOX` | build | `off` disables the isolated build server |
| `FDROIDSERVER_BUILD_ALLOW` | build | extra read-only paths (colon-separated) |
| `FDROIDSERVER_BUILD_ALLOW_RW` | build | extra writable paths (colon-separated) |
| `FDROIDSERVER_BWRAP` | apk, build | bubblewrap path |
| `FDROIDSERVER_TEST_*` | tests | fixtures and tool paths |

## Isolated signer

The server does not need the keystore when a signer socket is configured:

```sh
FDROIDSERVER_SIGNER_SOCKET=/run/fdroidserver/signer.sock \
FDROIDSERVER_REPO_KEY=/path/signing-key.pem \
FDROIDSERVER_REPO_CERT=/path/signing-cert.pem \
cargo run -p fdroidserver-signer
```

The signer refuses to start with `FDROIDSERVER_DATABASE_URL`, opens no TCP
listener and creates the socket with `0600` permissions.

## Tests

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
```

Upstream comparison harness: when a real `fdroid` binary is available, the
option surface can be diffed against it:

```sh
FDROID=/path/to/fdroid cargo test -p fdroidserver-cli --test upstream_parity
```

It skips without `FDROID`. The harness has been run against
`fdroidserver 2.4.6` and the visible option surface matches for every public
command. The Rust-purity boundary runs in CI and can be executed locally:

```sh
cargo run -p purity-check -- --root .
```

It fails when production `crates/*/src` code invokes a Java/Android SDK tool
(`java`, `javac`, `keytool`, `jarsigner`, `apksigner`, `aapt2`, Gradle, C/C++
toolchains, Python) or when a `.py` file exists. External runtime tools
explicitly out of scope (`git`, `rsync`, `gpg`, `sh`, bubblewrap) are allowed.
The allowlist is empty: all production paths are native Rust. External tools
are limited to `git`, `rsync`, `gpg`, the sandboxed recipe shell and
bubblewrap. `jar_fingerprint` extracts the certificate natively from the JAR's
CMS block; no `keytool` process exists in the runtime.

`FDROIDSERVER_AAPT2` and `FDROIDSERVER_APKSIGNER` are only read by tests as
oracle tool paths; the binary itself never executes them. Real-signature and
oracle tests are skipped unless configured:

```sh
FDROIDSERVER_TEST_KEYSTORE=... \
FDROIDSERVER_TEST_STOREPASS=... \
FDROIDSERVER_TEST_KEY_ALIAS=... \
FDROIDSERVER_APKSIGNER=... FDROIDSERVER_KEYTOOL=... \
FDROIDSERVER_TEST_APK=... \
FDROIDSERVER_TEST_ORACLE_V1=/path/index-v1.json \
FDROIDSERVER_TEST_JAVAC=/path/javac \
cargo test --workspace
```

## Coverage

| Capability | Status |
|---|---|
| `init` (config, layout and signing key pair) | Implemented |
| `update` (APK + metadata YAML) | Implemented |
| `build` (local recipes, `Repo`, `srclibs`, `--no-refresh`) | Implemented |
| `update` (`--rename-apks`, `--create-metadata`, `--delete-unknown`, `--use-date-from-apk`, empty repos, compat flags) | Implemented |
| `publish` (sign `unsigned/` into `repo/`) | Implemented |
| Isolated buildserver (no network, read-only root, masked home) | Implemented with bubblewrap |
| `build --server` (remote buildserver protocol) | Not implemented, local sandbox fallback ([#9](https://github.com/alexis900/fdroidserver-rs/issues/9)) |
| `install` (adb) | Implemented |
| `deploy` (rsync + `servergitmirrors`) | Implemented |
| `server` (HTTP + health) | Implemented |
| `verify` (hashes, files, diffs, entry.jar) | Implemented |
| `search`, `lint`, `signindex` | Implemented |
| `readmeta` | Implemented |
| `rewritemeta` (deterministic, data-loss safe) | Implemented |
| `mirror` (indexes, APKs, hash verification, archive/logs/signatures/src) | Implemented |
| `gpgsign` (detached `.asc` for indexes, APKs and repo files) | Implemented |
| `checkupdates` (HTTP, git Tags/RepoManifest, auto builds and commits) | Implemented |
| `import` (local/URL/templates, gradle/jni/submodules, `.fdroid.yml`) | Implemented |
| `scanner` (broader signatures, APK/DEX/SO and binaries) | Implemented |
| `btlog` (git-backed, HTTP/ETag, archive, index.xml, git remote) | Implemented |
| `nightly` (signed APK + metadata, archive-older, deploy, CI templates) | Implemented |
| Native JAR signing in NeoStore (`NativeJarSigner`) | Implemented |
| `signatures` (signer SHA-256, schemes and DER export) | Implemented |
| `index-v2`, `index-v1.json`, `entry.json`, diffs | Implemented |
| Mirror URLs in both indexes | Implemented |
| Mirror health checks and multi-mirror deployment | Implemented |
| `entry.jar` signing, snapshots, atomic swap | Implemented |
| AndroidManifest.xml parsing without `aapt2` | Implemented via `aapt2-rs` |
| `resources.arsc` label/icon resolution | Implemented via `aapt2-rs` with locale, density, anydpi and SDK scoring |
| APK v2/v3 signature verification in Rust (RSA) | Implemented via `apksigner-rs` |
| APK v2/v3 signing in Rust (PEM/HSM: RSA, ECDSA P-256) | Implemented via `apksigner-rs` |
| `entry.jar` JAR v1 signing in Rust (PEM/PKCS#12/HSM, RSA/ECDSA) | Implemented via `apksigner-rs` |
| APK v1 signing in Rust | Implemented via `apksigner-rs` |
| ECDSA/DSA verification in Rust | Implemented via `apksigner-rs` |
| HSM/PKCS#11 signing in Rust (JAR + APK, RSA + ECDSA P-256/P-384/P-521, `signapk`/`publish`/`nightly`) | Implemented and tested with SoftHSM |
| Full fdroidserver CLI parity | Pending |
| 100% Rust runtime | In progress ([#1](https://github.com/alexis900/fdroidserver-rs/issues/1)); manifest, PKCS#12 and APK signing/verification are native |
| Rust-native adb client | Implemented |
| Rust-purity CI boundary (`purity-check`) | Implemented |
| Upstream CLI option surface (global flags, short options, upstream harness) | Implemented |

| External tools (`git`, `rsync`, `gpg`, Android SDK) | Explicitly out of scope for the Rust runtime |

## License

MIT.
