# Parity audit — fdroidserver 2.4.6 vs fdroidserver-rs

Baseline date: 2026-12-09.

- Upstream reference: `fdroidserver` tag `2.4.6`, commit
  `1e060942a911076d284061fa9974762b2aec5fd2` (checked out at
  `/tmp/fdroidserver-upstream` for this audit).
- Reference runtime: `/tmp/fdroid-venv/bin/fdroid` (`fdroidserver 2.4.6`).
- Rust baseline: `fdroidserver-rs` commit `7f43a3d`.
- Companion crates: `apksigner-rs` `22c9260`, `aapt2-rs` (pinned in
  `Cargo.lock`).

Upstream is the specification. A feature is only `TESTED_COMPATIBLE` when a
differential or equivalent behavioral test exists; the existence of a command
or a green build is not evidence.

## Status legend

| Status | Meaning |
|---|---|
| `NOT_ANALYZED` | No inspection yet. |
| `MISSING` | Upstream behavior has no Rust implementation. |
| `PARTIAL` | Implemented for a subset; known differences documented below. |
| `IMPLEMENTED_UNVERIFIED` | Implemented but no differential/behavioral test. |
| `TESTED_COMPATIBLE` | Covered by a test that compares against upstream or a faithful oracle. |
| `COMPATIBILITY_EXCEPTION` | Intentional, documented difference (security or tooling). |

## 1. Upstream inventory

Upstream is ~25.3k lines of Python across 30 modules plus 739 pytest tests and
fixtures under `tests/`.

| Upstream module | Responsibility | Rust location | Status |
|---|---|---|---|
| `__main__.py`, `fdroid` | Command dispatch | `crates/fdroidserver-cli/src/main.rs` | `TESTED_COMPATIBLE` (option surface) |
| `common.py` | Config, metadata helpers, APK/keystore helpers, signing | `fdroidserver-cli`, `fdroidserver-apk`, `fdroidserver-repo`, `apksigner-rs` | `PARTIAL` |
| `metadata.py` | Metadata model, field types, validation, rewrite | `fdroidserver-cli` (`Metadata`, `canonical_metadata`) | `PARTIAL` |
| `update.py` | APK scan, index generation, archive, icons | `fdroidserver-cli::update`, `fdroidserver-index`, `fdroidserver-repo` | `PARTIAL` |
| `index.py` | index-v2/v1, entry.json, diffs, JAR verification | `fdroidserver-index`, `fdroidserver-repo` | `TESTED_COMPATIBLE` |
| `publish.py` | APK signing, signer index, alias generation | `fdroidserver-cli::publish`, `fdroidserver-repo`, `apksigner-rs` | `TESTED_COMPATIBLE` |
| `signindex.py` | index.jar, index-v1.jar, entry.jar | `fdroidserver-cli::signindex`, `apksigner-rs::jar` | `TESTED_COMPATIBLE` |
| `gpgsign.py` | Detached PGP signatures | `fdroidserver-cli::gpgsign` | `TESTED_COMPATIBLE` |
| `deploy.py` | rsync, git mirrors, local copy | `fdroidserver-cli::deploy`, `fdroidserver-mirror` | `PARTIAL` |
| `mirror.py` | Mirror download and index signature check | `fdroidserver-mirror` | `PARTIAL` |
| `build.py` | Recipes, buildserver, output collection | `fdroidserver-cli::build`, `fdroidserver-build` | `PARTIAL` |
| `vmtools.py` | Vagrant buildserver lifecycle | — | `MISSING` (see #9) |
| `install.py` | adb install/uninstall/list | `fdroidserver-adb`, `fdroidserver-cli::install` | `IMPLEMENTED_UNVERIFIED` |
| `verify.py` | Reproducible-build verification | `fdroidserver-cli::verify` | `PARTIAL` |
| `checkupdates.py` | HTTP/git/RepoManifest update checks | `fdroidserver-cli::checkupdates` | `PARTIAL` |
| `import_subcommand.py` | Metadata extraction from source | `fdroidserver-cli::import_source` | `PARTIAL` |
| `readmeta.py` | Parse all metadata and report errors | `fdroidserver-cli::readmeta` | `PARTIAL` |
| `rewritemeta.py` | Canonical YAML rewrite | `fdroidserver-cli::rewritemeta` | `TESTED_COMPATIBLE` |
| `lint.py` | Metadata linting | `fdroidserver-cli::lint` | `PARTIAL` |
| `scanner.py` | Non-free/tracking/binary scanner | `fdroidserver-cli::scanner` | `PARTIAL` |
| `nightly.py` | Nightly repository scaffolding | `fdroidserver-cli::nightly` | `PARTIAL` |
| `btlog.py` | Binary transparency log | `fdroidserver-cli::btlog` | `TESTED_COMPATIBLE` |
| `signatures.py` | Signer fingerprint extraction | `fdroidserver-cli::signatures` | `PARTIAL` |
| `net.py` | HTTP helpers | `reqwest` usage in CLI/mirror | `PARTIAL` |
| `exception.py` | Exception/exit-code mapping | `anyhow` + `main` | `PARTIAL` |
| `_yaml.py` | YAML dump formatting | `serde_yaml` + `canonical_metadata` | `PARTIAL` |
| `tail.py` | Log tailing | — | `MISSING` (internal helper) |
| `apksigcopier.py` | v1/v2 signature transplant | `fdroidserver-cli` (`transplant_apk_signatures`) | `PARTIAL` (see G12) |
| `github.py` | GitHub API helpers | `reqwest` in `checkupdates` | `PARTIAL` |
| `looseversion.py` | Version comparison | — | `NOT_ANALYZED` |

## 2. Command matrix

Upstream commands: `build`, `init`, `publish`, `gpgsign`, `update`, `deploy`,
`verify`, `checkupdates`, `import`, `install`, `readmeta`, `rewritemeta`,
`lint`, `scanner`, `signindex`, `btlog`, `signatures`, `nightly`, `mirror`.

Rust additionally exposes `server`, `search` and `signapk`. These are **not
upstream commands** and must not be counted as parity. They are documented
extensions (`COMPATIBILITY_EXCEPTION`).

| Command | Rust status | Evidence / notes |
|---|---|---|
| `init` | `TESTED_COMPATIBLE` | `tests/init.rs`: layout, key pair, DN validation, file modes. |
| `update` | `PARTIAL` | `tests/upstream_fixture.rs`: byte-identical `index-v2`, `index-v1`, `entry.json` and diffs for single/multi-version, `--create-metadata`, `--delete-unknown`, second run. Gaps: full metadata model (G3), `-c` short option (G1), `--clean`/`--allow-disabled-algorithms` accepted no-ops, `--pretty` always-on, archive/`archive_older` not implemented. |
| `build` | `PARTIAL` | `tests/build.rs`: local recipe, sandbox, scanner, `--server` warning. Gaps: remote buildserver (#9), recipe fields silently ignored (G8), sandbox fail-open (S1). |
| `publish` | `TESTED_COMPATIBLE` | `tests/upstream_fixture.rs`: same APK payload/certificate, `signer-index.json` identical, `signer-index.jar` entries and per-entry digests identical, v4 `.idsig` verifies. Exception: `signer-index.jar` bytes differ because `jarsigner` is non-deterministic (G15). |
| `gpgsign` | `TESTED_COMPATIBLE` | Same `.asc` file set as upstream; every signature verifies. |
| `deploy` | `PARTIAL` | `tests/deploy.rs` and harness: local copy tree and git mirror; remote rsync/SSH not differential-tested. |
| `verify` | `PARTIAL` | Reproducible-build mode tested for v2/v3 (`--reuse-remote-apk`, `--output-json`, native v1/v2 transplant). v1-only upstream comparison blocked (G12); repo mode does not verify the `entry.jar` signature (S2). |
| `checkupdates` | `PARTIAL` | `tests/checkupdates.rs`: HTTP, git `Tags`, `RepoManifest`, `--commit`, ignore/dry-run. `--auto`/`--autoonly`/merge-request paths not differential-tested. |
| `import` | `PARTIAL` | `tests/import.rs` and harness: local tree, Gradle worktree, templates, `.fdroid.yml`. Other upstream branches (Maven, submodules, `--url` variants) unverified. |
| `install` | `IMPLEMENTED_UNVERIFIED` | Native ADB client + mock tests only; no device/emulator differential (G10). |
| `readmeta` | `PARTIAL` | `tests/readmeta.rs`: silent on success, JSON, invalid YAML. Full upstream validation matrix not ported (G5). |
| `rewritemeta` | `TESTED_COMPATIBLE` | `tests/rewritemeta.rs`: deterministic, data-preserving, filters, stdin, data-loss refusal. |
| `lint` | `PARTIAL` | `tests/lint.rs`: licenses, categories, formatting, appid filters, exit codes. Upstream’s full check set and yamllint integration missing (G4). |
| `scanner` | `PARTIAL` | `tests/scanner.rs`: signatures and binary scanning. Signature dataset is not the upstream AGPL dataset (G11). |
| `signindex` | `TESTED_COMPATIBLE` | `tests/signindex.rs` + harness: `index.jar`, `index-v1.jar`, `entry.jar` entry names and signatures; upstream signs with apksigner (SHA-256), matched. |
| `btlog` | `TESTED_COMPATIBLE` | `tests/btlog.rs` + harness: same file set, `index-v2` and JAR entry names, ETag polling, archive. |
| `signatures` | `PARTIAL` | `tests/signatures.rs`: native signer SHA-256/schemes/certificate. Upstream file layout (`--write`, certificates) not fully compared. |
| `nightly` | `PARTIAL` | `tests/nightly*.rs`: signed APK, metadata, `--show-secret-var`. Upstream repository scaffolding/CI generation missing (G7). |
| `mirror` | `PARTIAL` | `tests/mirror.rs`: payload and optional sections. `?fingerprint=` index signature verification missing (G6). |
| `server` | `COMPATIBILITY_EXCEPTION` | Not an upstream command; local static server extension. |
| `search` | `COMPATIBILITY_EXCEPTION` | Not an upstream command; local index query extension. |
| `signapk` | `COMPATIBILITY_EXCEPTION` | Not an upstream command; direct native signing helper. |

## 3. Configuration matrix

Upstream `common.default_config` (2.4.6) vs the Rust `Config` struct.

| Key | Upstream default | Rust | Status |
|---|---|---|---|
| `repo_url` | placeholder URL | yes | `PARTIAL` (no `/repo` suffix validation) |
| `repo_name` | demo name | yes | `PARTIAL` |
| `repo_description` | demo text | yes | `PARTIAL` |
| `repo_icon` | `icon.png` | yes | `TESTED_COMPATIBLE` |
| `archive_name` | demo | no | `MISSING` |
| `archive_description` | demo | no | `MISSING` |
| `archive_older` | `0` | no | `MISSING` |
| `keystore` | `keystore.p12` | `repo_key`/`repo_cert`/`--keystore` | `PARTIAL` |
| `repo_keyalias` | — | yes | `PARTIAL` |
| `keyaliases` | `{}` | yes | `TESTED_COMPATIBLE` |
| `keydname` | — | yes | `PARTIAL` |
| `smartcardoptions` | `[]` | no | `MISSING` (PKCS#11 via CLI/HSM flags) |
| `sdk_path` | `$ANDROID_HOME` | yes | `PARTIAL` |
| `ndk_paths` | `{}` | yes | `PARTIAL` |
| `java_paths` | `None` | no | `MISSING` |
| `cachedir` | platform cache | no | `MISSING` |
| `ant`/`mvn3`/`gradle` | tool paths | no | `MISSING` |
| `scan_binary` | `false` | CLI `--scan-binary` | `PARTIAL` |
| `sync_from_local_copy_dir` | `false` | `--local-copy-dir` | `PARTIAL` |
| `allow_disabled_algorithms` | `false` | accepted no-op | `MISSING` |
| `keep_when_not_allowed` | `false` | CLI flag | `PARTIAL` |
| `per_app_repos` | `false` | no | `MISSING` |
| `make_current_version_link` | `false` | no | `MISSING` |
| `current_version_name_source` | `Name` | no | `MISSING` |
| `deploy_process_logs` | `false` | no | `MISSING` |
| `repo_maxage` | `0` | no | `MISSING` |
| `build_server_always` | `false` | no | `MISSING` |
| `char_limits` | name/summary/... | no | `MISSING` |
| `git_mirror_size_limit` | 10 GB | no | `MISSING` |
| `scanner_signature_sources` | `['suss']` | built-in | `PARTIAL` |
| `mirrors` | — | yes | `PARTIAL` |
| `servergitmirrors` | — | yes | `TESTED_COMPATIBLE` |
| `deploy_destination(s)` | — | yes | `PARTIAL` |
| `gpghome`/`gpgkey` | — | yes | `TESTED_COMPATIBLE` |

Config loading also differs: upstream merges defaults, validates types, rejects
`repo_url` without `/repo`, and resolves `$ANDROID_HOME`. Rust deserializes a
subset with `Option` fields and no unknown-key validation. This is G2.

## 4. Metadata matrix

Upstream `App` model (metadata.py) and Rust handling. “rewritemeta” preserves
fields generically; “update” only reads the strongly typed subset.

| Field | Upstream | Rust `update` | Rust `rewritemeta` |
|---|---|---|---|
| `Name`, `Summary`, `Description` | yes | yes (en-US only) | preserved |
| Localized `Name`/`Summary`/`Description` maps | yes | **no** | preserved |
| `License`, `SourceCode`, `IssueTracker`, `Website`, `Changelog` | yes | yes | preserved |
| `AuthorName`, `AuthorEmail`, `AuthorWebSite` | yes | yes | preserved |
| `Donate`, `Liberapay`, `OpenCollective`, `Bitcoin`, `Litecoin` | yes | `Donate` only | preserved |
| `Categories` | yes | yes | preserved |
| `AntiFeatures` | yes | **no** | preserved |
| `RequiresRoot` | yes | **no** | preserved |
| `RepoType`, `Repo`, `Binaries` | yes | **no** | preserved |
| `Builds` | yes | separate struct (subset) | preserved |
| `AllowedAPKSigningKeys` | yes | **no** | preserved |
| `MaintainerNotes` | yes | **no** | preserved |
| `ArchivePolicy` | yes | **no** | preserved |
| `AutoUpdateMode`, `UpdateCheckMode`, `UpdateCheckIgnore` | yes | checkupdates subset | preserved |
| `VercodeOperation`, `UpdateCheckName`, `UpdateCheckData` | yes | checkupdates subset | preserved |
| `CurrentVersion`, `CurrentVersionCode` | yes | `CurrentVersionCode` | preserved |
| `NoSourceSince` | yes | **no** | preserved |
| `Disabled`, `Provides` | yes | **no** | preserved |

The missing fields are not merely cosmetic: they change `index-v2.json`
(anti-features, localized names, preferred signer, release channels) and
therefore client behavior. This is G3.

## 5. Concrete gaps

| ID | Gap | Evidence | Priority |
|---|---|---|---|
| G1 | `update` lacks the upstream `-c` short option for `--create-metadata` | `fdroidserver update -c` → `unexpected argument '-c'`; upstream `-c, --create-metadata` | P2 |
| G2 | Config schema/defaults/precedence incomplete | `Config` struct has 17 fields vs 30+ upstream defaults; no type validation or `repo_url` suffix check | P1 |
| G3 | Index generation drops metadata fields and localizations | `update` builds `SourceApplication` from 17 fields; no `AntiFeatures`, `Translation`, localized maps, `AllowedAPKSigningKeys`, `RequiresRoot`, `Provides` | P1 |
| G4 | `lint` checks a subset | Only license/category/format; upstream validates the full metadata model and optionally yamllint | P2 |
| G5 | `readmeta` validation subset | Reports YAML/summary errors only; upstream runs the full metadata validator | P2 |
| G6 | `mirror` ignores `?fingerprint=` | `MirrorArgs` has no fingerprint; upstream `mirror.py` verifies `index-v1.jar` with `index.download_repo_index` | P1 (security) |
| G7 | `nightly` repository scaffolding missing | Rust publishes an APK/metadata; upstream generates deploy keys, README, git config, CI files and mirror setup | P2 |
| G8 | Build recipe fields silently ignored | `BuildRecipe` lacks `patch`, `extlibs`, `rm`, `submodules`, `sudo`, `timeout`, `forceversion`, `forcevercode`, `oldsdkloc`, `encoding`, `gradle`, `maven`, `binary`; serde ignores unknown keys | P1 (silent omission) |
| G9 | `build --server` unsupported | Local sandbox fallback, documented; issue #9 | P1 |
| G10 | `install` not differential-tested | Native ADB client, mock only; no device/emulator | P1 |
| G11 | Scanner signature dataset differs | Upstream SUSS dataset is AGPL and cannot be copied into this MIT repo | P2 |
| G12 | v1-only `verify` not compared with upstream | `apksigcopier` rejects apksigner DEFLATE with `Unsupported compresslevel` | P2 (blocked) |
| G13 | Repo `verify` does not check `entry.jar` signature | `verify_jar_contents` compares contents only | P1 (security) |
| G14 | Build sandbox fails open | Fixed: `BuildSandbox::ensure_available` aborts when `bwrap` is missing (#10) | Resolved |
| G15 | `signer-index.jar` not byte-identical | `jarsigner` embeds time and JDK `Created-By`; two upstream runs differ | `COMPATIBILITY_EXCEPTION` |
| G16 | `server`/`search`/`signapk` are not upstream commands | Extension commands | `COMPATIBILITY_EXCEPTION` |
| G17 | Upstream pytest suite not ported | 739 upstream tests; Rust has 124 tests | P1 (test infrastructure) |
| G18 | Error/exit-code parity not systematic | Ad-hoc assertions; no matrix of invalid inputs | P2 |
| G19 | Interruption/concurrency tests missing | No crash-during-publish/diff tests | P2 |
| G20 | `archive_older`/archive repository not implemented | Upstream moves old APKs to `archive/` | P2 |

## 6. Security and reliability findings

| ID | Severity | Finding | Evidence |
|---|---|---|---|
| S1 | High | Build sandbox fails open: missing `bwrap` silently disables isolation | **Resolved** (#10): `ensure_available` fails closed and `build_one` calls it before any recipe step; `--no-sandbox` is the only opt-out |
| S2 | Medium | Repository `verify` does not validate `entry.jar` PKCS#7 signature | `verify_jar_contents` filters `META-INF/` and compares bytes only |
| S3 | Medium | Mirror cannot verify index signatures (`?fingerprint=`) | `MirrorArgs` has no fingerprint; upstream does |
| S4 | Medium | 50 `unwrap()` calls in `src`; malformed ZIP/JSON can panic | `grep -rn '\.unwrap()' crates/*/src` |
| S5 | Low | HTTP `server` extension has no TLS/auth (binds `127.0.0.1:8080` by default) | `ServerArgs::bind` default |
| S6 | Medium | Unknown build recipe fields are ignored, so `patch`/`extlibs` recipes build the wrong tree | `BuildRecipe` without `deny_unknown_fields` |
| S7 | Low | Unsandboxed `--no-sandbox` is allowed and only documented | `BuildSandbox::disabled` |

Positive controls already present: native crypto (no shelling to Java),
`sh`-only script execution with `set -eu`, private files written `0600`, signer
socket `0600`, canonicalized static-file paths, explicit HTTP(S)-only mirror
URLs, and a purity check that forbids Python/Java in `crates/*/src`.

## 7. Issue breakdown

Existing:

- #1 `[tracking] Make the fdroidserver-rs runtime 100% Rust`
- #7 `build: define the external recipe toolchain policy`
- #9 `build: implement the remote buildserver protocol for --server`

Created from this audit (focused, with acceptance criteria):

- #10 build: fail closed when bubblewrap is unavailable (S1)
- #11 verify: validate the `entry.jar` signature (S2/G13)
- #12 config: complete `config.yml` schema, defaults and validation (G2)
- #13 update: emit the full metadata model and localizations (G3)
- #14 mirror: verify `index-v1.jar` with `?fingerprint=` (G6)
- #15 build: implement the remaining recipe fields (G8)
- #16 install: differential test against upstream with adb (G10)
- #17 lint/readmeta: full metadata validation (G4/G5)
- #18 nightly: repository scaffolding and CI generation (G7)
- #19 scanner: replace the AGPL signature dataset (G11)
- #20 cli: complete short-option/default parity (G1)
- #21 tests: port the upstream differential suite (G17)

Deferred/blocked (documented, not actionable yet):

- G12 v1-only upstream comparison (blocked by `apksigcopier`)
- G15 `signer-index.jar` byte equality (`COMPATIBILITY_EXCEPTION`)
- G16 extension commands (`COMPATIBILITY_EXCEPTION`)

## 8. Roadmap

| Phase | Work | Issues |
|---|---|---|
| P0 | Fail-closed sandbox, `entry.jar` signature verification | #10, #11 |
| P1 | Config schema, metadata model, mirror fingerprint, build recipe fields, install differential | #12, #13, #14, #15, #16 |
| P2 | Upstream test harness, lint/readmeta, nightly scaffolding, scanner dataset, CLI defaults | #17, #18, #19, #20, #21 |
| P3 | Archive repository (`archive_older`), deploy remote rsync, checkupdates auto/MR | G20 |
| P4 | Edge cases, exit codes, concurrency, large repos | G18, G19 |
| P5 | Final audit: no unexplained `MISSING`/`PARTIAL`/`IMPLEMENTED_UNVERIFIED` | all |

## 9. Differential testing strategy

Environment (all tests skip when unset):

```sh
FDROID=/tmp/fdroid-venv/bin/fdroid          # upstream 2.4.6
FDROIDSERVER_TEST_APK=.../app-release.apk
FDROIDSERVER_TEST_KEYSTORE=.../repo-signing.p12
FDROIDSERVER_TEST_STOREPASS=...
FDROIDSERVER_TEST_KEY_ALIAS=...
FDROIDSERVER_APKSIGNER=.../apksigner        # oracle only
FDROIDSERVER_AAPT2=.../aapt2                # oracle only
FDROIDSERVER_KEYTOOL=/usr/bin/keytool
FDROIDSERVER_TEST_JARSIGNER=.../jarsigner
FDROIDSERVER_TEST_JAVAC=.../javac
SOFTHSM2_CONF=... FDROIDSERVER_HSM_*        # HSM suites
```

Rules:

1. Identical fixtures per side, copied into separate temporary roots.
2. Compare exit code, stdout/stderr after normalization, generated files,
   file modes and side effects.
3. Normalize only volatile data: timestamps, `Date` headers, `repo/status/*`,
   ZIP timestamps, `Created-By`, random key material.
4. Never weaken an assertion to make a test pass; record the difference in this
   file and open an issue instead.
5. Upstream fixtures are AGPL; do not copy them into this MIT repository. Run
   the upstream checkout from an external path (`FDROID`/`FDROID_UPSTREAM`) and
   generate fixtures locally, or keep them under `tests/` only if their license
   permits redistribution.

Existing harnesses:

- `crates/fdroidserver-cli/tests/upstream_fixture.rs` (19 differential tests).
- `tests/parity_options.rs` (CLI option surface).
- Per-command behavioral tests (124 tests total).

Planned additions:

- upstream pytest port: invalid config/metadata, permission errors, duplicate
  metadata, invalid APK/signature, empty/large repos, network failures.
- interruption tests for publish/deploy/index atomic swap.
- exit-code matrix per command.

## 10. Baseline verification

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo run -q -p purity-check -- --root .
cargo test --workspace
```

Result at `fba078d`: all green, 124 Rust tests, 19 differential tests. The audit itself was produced at `7f43a3d`; the P0 sandbox fix landed after it.
A green run without the fixtures above exercises only the non-oracle paths.
