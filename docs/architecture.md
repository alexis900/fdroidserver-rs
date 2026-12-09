# Architecture

`fdroidserver-cli` is split by command family. `main.rs` keeps the clap
definitions, shared domain types and the dispatch table; each command handler
lives in its own module.

## Module map

| Module | Responsibility | Entry point |
|---|---|---|
| `main.rs` | `Cli`/`Command`, every `*Args` struct, shared types (`Config`, `Metadata`, `BuildRecipe`), dispatch, remaining handlers | `main` |
| `util.rs` | Hashing, timestamps and atomic file writes | `sha256_hex`, `file_sha256`, `write_if_changed`, `file_has_bytes`, `millis`, `modified_millis`, `now_millis`, `non_empty` |
| `git.rs` | Git process helpers | `run_git`, `git_output_in` |
| `verify.rs` | Reproducible-build verification, native v1/v2/v3 transplant | `verify` |
| `btlog.rs` | Binary transparency log | `btlog` |
| `deploy.rs` | Local copy, rsync destinations, git mirrors | `deploy` |
| `mirror.rs` | Repository mirroring and hash verification | `mirror` |
| `server.rs` | Static HTTP server and `/health/mirrors` | `serve` |
| `scanner.rs` | Non-free/tracking/binary scanner | `scanner`, `scan_directory`, `scan_apk` |
| `signindex.rs` | `index.jar`/`index-v1.jar`/`entry.jar` signing | `signindex` |
| `signapk.rs` | Direct APK signing (PEM/HSM) | `signapk` |
| `signatures.rs` | Signer fingerprint/scheme extraction | `signatures` |
| `gpgsign.rs` | Detached PGP signatures | `gpgsign` |
| `install.rs` | ADB install over the native client | `install` |
| `lint.rs` | Metadata linting | `lint` |
| `readmeta.rs` | Metadata summary/validation | `readmeta` |
| `rewritemeta.rs` | Canonical YAML rewriting | `rewritemeta` |
| `search.rs` | `index-v2.json` queries | `search` |

## Dependency rules

1. Command modules import from the crate root (`super::*`) and from
   `crate::util`/`crate::git`. They never import each other.
2. Shared helpers stay at the root until a second module needs them; then they
   move to `util`/`git` with `pub(crate)` visibility.
3. Handlers are `pub(crate)`; everything else stays private to its module.
4. `BuildSandbox`, `NativeJarSigner`, index types and the APK/signature crates
   remain the owners of isolation, signing, index and crypto logic.

## Remaining monolith groups

Still in `main.rs`, in the recommended extraction order:

1. `update` + diff helpers (`update`, `incremental_diffs`).
2. `build` + recipe/toolchain helpers (`build`, `build_one`, `create_repo_key`).
3. `publish` + signing identity helpers (`publish`, `publish_one`,
   `write_signer_index`, `load_apk_identity`).
4. `nightly` + `deploy_nightly`.
5. `checkupdates` (`checkupdates`, `check_one`, `check_tags`,
   `check_repomanifest`, `apply_auto_update`, `push_merge_request`).
6. `import_source` + Gradle/JNI/template helpers.
7. `init` + metadata skeleton helpers.

Each extraction must keep the public behavior identical and pass:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo run -q -p purity-check -- --root .
cargo test --workspace
```

## Adding a command

1. Add the `*Args` struct and the `Command` variant in `main.rs`.
2. Create `src/<command>.rs` with `pub(crate) fn|async fn <command>(args: <Args>)`.
3. Add `mod <command>;` and `use <command>::<command>;` to `main.rs`.
4. Add a behavioral test under `crates/fdroidserver-cli/tests/`.
