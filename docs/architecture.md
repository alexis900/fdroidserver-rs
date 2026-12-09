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
| `update.rs` | APK scan, index generation, diffs, icons | `update` |
| `build.rs` | Local recipes and sandboxed steps | `build` |
| `publish.rs` | APK signing and signer index | `publish` |
| `nightly.rs` | Nightly publish, archive and deploy | `nightly` |
| `checkupdates.rs` | HTTP, git tags and RepoManifest checks | `checkupdates` |
| `import.rs` | Metadata extraction from source trees | `import_source` |
| `init.rs` | Repository layout and signing key pair | `init` |
| `metadata.rs` | Canonical field order and atomic YAML writes | `canonical_metadata` |

## Dependency rules

1. Command modules import from the crate root (`super::*`) and from
   `crate::util`/`crate::git`. They never import each other.
2. Shared helpers stay at the root until a second module needs them; then they
   move to `util`/`git` with `pub(crate)` visibility.
3. Handlers are `pub(crate)`; everything else stays private to its module.
4. `BuildSandbox`, `NativeJarSigner`, index types and the APK/signature crates
   remain the owners of isolation, signing, index and crypto logic.

## `main.rs` responsibilities

`main.rs` now holds only:

- the clap model (`Cli`, `Command`, every `*Args` struct);
- shared domain types (`Config`, `Metadata`, `BuildRecipe`, `ApkSigningIdentity`,
  `IdentityOptions`);
- the dispatch table and `main`;
- signing identity loading and repository verification helpers used by more
  than one command.

New command logic goes into a module, not into `main.rs`. The extraction is
complete; `main.rs` is ~1.1k lines.

## Adding a command

1. Add the `*Args` struct and the `Command` variant in `main.rs`.
2. Create `src/<command>.rs` with `pub(crate) fn|async fn <command>(args: <Args>)`.
3. Add `mod <command>;` and `use <command>::<command>;` to `main.rs`.
4. Add a behavioral test under `crates/fdroidserver-cli/tests/`.
