//! Minimal `fdroid update`-compatible CLI.
//!
//! Reads APKs from `repo/` and metadata YAML from `metadata/`, then writes
//! `index-v2.json`, `index-v1.json` and `entry.json` without a database.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use clap::{Parser, Subcommand};
use fdroidserver_apk::{ApkReport, ApkVerifier, NativeApkVerifier};
use fdroidserver_index::{
    MirrorV2, entry_for, serialize_entry, serialize_index, serialize_index_v1,
};
use fdroidserver_repo::{
    SourceApplication, SourceCategory, SourceLocalization, SourcePermission, SourceRelease,
    SourceRepository, build_repository_spec,
};
use regex::Regex;
use rsa::pkcs8::EncodePrivateKey;
use serde::{Deserialize, Serialize};

mod btlog;
mod deploy;
mod git;
mod gpgsign;
mod install;
mod lint;
mod mirror;
mod readmeta;
mod rewritemeta;
mod scanner;
mod search;
mod server;
mod signapk;
mod signatures;
mod signindex;
mod util;
mod verify;

use btlog::btlog;
use deploy::deploy;
use gpgsign::gpgsign;
use install::install;
use lint::lint;
use mirror::mirror;
use readmeta::readmeta;
use rewritemeta::rewritemeta;
use scanner::{scan_apk, scan_directory, scanner as scanner_command};
use search::search;
use server::serve;
use signapk::signapk;
use signatures::signatures;
use signindex::signindex;
use util::{file_sha256, modified_millis, non_empty, now_millis, sha256_hex};
use verify::verify;

#[derive(Debug, Parser)]
#[command(name = "fdroidserver", about = "F-Droid repository tools in Rust")]
struct Cli {
    /// Verbose output (accepted for fdroidserver parity).
    #[arg(short = 'v', long, global = true)]
    verbose: bool,
    /// Quiet output (accepted for fdroidserver parity).
    #[arg(short = 'q', long, global = true)]
    quiet: bool,
    /// Metadata warnings policy (accepted for fdroidserver parity).
    #[arg(short = 'W', global = true)]
    warnings: Option<String>,
    /// Force colored output (accepted for fdroidserver parity).
    #[arg(long, global = true)]
    color: bool,
    /// Disable colored output (accepted for fdroidserver parity).
    #[arg(long = "no-color", global = true)]
    no_color: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate index-v2.json, index-v1.json and entry.json from repo/.
    Update(UpdateArgs),
    /// Build a local recipe from metadata YAML and copy the APK to repo/.
    Build(BuildArgs),
    /// Sign APKs from unsigned/ with the repository key and place them in repo/.
    Publish(PublishArgs),
    /// Read every metadata file, validate it and print a summary.
    #[command(name = "readmeta")]
    ReadMeta(ReadMetaArgs),
    /// Extract signer fingerprints and schemes from APKs.
    Signatures(SignaturesArgs),
    /// Rewrite metadata YAML files into a deterministic canonical form.
    Rewritemeta(RewritemetaArgs),
    /// Create config.yml, repo/, metadata/ and a signing key pair.
    Init(InitArgs),
    /// Download a remote repository, verifying index and APK hashes.
    Mirror(MirrorArgs),
    /// Add detached PGP signatures (.asc) to the published indexes with GnuPG.
    Gpgsign(GpgsignArgs),
    /// Check upstream metadata for new versions and update CurrentVersion fields.
    Checkupdates(CheckupdatesArgs),
    /// Extract package metadata from a local source tree into metadata/.
    Import(ImportArgs),
    /// Scan a source tree for non-free, tracking and prebuilt binary red flags.
    Scanner(ScannerArgs),
    /// Record published indexes in a binary transparency log (git repository).
    Btlog(BtlogArgs),
    /// Publish a signed APK and metadata as a nightly build.
    Nightly(NightlyArgs),
    /// Install a package from repo/ on a connected device with adb.
    Install(InstallArgs),
    /// Deploy the repository to a local or remote destination with rsync.
    Deploy(DeployArgs),
    /// Serve the repository over HTTP with a health endpoint.
    Server(ServerArgs),
    /// Verify index hashes, files, diffs and entry.jar contents.
    Verify(VerifyArgs),
    /// Search packages in index-v2.json.
    Search(SearchArgs),
    /// Lint metadata YAML files and their relation to the index.
    Lint(LintArgs),
    /// Sign an existing entry.json into entry.jar.
    #[command(name = "signindex")]
    SignIndex(SignIndexArgs),
    /// Sign an APK with v2/v3 using a PEM key and certificate.
    #[command(name = "signapk")]
    SignApk(SignApkArgs),
}

#[derive(Debug, Parser)]
struct UpdateArgs {
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    #[arg(long, default_value = "metadata")]
    metadata: PathBuf,
    /// Repository URL written into the index. Overrides config.yml.
    #[arg(long)]
    address: Option<String>,
    #[arg(long)]
    name: Option<String>,
    #[arg(long)]
    description: Option<String>,
    #[arg(long)]
    timestamp: Option<i64>,
    /// Additional mirror URL (repeatable).
    #[arg(long = "mirror")]
    mirrors: Vec<String>,
    /// Create skeleton metadata for APKs without it.
    #[arg(long)]
    create_metadata: bool,
    /// Delete APKs that have no metadata.
    #[arg(long)]
    delete_unknown: bool,
    /// Rename APKs to package_versionCode.apk.
    #[arg(long)]
    rename_apks: bool,
    /// Accepted for compatibility; pretty JSON is always emitted.
    #[arg(long)]
    pretty: bool,
    /// Accepted for compatibility; APKs are always reprocessed.
    #[arg(long)]
    clean: bool,
    /// Accepted for compatibility; update never signs indexes.
    #[arg(long)]
    nosign: bool,
    /// Accepted for compatibility; legacy signature algorithms are rejected.
    #[arg(long)]
    allow_disabled_algorithms: bool,
    #[arg(long = "create-key")]
    create_key: bool,
    #[arg(short = 'I', long)]
    icons: bool,
    #[arg(long = "use-date-from-apk")]
    use_date_from_apk: bool,
    #[arg(short = 'w', long)]
    wiki: bool,
}

#[derive(Debug, Parser)]
struct BuildArgs {
    /// Package name; metadata/<package>.yml must exist.
    package: Option<String>,
    /// Build only the latest version of each package.
    #[arg(short = 'l', long)]
    latest: bool,
    /// Stop on the first failure.
    #[arg(short = 's', long)]
    stop: bool,
    /// Put output under tmp/ and always build.
    #[arg(short = 't', long)]
    test: bool,
    #[arg(long)]
    server: bool,
    #[arg(long = "on-server")]
    on_server: bool,
    #[arg(long = "skip-scan")]
    skip_scan: bool,
    #[arg(long = "scan-binary")]
    scan_binary: bool,
    #[arg(long = "no-tarball")]
    no_tarball: bool,
    #[arg(short = 'r', long = "refresh-scanner")]
    refresh_scanner: bool,
    #[arg(short = 'f', long)]
    force: bool,
    #[arg(short = 'a', long)]
    all: bool,
    #[arg(long = "keep-when-not-allowed")]
    keep_when_not_allowed: bool,
    #[arg(short = 'w', long)]
    wiki: bool,
    #[arg(long, default_value = "metadata")]
    metadata: PathBuf,
    #[arg(long, default_value = "build")]
    build_dir: PathBuf,
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    /// Use an existing source tree instead of cloning Repo.
    #[arg(long)]
    source: Option<PathBuf>,
    /// Build entry by versionCode; defaults to the last one.
    #[arg(long)]
    version_code: Option<i64>,
    /// Disable the isolated build sandbox (requires user namespaces for the default).
    #[arg(long)]
    no_sandbox: bool,
    /// Do not fetch the source repository before building.
    #[arg(long)]
    no_refresh: bool,
    /// bubblewrap binary used by the build sandbox.
    #[arg(long, env = "FDROIDSERVER_BWRAP")]
    bwrap: Option<PathBuf>,
}

#[derive(Debug, Parser)]
struct PublishArgs {
    /// Application ID, optionally APPID:VERCODE.
    appid: Option<String>,
    #[arg(long, default_value = "unsigned")]
    unsigned: PathBuf,
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    #[arg(long, default_value = "metadata")]
    metadata: PathBuf,
    #[arg(long, env = "FDROIDSERVER_REPO_KEY")]
    key: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_REPO_CERT")]
    cert: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_REPO_KEYSTORE")]
    keystore: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_REPO_STOREPASS")]
    storepass: Option<String>,
    #[arg(
        long,
        env = "FDROIDSERVER_REPO_KEY_ALIAS",
        default_value = "fdroidserver-rs"
    )]
    key_alias: String,
    #[arg(long, default_value_t = 26)]
    min_sdk: u32,
    #[arg(long, env = "FDROIDSERVER_HSM_MODULE")]
    hsm_module: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_HSM_TOKEN")]
    hsm_token: Option<String>,
    #[arg(long, env = "FDROIDSERVER_HSM_PIN")]
    hsm_pin: Option<String>,
    #[arg(long, env = "FDROIDSERVER_HSM_KEY")]
    hsm_key: Option<String>,
    #[arg(long, env = "FDROIDSERVER_HSM_CERT")]
    hsm_cert: Option<PathBuf>,
    /// Exit non-zero when any APK fails to sign or verify.
    #[arg(short = 'e', long)]
    error_on_failed: bool,
}

#[derive(Debug, Parser)]
struct ReadMetaArgs {
    #[arg(long, default_value = "metadata")]
    metadata: PathBuf,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Parser)]
struct SignaturesArgs {
    /// APK files; defaults to every APK in --repo.
    apks: Vec<PathBuf>,
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    #[arg(long)]
    json: bool,
    /// Write one JSON signature file per APK to this directory.
    #[arg(long)]
    write: Option<PathBuf>,
    /// Write <package>_<versionCode>/signer-certificate.der under this directory.
    #[arg(long)]
    certificates: Option<PathBuf>,
    #[arg(long = "no-check-https")]
    no_check_https: bool,
}

#[derive(Debug, Parser)]
struct NightlyArgs {
    /// Signed APK to publish as a nightly build.
    #[arg(long)]
    apk: Option<PathBuf>,
    #[arg(long, default_value = "metadata")]
    metadata: PathBuf,
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    /// Nightly versionCode; defaults to YYYYMMDDHH in UTC.
    #[arg(long)]
    version_code: Option<i64>,
    /// versionName written to metadata; defaults to the APK value.
    #[arg(long)]
    version_name: Option<String>,
    #[arg(long)]
    name: Option<String>,
    #[arg(long)]
    summary: Option<String>,
    #[arg(long)]
    description: Option<String>,
    #[arg(long, default_value = "Unknown")]
    license: String,
    #[arg(long)]
    source_code: Option<String>,
    #[arg(long)]
    issue_tracker: Option<String>,
    #[arg(long, env = "FDROIDSERVER_REPO_KEY")]
    key: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_REPO_CERT")]
    cert: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_REPO_KEYSTORE")]
    keystore: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_REPO_STOREPASS")]
    storepass: Option<String>,
    #[arg(
        long,
        env = "FDROIDSERVER_REPO_KEY_ALIAS",
        default_value = "fdroidserver-rs"
    )]
    key_alias: String,
    #[arg(long, default_value_t = 26)]
    min_sdk: u32,
    #[arg(long, env = "FDROIDSERVER_HSM_MODULE")]
    hsm_module: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_HSM_TOKEN")]
    hsm_token: Option<String>,
    #[arg(long, env = "FDROIDSERVER_HSM_PIN")]
    hsm_pin: Option<String>,
    #[arg(long, env = "FDROIDSERVER_HSM_KEY")]
    hsm_key: Option<String>,
    #[arg(long, env = "FDROIDSERVER_HSM_CERT")]
    hsm_cert: Option<PathBuf>,
    /// Build metadata without signing or writing files.
    #[arg(long)]
    dry_run: bool,
    /// Derive SourceCode/IssueTracker from GitHub/GitLab CI environment.
    #[arg(long)]
    ci: bool,
    #[arg(long = "show-secret-var")]
    show_secret_var: bool,
    #[arg(long = "keep-private-keys")]
    keep_private_keys: bool,
    #[arg(long = "no-deploy")]
    no_deploy: bool,
    #[arg(long = "no-checksum")]
    no_checksum: bool,
    #[arg(long = "archive-older")]
    archive_older: Option<u32>,
    #[arg(long)]
    file: Option<PathBuf>,
}

#[derive(Debug, Parser)]
struct BtlogArgs {
    /// Repository directory whose indexes are logged.
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    /// Git repository used as the transparency log.
    #[arg(long, default_value = "binary_transparency")]
    git_repo: PathBuf,
    /// Base URL of the repository, used in the log README.
    #[arg(short = 'u', long)]
    url: Option<String>,
    #[arg(long, env = "FDROIDSERVER_GIT", default_value = "git")]
    git: PathBuf,
    /// Also log the archive section.
    #[arg(long)]
    archive: bool,
    /// Push the log to this git remote after committing.
    #[arg(long)]
    git_remote: Option<String>,
    /// Show what would change without committing or writing.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Parser)]
struct ScannerArgs {
    /// Source tree or APK to scan.
    source: Option<PathBuf>,
    /// Additional APK files to scan (repeatable).
    #[arg(long = "apk")]
    apks: Vec<PathBuf>,
    #[arg(long)]
    json: bool,
    #[arg(long = "allow-debuggable")]
    allow_debuggable: bool,
    #[arg(short = 'f', long)]
    force: bool,
    #[arg(short = 'r', long = "refresh")]
    refresh: bool,
    /// Exit with code 1 when findings are present.
    #[arg(short = 'e', long)]
    exit_code: bool,
    /// Do not report prebuilt binary files.
    #[arg(long)]
    no_binaries: bool,
    /// Skip paths with this prefix (repeatable, relative to the source).
    #[arg(long = "exclude")]
    excludes: Vec<String>,
}

#[derive(Debug, Parser)]
struct ImportArgs {
    /// Source tree to import (or use --url).
    source: Option<PathBuf>,
    /// Git URL to clone and import.
    #[arg(short = 'u', long)]
    url: Option<String>,
    /// Revision or branch to check out after cloning.
    #[arg(long)]
    rev: Option<String>,
    #[arg(long, default_value = "build")]
    build_dir: PathBuf,
    #[arg(long, default_value = "metadata")]
    metadata: PathBuf,
    /// Main Android project subdirectory inside the source tree.
    #[arg(short = 's', long)]
    subdir: Option<String>,
    /// Comma-separated categories.
    #[arg(short = 'c', long)]
    categories: Option<String>,
    /// Overall license of the project.
    #[arg(short = 'l', long)]
    license: Option<String>,
    /// Repository URL written to metadata (defaults to the git origin or path).
    #[arg(long)]
    repo: Option<String>,
    #[arg(long, default_value = "git")]
    repo_type: String,
    /// Overwrite an existing metadata/<package>.yml.
    #[arg(long)]
    force: bool,
    /// Do not add a disable: marker to the generated build entry.
    #[arg(long, visible_alias = "omit-disable")]
    no_disable: bool,
    #[arg(short = 'w', long)]
    wiki: bool,
}

#[derive(Debug, Parser)]
struct CheckupdatesArgs {
    /// Only check these application IDs.
    appids: Vec<String>,
    #[arg(long, default_value = "metadata")]
    metadata: PathBuf,
    /// Report changes without writing metadata files.
    #[arg(long)]
    dry_run: bool,
    #[arg(long)]
    json: bool,
    /// Generate/update Builds entries according to AutoUpdateMode.
    #[arg(long)]
    auto: bool,
    /// Only process apps whose AutoUpdateMode is not None/Static.
    #[arg(long)]
    autoonly: bool,
    /// Commit metadata changes to the surrounding git repository.
    #[arg(long)]
    commit: bool,
    /// Commit (and require a single APPID) like fdroidserver.
    #[arg(long = "merge-request")]
    merge_request: bool,
    /// Skip the clean-worktree check before committing.
    #[arg(long)]
    allow_dirty: bool,
    /// Upstream git command used for Tags and RepoManifest.
    #[arg(long, env = "FDROIDSERVER_GIT", default_value = "git")]
    git: PathBuf,
}

#[derive(Debug, Parser)]
struct GpgsignArgs {
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    #[arg(long, env = "FDROIDSERVER_GPG", default_value = "gpg")]
    gpg: PathBuf,
    /// GnuPG home directory.
    #[arg(long, env = "FDROIDSERVER_GPGHOME")]
    gpghome: Option<PathBuf>,
    /// Signing key selector (email, key id or fingerprint).
    #[arg(long, env = "FDROIDSERVER_GPGKEY")]
    gpgkey: Option<String>,
    /// Re-sign files whose .asc already exists.
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Parser)]
struct MirrorArgs {
    /// Base URL of the remote repository.
    url: String,
    /// Base directory; the repository is written to <DIR>/repo.
    #[arg(long)]
    output_dir: Option<PathBuf>,
    #[arg(long, default_value_t = 30)]
    timeout: u64,
    /// Re-download files even when the local hash already matches.
    #[arg(long)]
    force: bool,
    /// Also mirror the archive section.
    #[arg(long)]
    archive: bool,
    /// Mirror build logs next to APKs.
    #[arg(long)]
    build_logs: bool,
    /// Mirror detached PGP signatures (.asc).
    #[arg(long)]
    pgp_signatures: bool,
    /// Mirror source tarballs referenced by the index.
    #[arg(long)]
    src_tarballs: bool,
    /// Enable archive, build logs, PGP signatures and source tarballs.
    #[arg(long)]
    all: bool,
}

#[derive(Debug, Parser)]
struct InitArgs {
    /// Overwrite config.yml and signing files if they already exist.
    #[arg(long)]
    force: bool,
    /// Private key to create (PKCS#8 PEM).
    #[arg(long, default_value = "keystore.pem")]
    key: PathBuf,
    /// Self-signed certificate to create (PEM).
    #[arg(long, default_value = "keystore.cert.pem")]
    cert: PathBuf,
    /// X.509 distinguished name, for example "CN=repo, OU=F-Droid".
    #[arg(short = 'd', long)]
    distinguished_name: Option<String>,
    #[arg(long)]
    keystore: Option<PathBuf>,
    #[arg(long = "repo-keyalias")]
    repo_keyalias: Option<String>,
    #[arg(long = "android-home")]
    android_home: Option<PathBuf>,
    #[arg(long = "no-prompt")]
    no_prompt: bool,
    #[arg(long, default_value = "https://localhost/fdroid/repo")]
    repo_url: String,
    #[arg(long, default_value = "F-Droid repository")]
    repo_name: String,
    #[arg(long, default_value = "Local F-Droid repository")]
    repo_description: String,
}

#[derive(Debug, Parser)]
struct RewritemetaArgs {
    /// Only rewrite these application IDs.
    appids: Vec<String>,
    #[arg(long, default_value = "metadata")]
    metadata: PathBuf,
    /// List files that would change without writing anything.
    #[arg(short = 'l', long)]
    list: bool,
    /// Format from stdin and print the result to stdout.
    #[arg(short = 's', long)]
    stdin: bool,
}

#[derive(Debug, Deserialize)]
struct BuildMetadata {
    #[serde(rename = "Repo")]
    repo: Option<String>,
    #[serde(rename = "Builds", default)]
    builds: Vec<BuildRecipe>,
}

#[derive(Debug, Deserialize)]
struct BuildRecipe {
    #[serde(rename = "versionName")]
    version_name: String,
    #[serde(rename = "versionCode")]
    version_code: i64,
    #[serde(default)]
    commit: Option<String>,
    #[serde(default)]
    subdir: Option<String>,
    #[serde(default)]
    init: Option<String>,
    #[serde(default)]
    prebuild: Option<String>,
    #[serde(rename = "build")]
    build: String,
    #[serde(default)]
    output: Option<String>,
    #[serde(default)]
    srclibs: Vec<String>,
    /// NDK identifier (e.g. `r21`) or path; resolved through `ndk_paths`.
    #[serde(default)]
    ndk: Option<serde_yaml::Value>,
}

#[derive(Debug, Parser)]
struct InstallArgs {
    /// Package to install. Omit with --all.
    package: Option<String>,
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    /// Install every package in the repo.
    #[arg(short = 'a', long)]
    all: bool,
    /// Accepted for compatibility; no personal data is collected.
    #[arg(short = 'p', long = "privacy-mode", visible_alias = "no-privacy-mode")]
    privacy_mode: bool,
    /// Do not prompt (accepted for compatibility).
    #[arg(short = 'y', long)]
    yes: bool,
    /// Do not install anything.
    #[arg(short = 'n', long)]
    no: bool,
    /// Select a specific versionCode.
    #[arg(long)]
    version_code: Option<i64>,
    /// adb serial (`adb devices`).
    #[arg(long)]
    device: Option<String>,
    /// ADB server address.
    #[arg(
        long,
        env = "FDROIDSERVER_ADB_SERVER",
        default_value = "127.0.0.1:5037"
    )]
    adb_server: String,
}

#[derive(Debug, Parser)]
struct DeployArgs {
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    /// Local path or rsync destination (user@host:/path). Repeatable.
    #[arg(long = "destination")]
    destinations: Vec<String>,
    #[arg(long)]
    dry_run: bool,
    /// SSH identity file passed to rsync.
    #[arg(short = 'i', long = "identity-file")]
    identity_file: Option<PathBuf>,
    /// Accepted for compatibility with offline setups.
    #[arg(long = "local-copy-dir")]
    local_copy_dir: Option<PathBuf>,
    /// Skip rsync's content checksum (faster, but can miss same-size files).
    #[arg(long)]
    no_checksum: bool,
    #[arg(long = "no-keep-git-mirror-archive")]
    no_keep_git_mirror_archive: bool,
    /// Probe every mirror in index-v2.json after deploying.
    #[arg(long)]
    check_mirrors: bool,
    #[arg(long, env = "FDROIDSERVER_MIRROR_TIMEOUT", default_value_t = 10)]
    mirror_timeout: u64,
    /// Git mirror URL; repeatable. `servergitmirror` is accepted as an alias.
    #[arg(long = "git-mirror", alias = "servergitmirror")]
    git_mirrors: Vec<String>,
    /// Working directory for git mirrors.
    #[arg(long)]
    git_mirror_dir: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_GIT", default_value = "git")]
    git: PathBuf,
    #[arg(long, env = "RSYNC", default_value = "rsync")]
    rsync: PathBuf,
}

#[derive(Debug, Parser)]
struct ServerArgs {
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    #[arg(long, default_value = "127.0.0.1:8080")]
    bind: String,
    #[arg(long, env = "FDROIDSERVER_MIRROR_TIMEOUT", default_value_t = 10)]
    mirror_timeout: u64,
}

#[derive(Clone)]
struct ServerState {
    repo: PathBuf,
    mirror_timeout: Duration,
}

#[derive(Debug, Parser)]
struct VerifyArgs {
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    #[arg(long = "clean-up-verified")]
    clean_up_verified: bool,
    #[arg(long = "reuse-remote-apk")]
    reuse_remote_apk: bool,
    /// Print a JSON result on success.
    #[arg(long = "output-json")]
    output_json: bool,
}

#[derive(Debug, Parser)]
struct SearchArgs {
    query: String,
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    #[arg(long)]
    json: bool,
    #[arg(long, default_value_t = 20)]
    limit: usize,
}

#[derive(Debug, Parser)]
struct LintArgs {
    #[arg(long, default_value = "metadata")]
    metadata: PathBuf,
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    #[arg(long)]
    strict: bool,
    /// Also warn about formatting differences from rewritemeta.
    #[arg(short = 'f', long)]
    format: bool,
    #[arg(long = "force-yamllint")]
    force_yamllint: bool,
    /// Only lint these application IDs.
    appids: Vec<String>,
}

#[derive(Debug, Parser)]
struct SignIndexArgs {
    #[arg(long, default_value = "repo")]
    repo: PathBuf,
    #[arg(long, env = "FDROIDSERVER_REPO_KEYSTORE")]
    keystore: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_REPO_STOREPASS")]
    storepass: Option<String>,
    #[arg(
        long,
        env = "FDROIDSERVER_REPO_KEY_ALIAS",
        default_value = "fdroidserver-rs"
    )]
    key_alias: String,
    /// PKCS#8 PEM private key. With --cert, signs in Rust without Java.
    #[arg(long, env = "FDROIDSERVER_REPO_KEY")]
    key: Option<PathBuf>,
    /// PEM certificate matching --key.
    #[arg(long, env = "FDROIDSERVER_REPO_CERT")]
    cert: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_HSM_MODULE")]
    hsm_module: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_HSM_TOKEN")]
    hsm_token: Option<String>,
    #[arg(long, env = "FDROIDSERVER_HSM_PIN")]
    hsm_pin: Option<String>,
    #[arg(long, env = "FDROIDSERVER_HSM_KEY")]
    hsm_key: Option<String>,
    #[arg(long, env = "FDROIDSERVER_HSM_CERT")]
    hsm_cert: Option<PathBuf>,
}

#[derive(Debug, Parser)]
struct SignApkArgs {
    #[arg(long)]
    input: PathBuf,
    #[arg(long)]
    output: PathBuf,
    #[arg(long, env = "FDROIDSERVER_REPO_KEY")]
    key: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_REPO_CERT")]
    cert: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_HSM_MODULE")]
    hsm_module: Option<PathBuf>,
    #[arg(long, env = "FDROIDSERVER_HSM_TOKEN")]
    hsm_token: Option<String>,
    #[arg(long, env = "FDROIDSERVER_HSM_PIN")]
    hsm_pin: Option<String>,
    #[arg(long, env = "FDROIDSERVER_HSM_KEY")]
    hsm_key: Option<String>,
    #[arg(long, env = "FDROIDSERVER_HSM_CERT")]
    hsm_cert: Option<PathBuf>,
    #[arg(long, default_value_t = 26)]
    min_sdk: u32,
    #[arg(long, default_value = "fdroidserver-rs")]
    key_alias: String,
}

#[derive(Debug, Default, Deserialize)]
struct Config {
    repo_url: Option<String>,
    repo_name: Option<String>,
    repo_description: Option<String>,
    deploy_destination: Option<String>,
    #[serde(default)]
    deploy_destinations: Vec<String>,
    #[serde(default)]
    mirrors: Vec<String>,
    #[serde(default)]
    servergitmirrors: Vec<GitMirrorConfig>,
    repo_key: Option<PathBuf>,
    repo_cert: Option<PathBuf>,
    #[serde(alias = "repo_keyalias")]
    repo_key_alias: Option<String>,
    git_mirror_dir: Option<PathBuf>,
    gpghome: Option<PathBuf>,
    gpgkey: Option<String>,
    sdk_path: Option<PathBuf>,
    #[serde(default)]
    ndk_paths: BTreeMap<String, PathBuf>,
    repo_icon: Option<String>,
    keydname: Option<String>,
    #[serde(default)]
    keyaliases: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum GitMirrorConfig {
    Url(String),
    Options {
        url: String,
        #[serde(default)]
        index_only: bool,
    },
}

impl GitMirrorConfig {
    fn url(&self) -> &str {
        match self {
            Self::Url(url) => url,
            Self::Options { url, .. } => url,
        }
    }

    fn index_only(&self) -> bool {
        matches!(
            self,
            Self::Options {
                index_only: true,
                ..
            }
        )
    }
}

#[derive(Debug, Default, Deserialize)]
struct Metadata {
    #[serde(rename = "Name")]
    name: Option<String>,
    #[serde(rename = "Summary")]
    summary: Option<String>,
    #[serde(rename = "Description")]
    description: Option<String>,
    #[serde(rename = "License")]
    license: Option<String>,
    #[serde(rename = "SourceCode")]
    source_code: Option<String>,
    #[serde(rename = "IssueTracker")]
    issue_tracker: Option<String>,
    #[serde(rename = "Website")]
    website: Option<String>,
    #[serde(rename = "Changelog")]
    changelog: Option<String>,
    #[serde(rename = "AuthorName")]
    author_name: Option<String>,
    #[serde(rename = "AuthorEmail")]
    author_email: Option<String>,
    #[serde(rename = "AuthorWebSite")]
    author_website: Option<String>,
    #[serde(rename = "Categories", default)]
    categories: Vec<String>,
    #[serde(rename = "Donate", default)]
    donate: StringOrList,
    #[serde(rename = "CurrentVersionCode", default)]
    current_version_code: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(untagged)]
enum StringOrList {
    #[default]
    Empty,
    One(String),
    Many(Vec<String>),
}

impl StringOrList {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::Empty => Vec::new(),
            Self::One(value) => vec![value],
            Self::Many(values) => values,
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Update(args) => update(args).await,
        Command::Build(args) => build(args).await,
        Command::Publish(args) => publish(args),
        Command::ReadMeta(args) => readmeta(args),
        Command::Signatures(args) => signatures(args),
        Command::Rewritemeta(args) => rewritemeta(args),
        Command::Init(args) => init(args),
        Command::Mirror(args) => mirror(args).await,
        Command::Gpgsign(args) => gpgsign(args),
        Command::Checkupdates(args) => checkupdates(args).await,
        Command::Import(args) => import_source(args),
        Command::Scanner(args) => scanner_command(args),
        Command::Btlog(args) => btlog(args).await,
        Command::Nightly(args) => nightly(args),
        Command::Install(args) => install(args).await,
        Command::Deploy(args) => deploy(args).await,
        Command::Server(args) => serve(args).await,
        Command::Verify(args) => verify(args),
        Command::Search(args) => search(args),
        Command::Lint(args) => lint(args),
        Command::SignIndex(args) => signindex(args),
        Command::SignApk(args) => signapk(args),
    }
}

fn verify_repository(repo: &Path) -> Result<()> {
    let index = std::fs::read(repo.join("index-v2.json"))
        .context("index-v2.json is missing; run update first")?;
    let v1 = std::fs::read(repo.join("index-v1.json")).context("index-v1.json is missing")?;
    let entry_bytes = std::fs::read(repo.join("entry.json")).context("entry.json is missing")?;
    let jar = repo.join("entry.jar");
    if !jar.is_file() {
        bail!("entry.jar is missing; sign the repository before deploying");
    }
    let _: fdroidserver_index::IndexV1 = serde_json::from_slice(&v1)?;
    let _: fdroidserver_index::IndexV2 = serde_json::from_slice(&index)?;
    let entry: fdroidserver_index::Entry = serde_json::from_slice(&entry_bytes)?;
    let actual = sha256_hex(&std::fs::read(repo.join("index-v2.json"))?);
    if entry.index.sha256 != actual {
        bail!("entry.json does not match index-v2.json");
    }
    fdroidserver_repo::verify_jar_contents(&jar, &entry_bytes)?;
    Ok(())
}

fn apk_files(directory: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in
        std::fs::read_dir(directory).with_context(|| format!("reading {}", directory.display()))?
    {
        let path = entry?.path();
        if path.extension().is_some_and(|extension| extension == "apk") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

async fn build(mut args: BuildArgs) -> Result<()> {
    if args.test {
        args.repo = PathBuf::from("tmp/repo");
    }
    if let Some(package) = args.package.clone() {
        return build_one(&args, &package).await;
    }
    if !args.all {
        bail!("pass a package or --all");
    }
    let mut packages = Vec::new();
    for entry in std::fs::read_dir(&args.metadata)
        .with_context(|| format!("reading {}", args.metadata.display()))?
    {
        let path = entry?.path();
        if path.extension().and_then(|value| value.to_str()) == Some("yml")
            && let Some(stem) = path.file_stem().and_then(|value| value.to_str())
        {
            packages.push(stem.to_owned());
        }
    }
    packages.sort();
    let mut failures = Vec::new();
    for package in packages {
        if let Err(error) = build_one(&args, &package).await {
            eprintln!("{package}: {error:#}");
            failures.push(package.clone());
            if args.stop {
                break;
            }
        }
    }
    if !failures.is_empty() {
        bail!("{} package(s) failed to build", failures.len());
    }
    Ok(())
}

async fn build_one(args: &BuildArgs, package: &str) -> Result<()> {
    let metadata_path = args.metadata.join(format!("{package}.yml"));
    let metadata: BuildMetadata = serde_yaml::from_str(
        &std::fs::read_to_string(&metadata_path)
            .with_context(|| format!("reading {}", metadata_path.display()))?,
    )
    .with_context(|| format!("parsing {}", metadata_path.display()))?;
    let recipe = match args.version_code {
        Some(code) => metadata
            .builds
            .iter()
            .find(|build| build.version_code == code)
            .with_context(|| format!("no build with versionCode {code}"))?,
        None => metadata
            .builds
            .last()
            .context("metadata has no Builds entries")?,
    };

    let source = match &args.source {
        Some(path) => path.canonicalize().context("resolving --source")?,
        None => {
            let repo_url = metadata
                .repo
                .as_deref()
                .context("metadata Repo is required without --source")?;
            let target = args.build_dir.join(package);
            if !target.exists() {
                std::fs::create_dir_all(&args.build_dir)?;
                run_command(
                    &["clone", repo_url, target.to_str().context("build path")?],
                    &args.build_dir,
                    &BTreeMap::new(),
                )?;
            }
            if !args.no_refresh && !args.on_server && target.join(".git").is_dir() {
                let _ = std::process::Command::new("git")
                    .args(["fetch", "--all", "--prune"])
                    .current_dir(&target)
                    .status();
            }
            if let Some(commit) = &recipe.commit {
                run_command(&["checkout", commit], &target, &BTreeMap::new())?;
            }
            target
        }
    };
    let mut env: BTreeMap<String, String> = BTreeMap::new();
    let config = read_config();
    let sdk = config
        .sdk_path
        .clone()
        .map(|path| path.display().to_string())
        .or_else(|| std::env::var("ANDROID_HOME").ok())
        .or_else(|| std::env::var("ANDROID_SDK_ROOT").ok())
        .unwrap_or_else(|| {
            std::env::var("HOME")
                .map(|home| format!("{home}/Android/Sdk"))
                .unwrap_or_default()
        });
    env.insert("ANDROID_HOME".to_owned(), sdk.clone());
    env.insert("ANDROID_SDK_ROOT".to_owned(), sdk.clone());
    env.insert("BUILD_DIR".to_owned(), source.display().to_string());
    for srclib in &recipe.srclibs {
        let (name, revision) = srclib
            .split_once('@')
            .map(|(name, revision)| (name, Some(revision)))
            .unwrap_or((srclib.as_str(), None));
        let lib_metadata = args.metadata.join(format!("{name}.yml"));
        let lib: BuildMetadata = serde_yaml::from_str(
            &std::fs::read_to_string(&lib_metadata)
                .with_context(|| format!("reading {}", lib_metadata.display()))?,
        )?;
        let repo_url = lib
            .repo
            .as_deref()
            .with_context(|| format!("{name} has no Repo"))?;
        let dir = args.build_dir.join("srclibs").join(name);
        if !dir.exists() {
            std::fs::create_dir_all(args.build_dir.join("srclibs"))?;
            run_command(
                &["clone", repo_url, dir.to_str().context("srclib path")?],
                &args.build_dir,
                &BTreeMap::new(),
            )?;
        }
        if let Some(revision) = revision {
            run_command(&["checkout", revision], &dir, &BTreeMap::new())?;
        }
        env.insert(
            format!("SRCLIB_{}", name.to_ascii_uppercase().replace('-', "_")),
            dir.display().to_string(),
        );
        env.insert(format!("SRCLIB_{name}"), dir.display().to_string());
    }

    let mut sandbox = fdroidserver_build::BuildSandbox::from_env();
    if let Some(bwrap) = &args.bwrap {
        sandbox = sandbox.with_bwrap(bwrap);
    }
    if args.no_sandbox {
        sandbox = sandbox.disabled();
    }
    sandbox.allow_rw(&source);
    sandbox.allow_rw(&args.build_dir);
    sandbox.allow_ro(&sdk);
    sandbox
        .ensure_available()
        .context("the build sandbox is required but unavailable")?;

    let workdir = match &recipe.subdir {
        Some(subdir) => source.join(subdir),
        None => source.clone(),
    };
    if args.server {
        println!(
            "warning: --server (remote buildserver protocol) is not supported; \
             building in the local bubblewrap sandbox (see issue #9)"
        );
    }
    if args.refresh_scanner {
        println!("scanner signatures are built in; refresh ignored");
    }
    if !args.skip_scan {
        let mut findings = Vec::new();
        scan_directory(&workdir, &workdir, &[], true, &mut findings, 0)?;
        if !findings.is_empty() && !args.force {
            for finding in &findings {
                eprintln!(
                    "scanner: {}: {} ({})",
                    finding.path, finding.anti_feature, finding.signature
                );
            }
            bail!(
                "scanner found {} issue(s); use --skip-scan to build anyway",
                findings.len()
            );
        }
    }
    let ndk = recipe_ndk(recipe.ndk.as_ref(), &config.ndk_paths);
    let substitute = |script: &str| -> String {
        script
            .replace("$$SDK$$", &sdk)
            .replace("$$NDK$$", &ndk)
            .replace("$$COMMIT$$", recipe.commit.as_deref().unwrap_or_default())
            .replace("$$VERSION$$", &recipe.version_name)
            .replace("$$VERCODE$$", &recipe.version_code.to_string())
    };
    for step in [
        recipe.init.as_deref(),
        recipe.prebuild.as_deref(),
        Some(recipe.build.as_str()),
    ] {
        let Some(script) = step else { continue };
        let script = substitute(script);
        run_script(&script, &workdir, &env, &sandbox)?;
    }

    let output = match &recipe.output {
        Some(output) => workdir.join(output),
        None => first_apk(&workdir)?,
    };
    let output = output.canonicalize().with_context(|| {
        format!(
            "build output {} does not exist (set Builds.output)",
            output.display()
        )
    })?;
    std::fs::create_dir_all(&args.repo)?;
    let destination = args
        .repo
        .join(format!("{}_{}.apk", package, recipe.version_code));
    std::fs::copy(&output, &destination)?;
    if args.scan_binary {
        let mut findings = Vec::new();
        scan_apk(&destination, &mut findings)?;
        if !findings.is_empty() && !args.force {
            for finding in &findings {
                eprintln!(
                    "scanner: {}: {} ({})",
                    finding.path, finding.anti_feature, finding.signature
                );
            }
            bail!(
                "built APK contains {} known non-free signature(s)",
                findings.len()
            );
        }
    }

    let verifier = NativeApkVerifier::new(Duration::from_secs(60));
    let report = verifier
        .verify(&destination)
        .await
        .context("verifying built APK")?;
    if report.package_name != package {
        bail!(
            "built APK package {} does not match {}",
            report.package_name,
            package
        );
    }
    if report.version_code != recipe.version_code {
        bail!(
            "built APK versionCode {} does not match {}",
            report.version_code,
            recipe.version_code
        );
    }
    if report.version_name != recipe.version_name {
        bail!(
            "built APK versionName {} does not match {}",
            report.version_name,
            recipe.version_name
        );
    }
    println!(
        "built {} {} ({}) -> {}",
        report.package_name,
        report.version_name,
        report.version_code,
        destination.display()
    );
    Ok(())
}

enum ApkSigningIdentity {
    Pem {
        key_pem: String,
        cert_pem: String,
        fingerprint: String,
    },
    Hsm {
        signer: apksigner_rs::hsm::HsmSigner,
        fingerprint: String,
    },
}

impl ApkSigningIdentity {
    fn fingerprint(&self) -> &str {
        match self {
            Self::Pem { fingerprint, .. } | Self::Hsm { fingerprint, .. } => fingerprint,
        }
    }

    fn sign(&self, input: &Path, output: &Path, alias: &str, min_sdk: u32) -> Result<()> {
        match self {
            Self::Pem {
                key_pem, cert_pem, ..
            } => apksigner_rs::sign::sign_apk_v1_v2_v3(
                input, output, key_pem, cert_pem, alias, min_sdk,
            )
            .context("signing APK in Rust"),
            Self::Hsm { signer, .. } => apksigner_rs::sign::sign_apk_v2_v3_with_signer(
                input,
                output,
                signer,
                signer.certificate_der(),
                min_sdk,
            )
            .context("signing APK with the HSM"),
        }
    }
}

struct IdentityOptions<'a> {
    alias: &'a str,
    key: Option<&'a Path>,
    cert: Option<&'a Path>,
    keystore: Option<&'a Path>,
    storepass: Option<&'a str>,
    hsm_module: Option<&'a Path>,
    hsm_token: Option<&'a str>,
    hsm_pin: Option<&'a str>,
    hsm_key: Option<&'a str>,
    hsm_cert: Option<&'a Path>,
}

fn load_apk_identity(options: IdentityOptions<'_>) -> Result<ApkSigningIdentity> {
    if options.key.is_some()
        || options.cert.is_some()
        || options.keystore.is_some()
        || options.storepass.is_some()
    {
        let (key_pem, cert_pem) = load_signing_identity(
            options.key,
            options.cert,
            options.keystore,
            options.storepass,
            options.alias,
        )?;
        let fingerprint = apksigner_rs::pkcs12::certificate_sha256(&cert_pem)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        return Ok(ApkSigningIdentity::Pem {
            key_pem,
            cert_pem,
            fingerprint,
        });
    }
    if let (Some(module), Some(token), Some(pin), Some(key_label), Some(cert)) = (
        options.hsm_module,
        options.hsm_token,
        options.hsm_pin,
        options.hsm_key,
        options.hsm_cert,
    ) {
        let cert_pem =
            std::fs::read_to_string(cert).with_context(|| format!("reading {}", cert.display()))?;
        let fingerprint = apksigner_rs::pkcs12::certificate_sha256(&cert_pem)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        let signer = apksigner_rs::hsm::HsmSigner::open(
            module.to_str().unwrap_or_default(),
            token,
            pin,
            key_label,
            &cert_pem,
        )
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        return Ok(ApkSigningIdentity::Hsm {
            signer,
            fingerprint,
        });
    }
    bail!("a PEM/PKCS#12 identity or a complete --hsm-* set is required")
}

fn publish(args: PublishArgs) -> Result<()> {
    let config = read_config();
    std::fs::create_dir_all(&args.repo)?;
    let hsm_configured = args.hsm_module.is_some()
        && args.hsm_token.is_some()
        && args.hsm_pin.is_some()
        && args.hsm_key.is_some()
        && args.hsm_cert.is_some();
    let fixed_identity =
        if args.key.is_some() || args.cert.is_some() || (hsm_configured && args.keystore.is_none())
        {
            Some(load_apk_identity(IdentityOptions {
                alias: &args.key_alias,
                key: args.key.as_deref(),
                cert: args.cert.as_deref(),
                keystore: None,
                storepass: None,
                hsm_module: args.hsm_module.as_deref(),
                hsm_token: args.hsm_token.as_deref(),
                hsm_pin: args.hsm_pin.as_deref(),
                hsm_key: args.hsm_key.as_deref(),
                hsm_cert: args.hsm_cert.as_deref(),
            })?)
        } else {
            None
        };
    let storepass = if fixed_identity.is_none() {
        Some(
            args.storepass
                .clone()
                .or_else(|| std::env::var("FDROIDSERVER_REPO_STOREPASS").ok())
                .context("--storepass or FDROIDSERVER_REPO_STOREPASS is required")?,
        )
    } else {
        None
    };
    let keystore_path = if fixed_identity.is_none() {
        Some(
            args.keystore
                .clone()
                .or_else(|| std::env::var_os("FDROIDSERVER_REPO_KEYSTORE").map(PathBuf::from))
                .context("--keystore or FDROIDSERVER_REPO_KEYSTORE is required")?,
        )
    } else {
        None
    };
    let mut keystore_bytes = if let Some(keystore) = &keystore_path {
        std::fs::read(keystore).with_context(|| format!("reading {}", keystore.display()))?
    } else {
        Vec::new()
    };

    let (filter_app, filter_code) = match &args.appid {
        Some(value) => match value.split_once(':') {
            Some((app, code)) => (
                Some(app.to_owned()),
                Some(code.parse::<i64>().context("parsing APPID:VERCODE")?),
            ),
            None => (Some(value.clone()), None),
        },
        None => (None, None),
    };

    let mut apks = Vec::new();
    if args.unsigned.is_dir() {
        for entry in std::fs::read_dir(&args.unsigned)
            .with_context(|| format!("reading {}", args.unsigned.display()))?
        {
            let path = entry?.path();
            if path.extension().is_some_and(|extension| extension == "apk") {
                apks.push(path);
            }
        }
    } else {
        bail!("{} does not exist", args.unsigned.display());
    }
    apks.sort();
    if apks.is_empty() {
        println!("no APKs in {}", args.unsigned.display());
        return Ok(());
    }

    let mut failures = Vec::new();
    let mut published: BTreeMap<String, String> = BTreeMap::new();
    for path in apks {
        let info = match fdroidserver_apk::manifest::parse_apk(&path) {
            Ok(info) => info,
            Err(error) => {
                eprintln!("{}: invalid APK: {error}", path.display());
                failures.push(path);
                continue;
            }
        };
        if let Some(app) = &filter_app
            && &info.package_name != app
        {
            continue;
        }
        if let Some(code) = filter_code
            && info.version_code != code
        {
            continue;
        }
        let metadata_path = args.metadata.join(format!("{}.yml", info.package_name));
        if !metadata_path.is_file() {
            eprintln!(
                "{}: unexpected package {}: {} is missing",
                path.display(),
                info.package_name,
                metadata_path.display()
            );
            failures.push(path);
            continue;
        }
        let file_name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        if args.repo.join(&file_name).exists() {
            eprintln!(
                "{}: {file_name} already exists in {}",
                path.display(),
                args.repo.display()
            );
            failures.push(path);
            continue;
        }
        let alias = publish_key_alias(&info.package_name, &config);
        let loaded_identity;
        let identity = if let Some(identity) = &fixed_identity {
            identity
        } else {
            let storepass = storepass.as_deref().unwrap_or_default();
            let mut loaded =
                apksigner_rs::pkcs12::load_pkcs12_entry(&keystore_bytes, storepass, &alias)
                    .or_else(|error| {
                        if alias != args.key_alias {
                            apksigner_rs::pkcs12::load_pkcs12_entry(
                                &keystore_bytes,
                                storepass,
                                &args.key_alias,
                            )
                        } else {
                            Err(error)
                        }
                    });
            if loaded.is_err() {
                let keydname = config
                    .keydname
                    .clone()
                    .unwrap_or_else(|| "CN=F-Droid".to_owned());
                let generated = apksigner_rs::pkcs12::generate_rsa_entry(&alias, &keydname, 2048)?;
                let mut entries =
                    apksigner_rs::pkcs12::load_pkcs12_entries(&keystore_bytes, storepass)?;
                entries.push(generated);
                keystore_bytes = apksigner_rs::pkcs12::create_pkcs12(&entries, storepass)?;
                if let Some(keystore) = &keystore_path {
                    std::fs::write(keystore, &keystore_bytes)
                        .with_context(|| format!("writing {}", keystore.display()))?;
                }
                loaded =
                    apksigner_rs::pkcs12::load_pkcs12_entry(&keystore_bytes, storepass, &alias);
            }
            match loaded {
                Ok(identity) => {
                    loaded_identity = ApkSigningIdentity::Pem {
                        key_pem: identity.key_pem(),
                        cert_pem: identity.cert_pem(),
                        fingerprint: apksigner_rs::pkcs12::sha256_hex(&identity.cert_der),
                    };
                    &loaded_identity
                }
                Err(error) => {
                    eprintln!(
                        "{}: key alias {alias} is not available ({error}); key generation is not implemented",
                        path.display()
                    );
                    failures.push(path);
                    continue;
                }
            }
        };
        match publish_one(&args, &path, &info, identity, &alias) {
            Ok(target) => {
                println!(
                    "published {} {} ({}) -> {}",
                    info.package_name,
                    info.version_name,
                    info.version_code,
                    target.display()
                );
                published.insert(info.package_name.clone(), identity.fingerprint().to_owned());
            }
            Err(error) => {
                eprintln!("{}: {error:#}", path.display());
                failures.push(path);
            }
        }
    }

    if !published.is_empty() {
        let repo_alias = config
            .repo_key_alias
            .clone()
            .unwrap_or_else(|| args.key_alias.clone());
        if let Some(identity) = &fixed_identity {
            if let ApkSigningIdentity::Pem {
                key_pem, cert_pem, ..
            } = identity
            {
                write_signer_index(&args.repo, &published, key_pem, cert_pem, &repo_alias)?;
            } else {
                write_signer_index_json(&args.repo, &published)?;
            }
        } else {
            let storepass = storepass.as_deref().unwrap_or_default();
            let repo_identity =
                apksigner_rs::pkcs12::load_pkcs12_entry(&keystore_bytes, storepass, &repo_alias)
                    .map_err(|error| anyhow::anyhow!(error.to_string()))?;
            write_signer_index(
                &args.repo,
                &published,
                &repo_identity.key_pem(),
                &repo_identity.cert_pem(),
                &repo_alias,
            )?;
        }
    }
    if !failures.is_empty() {
        eprintln!("{} APK(s) failed to publish", failures.len());
        if args.error_on_failed {
            bail!("{} APK(s) failed to publish", failures.len());
        }
    }
    Ok(())
}

fn publish_key_alias(appid: &str, config: &Config) -> String {
    fn digest(value: &str) -> String {
        use md5::{Digest, Md5};
        let hex = format!("{:x}", Md5::digest(value.as_bytes()));
        hex[..8].to_owned()
    }
    match config.keyaliases.get(appid) {
        Some(alias) if alias.starts_with('@') => digest(&alias[1..]),
        Some(alias) => alias.clone(),
        None => digest(appid),
    }
}

fn signer_index_json(published: &BTreeMap<String, String>) -> String {
    format!(
        "{{{}}}",
        published
            .iter()
            .map(|(appid, fingerprint)| format!(
                "{}: {{\"signer\": {}}}",
                serde_json::to_string(appid).unwrap_or_else(|_| format!("\"{appid}\"")),
                serde_json::to_string(fingerprint).unwrap_or_else(|_| format!("\"{fingerprint}\""))
            ))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn write_signer_index_json(repo: &Path, published: &BTreeMap<String, String>) -> Result<()> {
    std::fs::write(repo.join("signer-index.json"), signer_index_json(published))?;
    Ok(())
}

fn write_signer_index(
    repo: &Path,
    published: &BTreeMap<String, String>,
    key_pem: &str,
    cert_pem: &str,
    alias: &str,
) -> Result<()> {
    use std::io::Write as _;
    let json = signer_index_json(published);
    std::fs::write(repo.join("signer-index.json"), &json)?;
    let jar_path = repo.join("signer-index.jar");
    let file = std::fs::File::create(&jar_path)
        .with_context(|| format!("creating {}", jar_path.display()))?;
    let mut jar = zip::ZipWriter::new(file);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    jar.start_file("signer-index.json", options)?;
    jar.write_all(json.as_bytes())?;
    jar.finish()?;
    apksigner_rs::jar::sign_jar_v1_jarsigner(
        "signer-index.json",
        json.as_bytes(),
        key_pem,
        cert_pem,
        alias,
        &jar_path,
    )
    .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    Ok(())
}

fn publish_one(
    args: &PublishArgs,
    path: &Path,
    info: &fdroidserver_apk::manifest::ManifestInfo,
    identity: &ApkSigningIdentity,
    alias: &str,
) -> Result<PathBuf> {
    let metadata_path = args.metadata.join(format!("{}.yml", info.package_name));
    if !metadata_path.is_file() {
        bail!(
            "unexpected package {}: {} is missing",
            info.package_name,
            metadata_path.display()
        );
    }
    let name = path
        .file_name()
        .context("unsigned APK has no file name")?
        .to_string_lossy()
        .into_owned();
    let expected = format!("{}_{}.apk", info.package_name, info.version_code);
    if name != expected {
        bail!("invalid name for published file: {name} (expected {expected})");
    }
    let target = args.repo.join(&name);
    if target.exists() {
        bail!("{} already exists in {}", name, args.repo.display());
    }
    let temporary = args.repo.join(format!(".{name}.tmp"));
    identity
        .sign(path, &temporary, alias, args.min_sdk)
        .with_context(|| format!("signing {}", path.display()))?;
    let verified = apksigner_rs::verify_apk_signature(&temporary);
    let verified = match verified {
        Ok(signature) => signature,
        Err(error) => {
            let _ = std::fs::remove_file(&temporary);
            bail!("signed APK failed verification: {error}");
        }
    };
    if verified.signer_sha256 != identity.fingerprint() {
        let _ = std::fs::remove_file(&temporary);
        bail!(
            "signed APK signer {} does not match key {}",
            verified.signer_sha256,
            identity.fingerprint()
        );
    }
    std::fs::rename(&temporary, &target)
        .with_context(|| format!("moving signed APK to {}", target.display()))?;
    if let ApkSigningIdentity::Pem {
        key_pem, cert_pem, ..
    } = identity
    {
        let idsig = PathBuf::from(format!("{}.idsig", target.display()));
        apksigner_rs::v4::sign_apk_v4(&target, &idsig, key_pem, cert_pem)
            .with_context(|| format!("writing {}", idsig.display()))?;
    }
    let stem = name.trim_end_matches(".apk");
    let tarball = args.unsigned.join(format!("{stem}_src.tar.gz"));
    if tarball.is_file() {
        std::fs::copy(&tarball, args.repo.join(format!("{stem}_src.tar.gz")))?;
    }
    Ok(target)
}

fn load_signing_identity(
    key: Option<&Path>,
    cert: Option<&Path>,
    keystore: Option<&Path>,
    storepass: Option<&str>,
    alias: &str,
) -> Result<(String, String)> {
    if let (Some(key), Some(cert)) = (key, cert) {
        let key_pem =
            std::fs::read_to_string(key).with_context(|| format!("reading {}", key.display()))?;
        let cert_pem =
            std::fs::read_to_string(cert).with_context(|| format!("reading {}", cert.display()))?;
        return Ok((key_pem, cert_pem));
    }
    let keystore = keystore.context("--keystore or --key/--cert is required")?;
    let storepass = storepass.context("--storepass is required")?;
    let identity = apksigner_rs::pkcs12::load_pkcs12_entry(
        &std::fs::read(keystore).with_context(|| format!("reading {}", keystore.display()))?,
        storepass,
        alias,
    )
    .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    Ok((identity.key_pem(), identity.cert_pem()))
}

const APP_FIELD_ORDER: &[&str] = &[
    "Disabled",
    "AntiFeatures",
    "Categories",
    "License",
    "AuthorName",
    "AuthorEmail",
    "AuthorWebSite",
    "WebSite",
    "SourceCode",
    "IssueTracker",
    "Translation",
    "Changelog",
    "Donate",
    "Liberapay",
    "OpenCollective",
    "Bitcoin",
    "Litecoin",
    "Name",
    "AutoName",
    "Summary",
    "Description",
    "RequiresRoot",
    "RepoType",
    "Repo",
    "Binaries",
    "Builds",
    "AllowedAPKSigningKeys",
    "MaintainerNotes",
    "ArchivePolicy",
    "AutoUpdateMode",
    "UpdateCheckMode",
    "UpdateCheckIgnore",
    "VercodeOperation",
    "UpdateCheckName",
    "UpdateCheckData",
    "CurrentVersion",
    "CurrentVersionCode",
    "NoSourceSince",
];

const BUILD_FIELD_ORDER: &[&str] = &[
    "versionName",
    "versionCode",
    "disable",
    "commit",
    "timeout",
    "subdir",
    "submodules",
    "sudo",
    "init",
    "patch",
    "gradle",
    "maven",
    "output",
    "binary",
    "srclibs",
    "oldsdkloc",
    "encoding",
    "forceversion",
    "forcevercode",
    "rm",
    "extlibs",
    "prebuild",
    "androidupdate",
    "target",
    "scanignore",
    "scandelete",
    "build",
    "buildjni",
    "ndk",
    "preassemble",
    "gradleprops",
    "antcommands",
    "postbuild",
    "novcheck",
    "antifeatures",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum FieldContext {
    App,
    Build,
    Other,
}

fn canonical_metadata(text: &str) -> Result<String> {
    let mut value: serde_yaml::Value = serde_yaml::from_str(text).context("invalid YAML")?;
    if let Some(mapping) = value.as_mapping_mut() {
        for (key, default) in [("AutoUpdateMode", "None"), ("UpdateCheckMode", "None")] {
            mapping
                .entry(serde_yaml::Value::String(key.to_owned()))
                .or_insert_with(|| serde_yaml::Value::String(default.to_owned()));
        }
    }
    if !matches!(value, serde_yaml::Value::Mapping(_)) {
        bail!("metadata must be a YAML mapping");
    }
    let canonical = reorder_value(&value, FieldContext::App)?;
    let mut output = serde_yaml::to_string(&canonical).context("serializing YAML")?;
    if !output.ends_with('\n') {
        output.push('\n');
    }
    let reparsed: serde_yaml::Value =
        serde_yaml::from_str(&output).context("re-parsing canonical YAML")?;
    if reparsed != value {
        bail!("canonical form would lose data; refusing to rewrite");
    }
    Ok(output)
}

fn reorder_value(value: &serde_yaml::Value, context: FieldContext) -> Result<serde_yaml::Value> {
    match value {
        serde_yaml::Value::Mapping(mapping) => reorder_mapping(mapping, context),
        serde_yaml::Value::Sequence(items) => Ok(serde_yaml::Value::Sequence(
            items
                .iter()
                .map(|item| reorder_value(item, FieldContext::Other))
                .collect::<Result<Vec<_>>>()?,
        )),
        serde_yaml::Value::Tagged(_) => {
            bail!("YAML tags are not supported; refusing to rewrite")
        }
        other => Ok(other.clone()),
    }
}

fn reorder_mapping(
    mapping: &serde_yaml::Mapping,
    context: FieldContext,
) -> Result<serde_yaml::Value> {
    let order: &[&str] = match context {
        FieldContext::App => APP_FIELD_ORDER,
        FieldContext::Build => BUILD_FIELD_ORDER,
        FieldContext::Other => &[],
    };
    let mut entries: BTreeMap<String, serde_yaml::Value> = BTreeMap::new();
    for (key, value) in mapping {
        let key = key
            .as_str()
            .with_context(|| format!("non-string key {key:?}; refusing to rewrite metadata"))?;
        let value = if key == "Builds" && context == FieldContext::App {
            reorder_builds(value)?
        } else {
            reorder_value(value, FieldContext::Other)?
        };
        entries.insert(key.to_owned(), value);
    }
    let mut output = serde_yaml::Mapping::new();
    for field in order {
        if let Some(value) = entries.remove(*field) {
            output.insert(serde_yaml::Value::String((*field).to_owned()), value);
        }
    }
    for (key, value) in entries {
        output.insert(serde_yaml::Value::String(key), value);
    }
    Ok(serde_yaml::Value::Mapping(output))
}

fn reorder_builds(value: &serde_yaml::Value) -> Result<serde_yaml::Value> {
    let items = value
        .as_sequence()
        .context("Builds must be a YAML sequence; refusing to rewrite")?;
    let mut builds = Vec::with_capacity(items.len());
    for item in items {
        let mapping = item
            .as_mapping()
            .context("every Builds entry must be a YAML mapping; refusing to rewrite")?;
        builds.push(reorder_mapping(mapping, FieldContext::Build)?);
    }
    Ok(serde_yaml::Value::Sequence(builds))
}

fn write_metadata_atomically(path: &Path, contents: &str) -> Result<()> {
    let file_name = path
        .file_name()
        .context("metadata path has no file name")?
        .to_string_lossy();
    let temporary = path.with_file_name(format!(".{file_name}.tmp-{}", std::process::id()));
    std::fs::write(&temporary, contents)
        .with_context(|| format!("writing {}", temporary.display()))?;
    if let Ok(metadata) = std::fs::metadata(path) {
        let _ = std::fs::set_permissions(&temporary, metadata.permissions());
    }
    if let Err(error) = std::fs::rename(&temporary, path) {
        let _ = std::fs::remove_file(&temporary);
        return Err(error).with_context(|| format!("replacing {}", path.display()));
    }
    Ok(())
}

fn init(args: InitArgs) -> Result<()> {
    if let Some(keystore) = &args.keystore {
        eprintln!(
            "warning: --keystore {} is accepted for compatibility; init writes a PEM key pair",
            keystore.display()
        );
    }
    if Path::new("config.yml").exists() && !args.force {
        bail!("config.yml already exists; refusing to overwrite (use --force)");
    }
    if (args.key.exists() || args.cert.exists()) && !args.force {
        bail!(
            "{} or {} already exists; refusing to overwrite (use --force)",
            args.key.display(),
            args.cert.display()
        );
    }
    std::fs::create_dir_all("repo").context("creating repo/")?;
    std::fs::create_dir_all("metadata").context("creating metadata/")?;

    let distinguished_name = args
        .distinguished_name
        .clone()
        .unwrap_or_else(default_distinguished_name);
    let mut params = rcgen::CertificateParams::default();
    for (kind, value) in parse_distinguished_name(&distinguished_name)? {
        params.distinguished_name.push(kind, value);
    }
    params.is_ca = rcgen::IsCa::NoCa;
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(3650);

    let private_key =
        rsa::PrivateKey::new(&mut rand::rngs::SysRng, 2048).context("generating RSA key")?;
    let key_pem = private_key
        .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
        .context("encoding private key")?;
    let key_pair = rcgen::KeyPair::from_pem(&key_pem).context("loading generated key")?;
    let certificate = params
        .self_signed(&key_pair)
        .context("creating self-signed certificate")?;
    let cert_pem = certificate.pem();

    write_private_file(&args.key, key_pem.as_bytes())?;
    std::fs::write(&args.cert, cert_pem.as_bytes())
        .with_context(|| format!("writing {}", args.cert.display()))?;

    let key_path = std::path::absolute(&args.key).unwrap_or_else(|_| args.key.clone());
    let cert_path = std::path::absolute(&args.cert).unwrap_or_else(|_| args.cert.clone());
    let config = format!(
        "# F-Droid repository configuration created by fdroidserver init\n\
         repo_url: {}\n\
         repo_name: {}\n\
         repo_description: {}\n\
         \n\
         # Signing identity generated by init. Export these before signing:\n\
         #   FDROIDSERVER_REPO_KEY={}\n\
         #   FDROIDSERVER_REPO_CERT={}\n",
        yaml_string(&args.repo_url),
        yaml_string(&args.repo_name),
        yaml_string(&args.repo_description),
        yaml_string(&key_path.display().to_string()),
        yaml_string(&cert_path.display().to_string()),
    );
    write_private_file(Path::new("config.yml"), config.as_bytes())?;
    if !Path::new(".gitignore").exists() {
        std::fs::write(
            ".gitignore",
            "/build/\n/repo/\n/tmp/\n/unsigned/\n*.pem\n*.p12\n*.key\n",
        )
        .context("writing .gitignore")?;
    }

    let fingerprint = apksigner_rs::pkcs12::certificate_sha256(&cert_pem)
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let cwd = std::env::current_dir()?;
    println!("initialized repository in {}", cwd.display());
    println!("  config.yml");
    println!("  repo/");
    println!("  metadata/");
    println!("  {} (private key, keep secret)", args.key.display());
    println!("  {} (certificate)", args.cert.display());
    println!("  distinguished name: {distinguished_name}");
    println!("  signer sha256: {fingerprint}");
    println!();
    println!("Next steps:");
    println!("  cp app.apk repo/");
    println!("  fdroidserver update --repo repo --metadata metadata");
    println!(
        "  FDROIDSERVER_REPO_KEY={} FDROIDSERVER_REPO_CERT={} fdroidserver signindex --repo repo",
        key_path.display(),
        cert_path.display()
    );
    Ok(())
}

fn default_distinguished_name() -> String {
    let hostname = std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "fdroid".to_owned());
    format!("CN={hostname}, OU=F-Droid")
}

fn parse_distinguished_name(input: &str) -> Result<Vec<(rcgen::DnType, String)>> {
    let mut entries = Vec::new();
    for part in input.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (key, value) = part
            .split_once('=')
            .with_context(|| format!("invalid distinguished name component {part:?}"))?;
        let kind = match key.trim().to_ascii_uppercase().as_str() {
            "CN" => rcgen::DnType::CommonName,
            "OU" => rcgen::DnType::OrganizationalUnitName,
            "O" => rcgen::DnType::OrganizationName,
            "L" => rcgen::DnType::LocalityName,
            "ST" => rcgen::DnType::StateOrProvinceName,
            "C" => rcgen::DnType::CountryName,
            other => bail!("unsupported distinguished name field {other}"),
        };
        entries.push((kind, value.trim().to_owned()));
    }
    if entries.is_empty() {
        bail!("distinguished name is empty");
    }
    Ok(entries)
}

fn yaml_string(value: &str) -> String {
    serde_yaml::to_string(value)
        .unwrap_or_else(|_| format!("{value:?}"))
        .trim_end()
        .to_owned()
}

fn write_private_file(path: &Path, contents: &[u8]) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("writing {}", path.display()))?;
    std::io::Write::write_all(&mut file, contents)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

const NO_GPG_SIGNED_FILES: &[&str] = &[
    "entry.jar",
    "index-v1.jar",
    "index.css",
    "index.html",
    "index.jar",
    "index.png",
    "index.xml",
    "signer-index.jar",
];

fn read_config() -> Config {
    match std::fs::read_to_string("config.yml") {
        Ok(contents) => serde_yaml::from_str(&contents).unwrap_or_default(),
        Err(_) => Config::default(),
    }
}

#[derive(Debug, Deserialize)]
struct CheckMetadata {
    #[serde(rename = "RepoType", default)]
    repo_type: Option<String>,
    #[serde(rename = "Repo", default)]
    repo: Option<String>,
    #[serde(rename = "UpdateCheckMode", default)]
    mode: Option<String>,
    #[serde(rename = "UpdateCheckData", default)]
    data: Option<String>,
    #[serde(rename = "UpdateCheckIgnore", default)]
    ignore: Option<String>,
    #[serde(rename = "CurrentVersion", default)]
    version: Option<String>,
    #[serde(rename = "CurrentVersionCode", default)]
    version_code: Option<i64>,
    #[serde(rename = "AutoUpdateMode", default)]
    auto_update_mode: Option<String>,
}

#[derive(Debug, Serialize)]
struct CheckResult {
    appid: String,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    #[serde(rename = "versionCode", skip_serializing_if = "Option::is_none")]
    version_code: Option<i64>,
    #[serde(rename = "previousVersion", skip_serializing_if = "Option::is_none")]
    previous_version: Option<String>,
    #[serde(
        rename = "previousVersionCode",
        skip_serializing_if = "Option::is_none"
    )]
    previous_version_code: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

async fn checkupdates(args: CheckupdatesArgs) -> Result<()> {
    if !args.metadata.is_dir() {
        bail!(
            "metadata directory {} does not exist",
            args.metadata.display()
        );
    }
    if args.merge_request && args.appids.len() != 1 {
        bail!("--merge-request requires exactly one APPID");
    }
    let commit = args.commit || args.merge_request;
    if commit && !args.allow_dirty {
        ensure_clean_worktree(&args.git)?;
    }
    if args.merge_request {
        prepare_merge_branch(&args.git, &args.appids[0])?;
    }
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&args.metadata)? {
        let path = entry?.path();
        if path.extension().and_then(|extension| extension.to_str()) == Some("yml") {
            files.push(path);
        }
    }
    files.sort();
    let wanted: BTreeSet<&str> = args.appids.iter().map(String::as_str).collect();
    let mut found = BTreeSet::new();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .context("building HTTP client")?;
    let mut results = Vec::new();
    let mut errors = 0usize;
    for path in files {
        let appid = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or_default()
            .to_owned();
        if !wanted.is_empty() && !wanted.contains(appid.as_str()) {
            continue;
        }
        found.insert(appid.clone());
        let result = check_one(&args, &client, &appid, &path).await;
        match result {
            Ok(result) => {
                print_check_result(&result);
                results.push(result);
            }
            Err(error) => {
                eprintln!("{appid}: {error:#}");
                errors += 1;
                results.push(CheckResult {
                    appid: appid.clone(),
                    status: "error".to_owned(),
                    version: None,
                    version_code: None,
                    previous_version: None,
                    previous_version_code: None,
                    error: Some(format!("{error:#}")),
                });
            }
        }
    }
    for appid in &wanted {
        if !found.contains(*appid) {
            eprintln!("{appid}: metadata file not found");
            errors += 1;
        }
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&results)?);
    }
    if args.merge_request {
        push_merge_request(&args.git, &args.appids[0])?;
    }
    if errors > 0 {
        bail!("checkupdates failed for {errors} app(s)");
    }
    Ok(())
}

fn print_check_result(result: &CheckResult) {
    let version = result.version.as_deref().unwrap_or("?");
    let code = result
        .version_code
        .map(|code| code.to_string())
        .unwrap_or_else(|| "?".to_owned());
    match result.status.as_str() {
        "updated" => println!(
            "{}: {version} ({code}) updated (was {}/{})",
            result.appid,
            result.previous_version.as_deref().unwrap_or("?"),
            result
                .previous_version_code
                .map(|code| code.to_string())
                .unwrap_or_else(|| "?".to_owned())
        ),
        "would-update" => println!("{}: {version} ({code}) would update", result.appid),
        "ignored" => println!("{}: {version} ({code}) ignored", result.appid),
        "skipped" => println!("{}: skipped", result.appid),
        "unsupported" => println!(
            "{}: skipped ({})",
            result.appid,
            result
                .error
                .as_deref()
                .unwrap_or("unsupported UpdateCheckMode")
        ),
        "unchanged" => println!("{}: {version} ({code}) unchanged", result.appid),
        _ => println!("{}: {}", result.appid, result.status),
    }
}

async fn check_one(
    args: &CheckupdatesArgs,
    client: &reqwest::Client,
    appid: &str,
    path: &Path,
) -> Result<CheckResult> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let metadata: CheckMetadata =
        serde_yaml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    let value: serde_yaml::Value =
        serde_yaml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    let auto_mode = metadata
        .auto_update_mode
        .as_deref()
        .unwrap_or("None")
        .trim()
        .to_owned();
    if args.autoonly && matches!(auto_mode.as_str(), "" | "None" | "Static") {
        return Ok(CheckResult {
            appid: appid.to_owned(),
            status: "skipped".to_owned(),
            version: metadata.version,
            version_code: metadata.version_code,
            previous_version: None,
            previous_version_code: None,
            error: None,
        });
    }
    let mode = metadata.mode.as_deref().unwrap_or("None").trim().to_owned();
    if matches!(mode.as_str(), "" | "None" | "Static") {
        return Ok(CheckResult {
            appid: appid.to_owned(),
            status: "skipped".to_owned(),
            version: metadata.version,
            version_code: metadata.version_code,
            previous_version: None,
            previous_version_code: None,
            error: None,
        });
    }
    let (version, version_code) = if mode == "HTTP" {
        check_http(client, metadata.data.as_deref()).await?
    } else if mode == "Tags" || mode.starts_with("Tags:") {
        if let Some(repo_type) = metadata.repo_type.as_deref()
            && repo_type != "git"
        {
            bail!("UpdateCheckMode: Tags only supports RepoType: git");
        }
        check_tags(
            &args.git,
            &mode,
            metadata.repo.as_deref(),
            metadata.data.as_deref(),
        )?
    } else if mode == "RepoManifest" || mode.starts_with("RepoManifest/") {
        if let Some(repo_type) = metadata.repo_type.as_deref()
            && repo_type != "git"
        {
            bail!("UpdateCheckMode: RepoManifest only supports RepoType: git");
        }
        check_repomanifest(&args.git, metadata.repo.as_deref(), appid, &mode)?
    } else {
        return Ok(CheckResult {
            appid: appid.to_owned(),
            status: "unsupported".to_owned(),
            version: metadata.version,
            version_code: metadata.version_code,
            previous_version: None,
            previous_version_code: None,
            error: Some(format!("unsupported UpdateCheckMode: {mode}")),
        });
    };
    if let Some(pattern) = &metadata.ignore
        && Regex::new(pattern)
            .with_context(|| format!("invalid UpdateCheckIgnore for {appid}"))?
            .is_match(&version)
    {
        return Ok(CheckResult {
            appid: appid.to_owned(),
            status: "ignored".to_owned(),
            version: Some(version),
            version_code: Some(version_code),
            previous_version: metadata.version,
            previous_version_code: metadata.version_code,
            error: None,
        });
    }
    let previous_code = metadata.version_code.unwrap_or(0);
    let status = if version_code <= previous_code {
        "unchanged"
    } else if args.dry_run {
        "would-update"
    } else {
        if args.auto && previous_code == 0 {
            bail!("--auto requires an existing CurrentVersionCode");
        }
        let mut value = value;
        let mapping = value
            .as_mapping_mut()
            .context("metadata must be a YAML mapping")?;
        let name = mapping
            .get(serde_yaml::Value::String("Name".to_owned()))
            .and_then(serde_yaml::Value::as_str)
            .unwrap_or(appid)
            .to_owned();
        let build_added = if args.auto {
            apply_auto_update(mapping, &auto_mode, &version, version_code)?
        } else {
            false
        };
        mapping.insert(
            serde_yaml::Value::String("CurrentVersion".to_owned()),
            serde_yaml::Value::String(version.clone()),
        );
        mapping.insert(
            serde_yaml::Value::String("CurrentVersionCode".to_owned()),
            serde_yaml::Value::Number(version_code.into()),
        );
        let canonical = canonical_metadata(&serde_yaml::to_string(&value)?)?;
        write_metadata_atomically(path, &canonical)?;
        if args.commit || args.merge_request {
            let message = if build_added {
                format!("Update {name} to {version_code}")
            } else {
                format!("Update CurrentVersionCode of {name} to {version_code}")
            };
            commit_metadata(&args.git, path, &message)?;
        }
        "updated"
    };
    Ok(CheckResult {
        appid: appid.to_owned(),
        status: status.to_owned(),
        version: Some(version),
        version_code: Some(version_code),
        previous_version: metadata.version,
        previous_version_code: metadata.version_code,
        error: None,
    })
}

fn check_repomanifest(
    git: &Path,
    repo: Option<&str>,
    appid: &str,
    mode: &str,
) -> Result<(String, i64)> {
    let repo = repo.context("UpdateCheckMode RepoManifest requires Repo")?;
    if !Path::new(repo).is_dir() {
        bail!("RepoManifest requires a local git Repo in this implementation");
    }
    let branch = mode
        .strip_prefix("RepoManifest/")
        .map(str::trim)
        .filter(|branch| !branch.is_empty());
    let rev = resolve_manifest_rev(git, Path::new(repo), branch)?;
    let output = std::process::Command::new(git)
        .args(["-C", repo, "ls-tree", "-r", "--name-only", &rev])
        .output()
        .with_context(|| format!("running {}", git.display()))?;
    if !output.status.success() {
        bail!(
            "git ls-tree failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let manifest_regex = Regex::new(r"<manifest\b[^>]*>").context("manifest regex")?;
    let mut best: Option<(String, i64)> = None;
    for path in String::from_utf8_lossy(&output.stdout).lines() {
        if !path.ends_with("AndroidManifest.xml") {
            continue;
        }
        let output = std::process::Command::new(git)
            .args(["-C", repo, "show", &format!("{rev}:{path}")])
            .output()
            .with_context(|| format!("running {}", git.display()))?;
        if !output.status.success() {
            continue;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let Some(tag) = manifest_regex
            .find(&text)
            .map(|value| value.as_str().to_owned())
        else {
            continue;
        };
        let Some(package) = capture_xml_attribute(&tag, r#"\bpackage\s*=\s*"([^"]+)""#) else {
            continue;
        };
        if package != appid {
            continue;
        }
        let Some(code) = capture_xml_attribute(&tag, r#"\bandroid:versionCode\s*=\s*"([0-9]+)""#)
            .and_then(|value| value.parse::<i64>().ok())
        else {
            continue;
        };
        let version = capture_xml_attribute(&tag, r#"\bandroid:versionName\s*=\s*"([^"]+)""#)
            .unwrap_or_else(|| code.to_string());
        if best.as_ref().is_none_or(|(_, current)| code > *current) {
            best = Some((version, code));
        }
    }
    best.context("no AndroidManifest.xml with versionCode and package found")
}

fn resolve_manifest_rev(git: &Path, repo: &Path, branch: Option<&str>) -> Result<String> {
    let candidates: Vec<String> = match branch {
        Some(branch) => vec![branch.to_owned(), format!("origin/{branch}")],
        None => vec!["HEAD".to_owned()],
    };
    for candidate in candidates {
        let status = std::process::Command::new(git)
            .current_dir(repo)
            .args([
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("{candidate}^{{commit}}"),
            ])
            .status()
            .with_context(|| format!("running {}", git.display()))?;
        if status.success() {
            return Ok(candidate);
        }
    }
    bail!("git revision not found: {}", branch.unwrap_or("HEAD"));
}

fn apply_auto_update(
    mapping: &mut serde_yaml::Mapping,
    mode: &str,
    version: &str,
    version_code: i64,
) -> Result<bool> {
    let mode = mode.trim();
    if matches!(mode, "" | "None" | "Static") {
        return Ok(false);
    }
    let Some(rest) = mode.strip_prefix("Version") else {
        bail!("invalid AutoUpdateMode: {mode}");
    };
    let rest = rest.trim();
    let (suffix, pattern) = if let Some(rest) = rest.strip_prefix('+') {
        match rest.split_once(char::is_whitespace) {
            Some((suffix, pattern)) => (suffix.trim().to_owned(), pattern.trim().to_owned()),
            None => (rest.trim().to_owned(), String::new()),
        }
    } else {
        (String::new(), rest.to_owned())
    };
    let Some(builds) = mapping
        .get_mut(serde_yaml::Value::String("Builds".to_owned()))
        .and_then(serde_yaml::Value::as_sequence_mut)
    else {
        return Ok(false);
    };
    let Some(last) = builds.last().and_then(serde_yaml::Value::as_mapping) else {
        return Ok(false);
    };
    let last_code = last
        .get(serde_yaml::Value::String("versionCode".to_owned()))
        .and_then(serde_yaml::Value::as_i64)
        .unwrap_or(0);
    if last_code > version_code {
        bail!("latest build recipe versionCode {last_code} is newer than {version_code}");
    }
    if last_code == version_code {
        return Ok(false);
    }
    let mut build = last.clone();
    build.insert(
        serde_yaml::Value::String("versionCode".to_owned()),
        serde_yaml::Value::Number(version_code.into()),
    );
    build.remove(serde_yaml::Value::String("disable".to_owned()));
    if build.contains_key(serde_yaml::Value::String("versionName".to_owned())) {
        build.insert(
            serde_yaml::Value::String("versionName".to_owned()),
            serde_yaml::Value::String(format!("{version}{suffix}")),
        );
    }
    if !pattern.is_empty() {
        build.insert(
            serde_yaml::Value::String("commit".to_owned()),
            serde_yaml::Value::String(
                pattern
                    .replace("%v", version)
                    .replace("%c", &version_code.to_string()),
            ),
        );
    }
    builds.push(serde_yaml::Value::Mapping(build));
    Ok(true)
}

fn prepare_merge_branch(git: &Path, appid: &str) -> Result<()> {
    let status = std::process::Command::new(git)
        .args(["checkout", "-q", "-B", appid])
        .status()
        .context("creating merge-request branch")?;
    if !status.success() {
        bail!("could not create branch {appid}");
    }
    Ok(())
}

fn push_merge_request(git: &Path, appid: &str) -> Result<()> {
    let has_origin = std::process::Command::new(git)
        .args(["remote", "get-url", "origin"])
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    if !has_origin {
        bail!("--merge-request requires a git origin remote");
    }
    let base = ["origin/main", "origin/master", "main", "master"]
        .into_iter()
        .find(|reference| {
            std::process::Command::new(git)
                .args(["rev-parse", "--verify", reference])
                .status()
                .map(|status| status.success())
                .unwrap_or(false)
        });
    if let Some(base) = base {
        let output = std::process::Command::new(git)
            .args(["rev-list", "--count", &format!("{base}..HEAD")])
            .output()
            .context("counting merge-request commits")?;
        if output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "0" {
            println!("checkupdates: no changes to push for {appid}");
            return Ok(());
        }
    }
    let mut command = std::process::Command::new(git);
    command.args([
        "push",
        "--force",
        "--set-upstream",
        "origin",
        &format!("HEAD:refs/heads/{appid}"),
    ]);
    if std::env::var_os("GITLAB_CI").is_some() || std::env::var_os("CI_PROJECT_URL").is_some() {
        command.args([
            "--push-option=merge_request.create",
            "--push-option=merge_request.remove_source_branch",
            "--push-option=merge_request.squash",
        ]);
    }
    let output = command.output().context("pushing merge-request branch")?;
    if !output.status.success() {
        bail!(
            "git push failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    println!("checkupdates: pushed merge-request branch {appid}");
    Ok(())
}

fn ensure_clean_worktree(git: &Path) -> Result<()> {
    let output = std::process::Command::new(git)
        .args(["status", "--porcelain"])
        .output();
    if let Ok(output) = output
        && output.status.success()
        && !output.stdout.is_empty()
    {
        bail!("git worktree has uncommitted changes (use --allow-dirty)");
    }
    Ok(())
}

fn commit_metadata(git: &Path, path: &Path, message: &str) -> Result<()> {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    for args in [
        vec!["add", "--", absolute.to_str().unwrap_or_default()],
        vec![
            "commit",
            "-qm",
            message,
            "--",
            absolute.to_str().unwrap_or_default(),
        ],
    ] {
        let output = std::process::Command::new(git)
            .args(&args)
            .output()
            .with_context(|| format!("running {}", git.display()))?;
        if !output.status.success() {
            bail!(
                "git {} failed: {}{}",
                args.join(" "),
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
    Ok(())
}

async fn check_http(client: &reqwest::Client, data: Option<&str>) -> Result<(String, i64)> {
    let data = data.context("UpdateCheckMode HTTP requires UpdateCheckData")?;
    let parts: Vec<&str> = data.split('|').collect();
    if parts.len() != 4 {
        bail!("UpdateCheckData must have four |-separated fields");
    }
    let code_page = fetch_check_page(client, parts[0]).await?;
    let code = apply_check_regex(parts[1], &code_page, "versionCode")?
        .context("no match for versionCode")?;
    let version_page = if parts[2] == "." {
        code_page
    } else {
        fetch_check_page(client, parts[2]).await?
    };
    let version = apply_check_regex(parts[3], &version_page, "versionName")?
        .context("no match for versionName")?;
    Ok((version, parse_version_code(&code)?))
}

fn check_tags(
    git: &Path,
    mode: &str,
    repo: Option<&str>,
    data: Option<&str>,
) -> Result<(String, i64)> {
    let repo = repo.context("UpdateCheckMode Tags requires Repo")?;
    let pattern = mode
        .strip_prefix("Tags:")
        .map(str::trim)
        .filter(|pattern| !pattern.is_empty());
    let output = std::process::Command::new(git)
        .args(["ls-remote", "--tags", "--refs", repo])
        .output()
        .with_context(|| format!("running {}", git.display()))?;
    if !output.status.success() {
        bail!(
            "git ls-remote failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let filter = pattern
        .map(Regex::new)
        .transpose()
        .context("invalid Tags pattern")?;
    let mut tags = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Some(tag) = line
            .split('\t')
            .nth(1)
            .and_then(|reference| reference.strip_prefix("refs/tags/").map(str::to_owned))
        else {
            continue;
        };
        if filter.as_ref().is_none_or(|filter| filter.is_match(&tag)) {
            tags.push(tag);
        }
    }
    if tags.is_empty() {
        bail!("no matching tags found");
    }
    let (file_code, code_regex, file_version, version_regex) = match data {
        Some(data) => {
            let parts: Vec<&str> = data.split('|').collect();
            if parts.len() != 4 {
                bail!("UpdateCheckData must have four |-separated fields");
            }
            (parts[0], parts[1], parts[2], parts[3])
        }
        None => ("", "", "", ""),
    };
    if !file_code.is_empty() || (!file_version.is_empty() && file_version != ".") {
        bail!("file-based UpdateCheckData is not supported for UpdateCheckMode: Tags");
    }
    let mut best: Option<(String, i64)> = None;
    for tag in tags {
        let code =
            apply_check_regex(code_regex, &tag, "versionCode")?.unwrap_or_else(|| tag.clone());
        let version =
            apply_check_regex(version_regex, &tag, "versionName")?.unwrap_or_else(|| tag.clone());
        let code = parse_version_code(&code)?;
        if best.as_ref().is_none_or(|(_, current)| code > *current) {
            best = Some((version, code));
        }
    }
    best.context("no tag produced version information")
}

async fn fetch_check_page(client: &reqwest::Client, url: &str) -> Result<String> {
    let parsed = reqwest::Url::parse(url).with_context(|| format!("invalid URL {url}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        bail!("only http:// and https:// version-check URLs are supported");
    }
    let response = client
        .get(parsed)
        .send()
        .await
        .with_context(|| format!("downloading {url}"))?;
    if !response.status().is_success() {
        bail!("HTTP {} for {url}", response.status());
    }
    let text = response
        .text()
        .await
        .with_context(|| format!("reading {url}"))?;
    if text.len() > 2 * 1024 * 1024 {
        bail!("{url} is larger than 2 MiB");
    }
    Ok(text)
}

fn apply_check_regex(pattern: &str, text: &str, field: &str) -> Result<Option<String>> {
    if pattern.is_empty() {
        return Ok(None);
    }
    let regex = Regex::new(pattern).with_context(|| format!("invalid {field} regex"))?;
    let captures = regex
        .captures(text)
        .with_context(|| format!("no match for {field}"))?;
    let value = captures
        .get(1)
        .with_context(|| format!("{field} regex needs a capture group"))?
        .as_str()
        .trim()
        .to_owned();
    Ok(Some(value))
}

fn parse_version_code(value: &str) -> Result<i64> {
    let cleaned = value.trim().replace('_', "");
    if let Ok(code) = cleaned.parse::<i64>()
        && code > 0
    {
        return Ok(code);
    }
    if let Some(hex) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
        && let Ok(code) = i64::from_str_radix(hex, 16)
        && code > 0
    {
        return Ok(code);
    }
    bail!("invalid versionCode {value:?}")
}

fn import_source(args: ImportArgs) -> Result<()> {
    let mut cloned = None;
    let mut local_metadata = false;
    let source = match (&args.source, &args.url) {
        (Some(_), Some(_)) => bail!("pass a source path or --url, not both"),
        (None, None) => {
            if !Path::new(".git").is_dir() {
                bail!("a source path, --url or a git worktree is required");
            }
            local_metadata = true;
            std::env::current_dir()?
        }
        (Some(path), None) => path
            .canonicalize()
            .with_context(|| format!("resolving {}", path.display()))?,
        (None, Some(url)) => {
            std::fs::create_dir_all(&args.build_dir)?;
            let temporary = args
                .build_dir
                .join(format!(".import-{}", std::process::id()));
            if temporary.exists() {
                std::fs::remove_dir_all(&temporary)?;
            }
            let mut command = std::process::Command::new("git");
            command.arg("clone");
            if args.rev.is_none() {
                command.args(["--depth", "1"]);
            }
            command.arg(url).arg(&temporary);
            let output = command.output().context("running git clone")?;
            if !output.status.success() {
                bail!(
                    "git clone failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            if let Some(rev) = &args.rev {
                let output = std::process::Command::new("git")
                    .args(["checkout", rev])
                    .current_dir(&temporary)
                    .output()
                    .context("running git checkout")?;
                if !output.status.success() {
                    bail!(
                        "git checkout {rev} failed: {}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
            }
            cloned = Some(temporary.clone());
            temporary
                .canonicalize()
                .with_context(|| format!("resolving {}", temporary.display()))?
        }
    };
    if !source.is_dir() {
        bail!("{} is not a directory", source.display());
    }
    let source_label = args
        .url
        .clone()
        .unwrap_or_else(|| source.display().to_string());
    let manifest = find_source_manifest(&source, args.subdir.as_deref())?;
    let text = std::fs::read_to_string(&manifest)
        .with_context(|| format!("reading {}", manifest.display()))?;
    let manifest_tag = Regex::new(r"<manifest\b[^>]*>")
        .expect("manifest regex")
        .find(&text)
        .map(|value| value.as_str().to_owned())
        .context("no <manifest> element in AndroidManifest.xml")?;
    let package = capture_xml_attribute(&manifest_tag, r#"\bpackage\s*=\s*"([^"]+)""#)
        .context("AndroidManifest.xml has no package attribute")?;
    let version_name =
        capture_xml_attribute(&manifest_tag, r#"\bandroid:versionName\s*=\s*"([^"]+)""#);
    let manifest_version_code =
        capture_xml_attribute(&manifest_tag, r#"\bandroid:versionCode\s*=\s*"([0-9]+)""#)
            .map(|value| value.parse::<i64>().context("parsing android:versionCode"))
            .transpose()?;
    let (gradle_version_name, gradle_version_code) = gradle_version(&source);
    let version_code = manifest_version_code.or(gradle_version_code).unwrap_or(0);
    if version_code == 0 {
        eprintln!(
            "warning: no android:versionCode in {manifest:?}",
            manifest = manifest.display()
        );
    }
    let relative = manifest
        .parent()
        .and_then(|parent| parent.strip_prefix(&source).ok())
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(|parent| parent.to_string_lossy().replace('\\', "/"));
    let template = detect_import_template(&source)?;
    let generic = template.kind == ImportTemplateKind::None;
    let minimal = generic && (local_metadata || args.url.is_some());
    let subdir = if minimal {
        args.subdir.clone()
    } else {
        args.subdir.clone().or(relative)
    };
    let project = subdir
        .as_deref()
        .map(|subdir| source.join(subdir))
        .unwrap_or_else(|| source.clone());
    let template = detect_import_template(&source)?;
    let name = template
        .name
        .clone()
        .or_else(|| gradle_project_name(&project))
        .unwrap_or_else(|| {
            source
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("Imported app")
                .to_owned()
        });
    let license = args
        .license
        .clone()
        .or_else(|| template.license.clone())
        .unwrap_or_else(|| "Unknown".to_owned());
    let description = template
        .description
        .clone()
        .unwrap_or_else(|| "TODO: describe this application.\n".to_owned());
    let version_name = version_name
        .or(gradle_version_name)
        .or_else(|| template.version_name.clone());
    let version_code = if version_code == 0 {
        template.version_code.unwrap_or(0)
    } else {
        version_code
    };
    let version_name = version_name.or_else(|| minimal.then(|| "Unknown".to_owned()));
    let (mut source_code, issue_tracker) = template_source_links(args.url.as_deref());
    if source_code.is_none() {
        source_code = template.repository.clone();
    }
    let repo = args
        .repo
        .clone()
        .or_else(|| git_output(&source, &["config", "--get", "remote.origin.url"]))
        .unwrap_or_else(|| source_label.clone());
    let commit = git_output(&source, &["rev-parse", "HEAD"]);
    let categories: Vec<String> = args
        .categories
        .as_deref()
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .filter(|categories: &Vec<String>| !categories.is_empty())
        .unwrap_or_default();
    let destination = if local_metadata {
        PathBuf::from(".fdroid.yml")
    } else {
        args.metadata.join(format!("{package}.yml"))
    };
    if destination.exists() && !args.force {
        bail!(
            "{} already exists (use --force to overwrite)",
            destination.display()
        );
    }

    let mut build = serde_yaml::Mapping::new();
    if let Some(version) = &version_name {
        build.insert(
            serde_yaml::Value::String("versionName".to_owned()),
            serde_yaml::Value::String(version.clone()),
        );
    }
    build.insert(
        serde_yaml::Value::String("versionCode".to_owned()),
        serde_yaml::Value::Number(version_code.into()),
    );
    if !(args.no_disable || (minimal && local_metadata)) {
        build.insert(
            serde_yaml::Value::String("disable".to_owned()),
            serde_yaml::Value::String(
                "Generated by `fdroidserver import` - check version fields and commit".to_owned(),
            ),
        );
    }
    if let Some(commit) = &commit {
        build.insert(
            serde_yaml::Value::String("commit".to_owned()),
            serde_yaml::Value::String(commit.clone()),
        );
    }
    if let Some(subdir) = &subdir {
        build.insert(
            serde_yaml::Value::String("subdir".to_owned()),
            serde_yaml::Value::String(subdir.clone()),
        );
    }
    if !minimal {
        build.insert(
            serde_yaml::Value::String("build".to_owned()),
            serde_yaml::Value::String("echo \"TODO: set the build command\"\n".to_owned()),
        );
        build.insert(
            serde_yaml::Value::String("output".to_owned()),
            serde_yaml::Value::String("app-release.apk".to_owned()),
        );
    }
    if source.join(".gitmodules").is_file() {
        build.insert(
            serde_yaml::Value::String("submodules".to_owned()),
            serde_yaml::Value::Bool(true),
        );
    }
    if project.join("jni").is_dir() {
        build.insert(
            serde_yaml::Value::String("buildjni".to_owned()),
            yaml_sequence(&["yes"]),
        );
    }
    if project.join("build.gradle").is_file() || project.join("build.gradle.kts").is_file() {
        build.insert(
            serde_yaml::Value::String("gradle".to_owned()),
            yaml_sequence(&["yes"]),
        );
    }
    match template.kind {
        ImportTemplateKind::Flutter => apply_flutter_build(&mut build),
        ImportTemplateKind::ReactNative => apply_react_native_build(&mut build),
        ImportTemplateKind::None => {}
    }

    let mut app = serde_yaml::Mapping::new();
    if !categories.is_empty() {
        app.insert(
            serde_yaml::Value::String("Categories".to_owned()),
            serde_yaml::Value::Sequence(
                categories
                    .into_iter()
                    .map(serde_yaml::Value::String)
                    .collect(),
            ),
        );
    }
    app.insert(
        serde_yaml::Value::String("License".to_owned()),
        serde_yaml::Value::String(license),
    );
    if !minimal {
        app.insert(
            serde_yaml::Value::String("Name".to_owned()),
            serde_yaml::Value::String(name),
        );
        app.insert(
            serde_yaml::Value::String("Summary".to_owned()),
            serde_yaml::Value::String(format!("Imported from {source_label}")),
        );
        app.insert(
            serde_yaml::Value::String("Description".to_owned()),
            serde_yaml::Value::String(description),
        );
    }
    app.insert(
        serde_yaml::Value::String("RepoType".to_owned()),
        serde_yaml::Value::String(args.repo_type),
    );
    app.insert(
        serde_yaml::Value::String("Repo".to_owned()),
        serde_yaml::Value::String(repo),
    );
    if let Some(source_code) = source_code {
        app.insert(
            serde_yaml::Value::String("SourceCode".to_owned()),
            serde_yaml::Value::String(source_code),
        );
    }
    if let Some(issue_tracker) = issue_tracker {
        app.insert(
            serde_yaml::Value::String("IssueTracker".to_owned()),
            serde_yaml::Value::String(issue_tracker),
        );
    }
    if let Some(website) = &template.website {
        app.insert(
            serde_yaml::Value::String("Website".to_owned()),
            serde_yaml::Value::String(website.clone()),
        );
    }
    if let Some(update_check_data) = &template.update_check_data {
        app.insert(
            serde_yaml::Value::String("UpdateCheckData".to_owned()),
            serde_yaml::Value::String(update_check_data.clone()),
        );
    }
    app.insert(
        serde_yaml::Value::String("Builds".to_owned()),
        serde_yaml::Value::Sequence(vec![serde_yaml::Value::Mapping(build)]),
    );
    app.insert(
        serde_yaml::Value::String("AutoUpdateMode".to_owned()),
        serde_yaml::Value::String("Version".to_owned()),
    );
    app.insert(
        serde_yaml::Value::String("UpdateCheckMode".to_owned()),
        serde_yaml::Value::String("Tags".to_owned()),
    );
    if let Some(version) = &version_name {
        app.insert(
            serde_yaml::Value::String("CurrentVersion".to_owned()),
            serde_yaml::Value::String(version.clone()),
        );
    }
    app.insert(
        serde_yaml::Value::String("CurrentVersionCode".to_owned()),
        serde_yaml::Value::Number(version_code.into()),
    );

    let canonical = canonical_metadata(&serde_yaml::to_string(&serde_yaml::Value::Mapping(app))?)?;
    if !local_metadata {
        std::fs::create_dir_all(&args.metadata)
            .with_context(|| format!("creating {}", args.metadata.display()))?;
    }
    write_metadata_atomically(&destination, &canonical)?;
    if let Some(temporary) = cloned {
        let target = args.build_dir.join(&package);
        if target.exists() {
            bail!(
                "{} already exists; refusing to overwrite the clone",
                target.display()
            );
        }
        std::fs::rename(&temporary, &target)
            .with_context(|| format!("moving clone to {}", target.display()))?;
        println!("source clone: {}", target.display());
    }
    println!(
        "imported {package} {} ({version_code}) -> {}",
        version_name.as_deref().unwrap_or("?"),
        destination.display()
    );
    println!("Review the generated build entry before publishing.");
    Ok(())
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum ImportTemplateKind {
    #[default]
    None,
    Flutter,
    ReactNative,
}

fn gradle_version(source: &Path) -> (Option<String>, Option<i64>) {
    fn walk(
        directory: &Path,
        name: &mut Option<String>,
        code: &mut Option<i64>,
        depth: usize,
        code_regex: &Regex,
        name_regex: &Regex,
    ) {
        if depth > 6 {
            return;
        }
        let Ok(entries) = std::fs::read_dir(directory) else {
            return;
        };
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, name, code, depth + 1, code_regex, name_regex);
                continue;
            }
            let Some(file) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if file != "build.gradle" && file != "build.gradle.kts" {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            if let Some(value) = code_regex
                .captures(&text)
                .and_then(|captures| captures.get(1))
                .and_then(|value| value.as_str().parse::<i64>().ok())
            {
                *code = Some(value);
            }
            if let Some(value) = name_regex
                .captures(&text)
                .and_then(|captures| captures.get(1))
            {
                *name = Some(value.as_str().to_owned());
            }
        }
    }
    let mut name = None;
    let mut code = None;
    let code_regex = Regex::new(r#"versionCode\s+(\d+)"#).expect("versionCode regex");
    let name_regex = Regex::new(r#"versionName\s+["']([^"']+)["']"#).expect("versionName regex");
    walk(source, &mut name, &mut code, 0, &code_regex, &name_regex);
    (name, code)
}

#[derive(Default)]
struct ImportTemplate {
    kind: ImportTemplateKind,
    name: Option<String>,
    license: Option<String>,
    description: Option<String>,
    website: Option<String>,
    repository: Option<String>,
    version_name: Option<String>,
    version_code: Option<i64>,
    update_check_data: Option<String>,
}

fn detect_import_template(source: &Path) -> Result<ImportTemplate> {
    let mut template = ImportTemplate::default();
    if let Ok(text) = std::fs::read_to_string(source.join("pubspec.yaml"))
        && let Ok(value) = serde_yaml::from_str::<serde_yaml::Value>(&text)
    {
        template.kind = ImportTemplateKind::Flutter;
        template.name = value
            .get("name")
            .and_then(serde_yaml::Value::as_str)
            .map(str::to_owned);
        template.license = value
            .get("license")
            .and_then(serde_yaml::Value::as_str)
            .map(str::to_owned);
        template.description = value
            .get("description")
            .and_then(serde_yaml::Value::as_str)
            .map(str::to_owned);
        template.website = value
            .get("homepage")
            .and_then(serde_yaml::Value::as_str)
            .map(str::to_owned);
        template.repository = value
            .get("repository")
            .and_then(serde_yaml::Value::as_str)
            .map(str::to_owned);
        if let Some(version) = value.get("version").and_then(serde_yaml::Value::as_str) {
            let (name, code) = version.split_once('+').unwrap_or((version, ""));
            template.version_name = Some(name.to_owned());
            template.version_code = code.parse::<i64>().ok();
        }
        template.update_check_data =
            Some(r"pubspec.yaml|version:\s.+\+(\d+)|.|version:\s(.+)\+".to_owned());
        return Ok(template);
    }
    if let Ok(text) = std::fs::read_to_string(source.join("package.json"))
        && let Ok(value) = serde_json::from_str::<serde_json::Value>(&text)
    {
        template.kind = ImportTemplateKind::ReactNative;
        template.name = value
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        template.license = value
            .get("license")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        template.description = value
            .get("description")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        template.website = value
            .get("homepage")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        template.repository = value
            .get("repository")
            .and_then(|repository| {
                repository
                    .as_str()
                    .or_else(|| repository.get("url").and_then(serde_json::Value::as_str))
            })
            .map(str::to_owned);
    }
    Ok(template)
}

fn template_source_links(url: Option<&str>) -> (Option<String>, Option<String>) {
    let Some(url) = url else {
        return (None, None);
    };
    let base = url
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .to_owned();
    if ["github.com", "gitlab.com", "codeberg.org"]
        .iter()
        .any(|host| base.contains(host))
    {
        (Some(base.clone()), Some(format!("{base}/issues")))
    } else {
        (None, None)
    }
}

fn yaml_sequence(values: &[&str]) -> serde_yaml::Value {
    serde_yaml::Value::Sequence(
        values
            .iter()
            .map(|value| serde_yaml::Value::String((*value).to_owned()))
            .collect(),
    )
}

fn apply_flutter_build(build: &mut serde_yaml::Mapping) {
    build.remove(serde_yaml::Value::String("subdir".to_owned()));
    build.remove(serde_yaml::Value::String("gradle".to_owned()));
    build.insert(
        serde_yaml::Value::String("srclibs".to_owned()),
        yaml_sequence(&["flutter@stable"]),
    );
    build.insert(
        serde_yaml::Value::String("output".to_owned()),
        serde_yaml::Value::String("build/app/outputs/flutter-apk/app-release.apk".to_owned()),
    );
    build.insert(
        serde_yaml::Value::String("prebuild".to_owned()),
        yaml_sequence(&[
            "export PUB_CACHE=$(pwd)/.pub-cache",
            "$$flutter$$/bin/flutter config --no-analytics",
            "$$flutter$$/bin/flutter packages pub get",
        ]),
    );
    build.insert(
        serde_yaml::Value::String("build".to_owned()),
        yaml_sequence(&[
            "export PUB_CACHE=$(pwd)/.pub-cache",
            "$$flutter$$/bin/flutter build apk",
        ]),
    );
    build.insert(
        serde_yaml::Value::String("scandelete".to_owned()),
        yaml_sequence(&[".pub-cache"]),
    );
}

fn apply_react_native_build(build: &mut serde_yaml::Mapping) {
    build.insert(
        serde_yaml::Value::String("sudo".to_owned()),
        yaml_sequence(&[
            "sysctl fs.inotify.max_user_watches=524288 || true",
            "apt-get update",
            "apt-get install -y npm",
        ]),
    );
    build.insert(
        serde_yaml::Value::String("init".to_owned()),
        yaml_sequence(&["npm install --build-from-source"]),
    );
    build.insert(
        serde_yaml::Value::String("scanignore".to_owned()),
        yaml_sequence(&["android/build.gradle"]),
    );
    build.insert(
        serde_yaml::Value::String("scandelete".to_owned()),
        yaml_sequence(&["node_modules"]),
    );
}

fn find_source_manifest(root: &Path, subdir: Option<&str>) -> Result<PathBuf> {
    let start = subdir
        .map(|subdir| root.join(subdir))
        .unwrap_or_else(|| root.to_path_buf());
    let mut found = Vec::new();
    collect_manifests(&start, &mut found, 0)?;
    found.sort_by_key(|path| (path.components().count(), path.clone()));
    found
        .into_iter()
        .next()
        .with_context(|| format!("no AndroidManifest.xml found under {}", start.display()))
}

fn collect_manifests(directory: &Path, found: &mut Vec<PathBuf>, depth: usize) -> Result<()> {
    if depth > 6 {
        return Ok(());
    }
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Ok(());
    };
    for entry in entries {
        let path = entry?.path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if path.is_dir() {
            if matches!(
                name,
                ".git" | ".gradle" | "build" | "node_modules" | "target" | "tmp"
            ) || name.starts_with('.')
            {
                continue;
            }
            collect_manifests(&path, found, depth + 1)?;
        } else if name == "AndroidManifest.xml" {
            found.push(path);
        }
    }
    Ok(())
}

fn capture_xml_attribute(tag: &str, pattern: &str) -> Option<String> {
    Regex::new(pattern)
        .ok()?
        .captures(tag)
        .and_then(|captures| captures.get(1))
        .map(|value| value.as_str().to_owned())
}

fn gradle_project_name(project: &Path) -> Option<String> {
    let pattern = Regex::new(r#"(?m)^\s*rootProject\.name\s*=\s*['"]([^'"]+)['"]"#).ok()?;
    for name in ["settings.gradle", "settings.gradle.kts"] {
        let path = project.join(name);
        if let Ok(text) = std::fs::read_to_string(path)
            && let Some(captures) = pattern.captures(&text)
            && let Some(value) = captures.get(1)
        {
            return Some(value.as_str().to_owned());
        }
    }
    None
}

fn git_output(directory: &Path, args: &[&str]) -> Option<String> {
    let output = std::process::Command::new("git")
        .args(args)
        .current_dir(directory)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if value.is_empty() { None } else { Some(value) }
}

const SCAN_SIGNATURES: &[(&str, &str)] = &[
    ("com.google.android.gms.ads", "Ads"),
    ("com.google.android.gms.analytics", "Tracking"),
    ("com.google.android.gms.tagmanager", "Tracking"),
    ("com.google.firebase", "Tracking"),
    ("com.crashlytics", "Tracking"),
    ("com.facebook.ads", "Ads"),
    ("com.facebook.appevents", "Tracking"),
    ("com.mopub", "Ads"),
    ("com.unity3d.ads", "Ads"),
    ("com.applovin", "Ads"),
    ("com.chartboost", "Ads"),
    ("com.ironsource", "Ads"),
    ("com.vungle", "Ads"),
    ("com.adcolony", "Ads"),
    ("com.startapp", "Ads"),
    ("com.amazon.device.ads", "Ads"),
    ("com.smaato", "Ads"),
    ("com.google.ads", "Ads"),
    ("com.inmobi", "Ads"),
    ("com.revmob", "Ads"),
    ("com.tapjoy", "Ads"),
    ("com.supersonicads", "Ads"),
    ("com.yandex.mobile.ads", "Ads"),
    ("com.burstly", "Ads"),
    ("com.mixpanel.android", "Tracking"),
    ("com.amplitude.api", "Tracking"),
    ("com.segment.analytics", "Tracking"),
    ("com.flurry.android", "Tracking"),
    ("com.appsflyer", "Tracking"),
    ("com.adjust.sdk", "Tracking"),
    ("com.braze", "Tracking"),
    ("io.sentry", "Tracking"),
    ("com.bugsnag.android", "Tracking"),
    ("com.newrelic.agent", "Tracking"),
    ("com.google.android.gms.measurement", "Tracking"),
    ("com.google.firebase.crashlytics", "Tracking"),
    ("com.localytics", "Tracking"),
    ("com.countly", "Tracking"),
    ("com.uxcam", "Tracking"),
    ("com.datadog.android", "Tracking"),
    ("com.microsoft.appcenter", "Tracking"),
    ("com.onesignal", "Tracking"),
    ("com.clevertap", "Tracking"),
    ("com.kumulos", "Tracking"),
    ("com.amazon.device.iap", "NonFreeComp"),
    ("com.unity3d.player", "NonFreeComp"),
    ("com.google.android.vending.licensing", "NonFreeComp"),
    ("com.helpshift", "NonFreeComp"),
    ("com.urbanairship", "NonFreeComp"),
    ("com.google.android.play", "NonFreeNet"),
    ("com.google.android.gms.gcm", "NonFreeNet"),
    ("com.amazonaws", "NonFreeNet"),
];

const SCAN_TEXT_EXTENSIONS: &[&str] = &[
    "java",
    "kt",
    "kts",
    "gradle",
    "groovy",
    "xml",
    "properties",
    "smali",
    "json",
    "toml",
    "pro",
    "txt",
    "md",
];

const APK_SIGNING_BLOCK_IDS: &[(u32, &str)] = &[
    (0x2146_444E, "Google Play Signature aka \"Frosting\""),
    (0x7177_7777, "Meituan payload"),
    (0x504B_4453, "Dependency metadata"),
];

fn signature_variants(pattern: &str) -> [String; 2] {
    [pattern.to_owned(), pattern.replace('.', "/")]
}

fn is_prebuilt_binary(name: &str, extension: &str) -> bool {
    if matches!(name, "gradle-wrapper.jar" | "gradlew" | "gradlew.bat") {
        return false;
    }
    matches!(
        extension,
        "a" | "aar" | "class" | "dex" | "jar" | "so" | "wasm" | "zip"
    ) || name.contains(".so.")
}

fn ci_repository() -> Option<String> {
    if let Ok(repository) = std::env::var("GITHUB_REPOSITORY")
        && !repository.trim().is_empty()
    {
        let server =
            std::env::var("GITHUB_SERVER_URL").unwrap_or_else(|_| "https://github.com".to_owned());
        return Some(format!(
            "{}/{}",
            server.trim_end_matches('/'),
            repository.trim()
        ));
    }
    std::env::var("CI_PROJECT_URL")
        .ok()
        .map(|url| url.trim_end_matches('/').to_owned())
        .filter(|url| !url.is_empty())
}

fn nightly(args: NightlyArgs) -> Result<()> {
    let apk = args.file.clone().or_else(|| args.apk.clone());
    if args.show_secret_var {
        if let Some(keystore) = &args.keystore {
            let bytes = std::fs::read(keystore)?;
            println!(
                "{}",
                base64::engine::general_purpose::STANDARD.encode(bytes)
            );
            return Ok(());
        }
        bail!("--show-secret-var requires --keystore");
    }
    let apk = apk.context("--apk or --file is required")?;
    let info = fdroidserver_apk::manifest::parse_apk(&apk)
        .with_context(|| format!("reading {}", apk.display()))?;
    let version_code = match args.version_code {
        Some(code) => code,
        None => {
            let now = time::OffsetDateTime::now_utc();
            i64::from(now.year()) * 1_000_000
                + i64::from(u8::from(now.month())) * 10_000
                + i64::from(now.day()) * 100
                + i64::from(now.hour())
        }
    };
    if version_code <= 0 {
        bail!("nightly versionCode must be positive");
    }
    let version_name = args
        .version_name
        .clone()
        .or_else(|| (!info.version_name.is_empty()).then(|| info.version_name.clone()))
        .unwrap_or_else(|| version_code.to_string());
    let destination = args
        .repo
        .join(format!("{}_{}.apk", info.package_name, version_code));
    let metadata_path = args.metadata.join(format!("{}.yml", info.package_name));

    let has_signing = args.key.is_some()
        || args.cert.is_some()
        || args.keystore.is_some()
        || args.storepass.is_some()
        || args.hsm_module.is_some()
        || args.hsm_token.is_some()
        || args.hsm_pin.is_some()
        || args.hsm_key.is_some()
        || args.hsm_cert.is_some();
    let identity = if has_signing {
        Some(load_apk_identity(IdentityOptions {
            alias: &args.key_alias,
            key: args.key.as_deref(),
            cert: args.cert.as_deref(),
            keystore: args.keystore.as_deref(),
            storepass: args.storepass.as_deref(),
            hsm_module: args.hsm_module.as_deref(),
            hsm_token: args.hsm_token.as_deref(),
            hsm_pin: args.hsm_pin.as_deref(),
            hsm_key: args.hsm_key.as_deref(),
            hsm_cert: args.hsm_cert.as_deref(),
        })?)
    } else {
        None
    };

    let existing = std::fs::read_to_string(&metadata_path).ok();
    let mut value = match &existing {
        Some(text) => serde_yaml::from_str::<serde_yaml::Value>(text)
            .with_context(|| format!("parsing {}", metadata_path.display()))?,
        None => serde_yaml::Value::Mapping(serde_yaml::Mapping::new()),
    };
    let mapping = value
        .as_mapping_mut()
        .context("metadata must be a YAML mapping")?;
    let current_code = mapping
        .get(serde_yaml::Value::String("CurrentVersionCode".to_owned()))
        .and_then(serde_yaml::Value::as_i64)
        .unwrap_or(0);
    if version_code <= current_code {
        bail!(
            "nightly versionCode {version_code} must be greater than CurrentVersionCode {current_code}"
        );
    }
    let ci_repository = args.ci.then(ci_repository).flatten();
    let name = args
        .name
        .clone()
        .or_else(|| {
            mapping
                .get(serde_yaml::Value::String("Name".to_owned()))
                .and_then(serde_yaml::Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_else(|| info.package_name.clone());
    let summary = args
        .summary
        .clone()
        .or_else(|| {
            mapping
                .get(serde_yaml::Value::String("Summary".to_owned()))
                .and_then(serde_yaml::Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_else(|| {
            format!(
                "Nightly build of {}",
                ci_repository.as_deref().unwrap_or(&info.package_name)
            )
        });
    let description = args.description.clone().or_else(|| {
        mapping
            .get(serde_yaml::Value::String("Description".to_owned()))
            .and_then(serde_yaml::Value::as_str)
            .map(str::to_owned)
    });
    let license = mapping
        .get(serde_yaml::Value::String("License".to_owned()))
        .and_then(serde_yaml::Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| args.license.clone());
    let mut categories: Vec<String> = mapping
        .get(serde_yaml::Value::String("Categories".to_owned()))
        .and_then(serde_yaml::Value::as_sequence)
        .map(|items| {
            items
                .iter()
                .filter_map(serde_yaml::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    if !categories.iter().any(|category| category == "nightly") {
        categories.push("nightly".to_owned());
    }
    let source_code = args
        .source_code
        .clone()
        .or_else(|| ci_repository.clone())
        .or_else(|| {
            mapping
                .get(serde_yaml::Value::String("SourceCode".to_owned()))
                .and_then(serde_yaml::Value::as_str)
                .map(str::to_owned)
        });
    let issue_tracker = args
        .issue_tracker
        .clone()
        .or_else(|| ci_repository.as_ref().map(|base| format!("{base}/issues")))
        .or_else(|| {
            mapping
                .get(serde_yaml::Value::String("IssueTracker".to_owned()))
                .and_then(serde_yaml::Value::as_str)
                .map(str::to_owned)
        });

    mapping.insert(
        serde_yaml::Value::String("Categories".to_owned()),
        serde_yaml::Value::Sequence(
            categories
                .into_iter()
                .map(serde_yaml::Value::String)
                .collect(),
        ),
    );
    mapping.insert(
        serde_yaml::Value::String("License".to_owned()),
        serde_yaml::Value::String(license),
    );
    mapping.insert(
        serde_yaml::Value::String("Name".to_owned()),
        serde_yaml::Value::String(name),
    );
    mapping.insert(
        serde_yaml::Value::String("Summary".to_owned()),
        serde_yaml::Value::String(summary.clone()),
    );
    mapping.insert(
        serde_yaml::Value::String("Description".to_owned()),
        serde_yaml::Value::String(description.unwrap_or_else(|| format!("{summary}\n"))),
    );
    mapping.insert(
        serde_yaml::Value::String("CurrentVersion".to_owned()),
        serde_yaml::Value::String(version_name.clone()),
    );
    mapping.insert(
        serde_yaml::Value::String("CurrentVersionCode".to_owned()),
        serde_yaml::Value::Number(version_code.into()),
    );
    mapping.insert(
        serde_yaml::Value::String("AutoUpdateMode".to_owned()),
        serde_yaml::Value::String("None".to_owned()),
    );
    mapping.insert(
        serde_yaml::Value::String("UpdateCheckMode".to_owned()),
        serde_yaml::Value::String("None".to_owned()),
    );
    if let Some(source_code) = source_code {
        mapping.insert(
            serde_yaml::Value::String("SourceCode".to_owned()),
            serde_yaml::Value::String(source_code),
        );
    }
    if let Some(issue_tracker) = issue_tracker {
        mapping.insert(
            serde_yaml::Value::String("IssueTracker".to_owned()),
            serde_yaml::Value::String(issue_tracker),
        );
    }
    let canonical = canonical_metadata(&serde_yaml::to_string(&value)?)?;

    if args.dry_run {
        println!(
            "nightly dry-run: {} {} ({}) -> {}",
            info.package_name,
            version_name,
            version_code,
            destination.display()
        );
        print!("{canonical}");
        return Ok(());
    }

    std::fs::create_dir_all(&args.repo)?;
    std::fs::create_dir_all(&args.metadata)?;
    let stored = match &identity {
        Some(identity) => {
            let temporary = args.repo.join(format!(".{}.tmp", version_code));
            identity
                .sign(&apk, &temporary, &args.key_alias, args.min_sdk)
                .with_context(|| format!("signing {}", apk.display()))?;
            let signature = match apksigner_rs::verify_apk_signature(&temporary) {
                Ok(signature) => signature,
                Err(error) => {
                    let _ = std::fs::remove_file(&temporary);
                    bail!("signed nightly APK failed verification: {error}");
                }
            };
            if signature.signer_sha256 != identity.fingerprint() {
                let _ = std::fs::remove_file(&temporary);
                bail!(
                    "nightly signer {} does not match certificate {}",
                    signature.signer_sha256,
                    identity.fingerprint()
                );
            }
            std::fs::rename(&temporary, &destination)
                .with_context(|| format!("moving {}", destination.display()))?;
            destination.clone()
        }
        None => {
            eprintln!("warning: no signing identity supplied; copying the APK as-is");
            std::fs::copy(&apk, &destination)
                .with_context(|| format!("copying to {}", destination.display()))?;
            destination.clone()
        }
    };
    write_metadata_atomically(&metadata_path, &canonical)?;
    if let Some(keep) = args.archive_older {
        archive_old_apks(&args.repo, &info.package_name, keep)?;
    }
    if !args.no_deploy {
        deploy_nightly(&args.repo)?;
    }
    println!(
        "nightly {} {} ({}) -> {}",
        info.package_name,
        version_name,
        version_code,
        stored.display()
    );
    println!("metadata: {}", metadata_path.display());
    println!(
        "next: fdroidserver update --repo {} --metadata {}",
        args.repo.display(),
        args.metadata.display()
    );
    Ok(())
}

fn archive_old_apks(repo: &Path, package: &str, keep: u32) -> Result<()> {
    let archive = repo.parent().unwrap_or(repo).join("archive");
    let mut versions = Vec::new();
    for entry in std::fs::read_dir(repo)? {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
            continue;
        };
        if !name.starts_with(&format!("{package}_")) || !name.ends_with(".apk") {
            continue;
        }
        let code = name
            .trim_end_matches(".apk")
            .rsplit_once('_')
            .and_then(|(_, code)| code.parse::<i64>().ok());
        if let Some(code) = code {
            versions.push((code, path));
        }
    }
    versions.sort_by_key(|(code, _)| *code);
    let remove = versions.len().saturating_sub(keep as usize);
    if remove == 0 {
        return Ok(());
    }
    std::fs::create_dir_all(&archive)?;
    for (_, path) in versions.into_iter().take(remove) {
        let destination = archive.join(path.file_name().unwrap_or_default());
        std::fs::rename(&path, &destination)
            .with_context(|| format!("archiving {}", path.display()))?;
        println!("archived {}", destination.display());
    }
    Ok(())
}

fn deploy_nightly(repo: &Path) -> Result<()> {
    let config = read_config();
    if config.deploy_destinations.is_empty() {
        return Ok(());
    }
    for destination in config.deploy_destinations {
        let status = std::process::Command::new("rsync")
            .args(["-a", "--checksum", "--delete"])
            .arg(format!("{}/", repo.display()))
            .arg(&destination)
            .status()
            .with_context(|| format!("running rsync to {destination}"))?;
        if !status.success() {
            bail!("nightly deploy to {destination} failed");
        }
        println!("deployed nightly repo -> {destination}");
    }
    Ok(())
}

fn first_apk(directory: &Path) -> Result<PathBuf> {
    let mut candidates = Vec::new();
    for entry in std::fs::read_dir(directory)? {
        let path = entry?.path();
        if path.extension().is_some_and(|extension| extension == "apk") {
            candidates.push(path);
        }
    }
    candidates.sort();
    candidates
        .into_iter()
        .next()
        .context("no APK output found; set Builds.output")
}

fn recipe_ndk(ndk: Option<&serde_yaml::Value>, ndk_paths: &BTreeMap<String, PathBuf>) -> String {
    let identifiers: Vec<&str> = match ndk {
        Some(serde_yaml::Value::String(value)) => vec![value.as_str()],
        Some(serde_yaml::Value::Sequence(values)) => values
            .iter()
            .filter_map(serde_yaml::Value::as_str)
            .collect(),
        _ => Vec::new(),
    };
    for identifier in &identifiers {
        if let Some(path) = ndk_paths.get(*identifier) {
            return path.display().to_string();
        }
    }
    for identifier in &identifiers {
        for (key, path) in ndk_paths {
            if !key.ends_with("_orig") && path.file_name().is_some_and(|name| name == *identifier) {
                return path.display().to_string();
            }
        }
    }
    match ndk {
        None => std::env::var("ANDROID_NDK_HOME")
            .or_else(|_| std::env::var("ANDROID_NDK"))
            .unwrap_or_default(),
        Some(_) => String::new(),
    }
}

fn run_script(
    script: &str,
    workdir: &Path,
    env: &BTreeMap<String, String>,
    sandbox: &fdroidserver_build::BuildSandbox,
) -> Result<()> {
    let output = sandbox
        .run_script(script, workdir, env)
        .with_context(|| format!("running build step in {}", workdir.display()))?;
    print!("{}", String::from_utf8_lossy(&output.stdout));
    eprint!("{}", String::from_utf8_lossy(&output.stderr));
    if !output.status.success() {
        bail!("build step failed with {}", output.status);
    }
    Ok(())
}

fn run_command(args: &[&str], workdir: &Path, env: &BTreeMap<String, String>) -> Result<()> {
    let status = std::process::Command::new("git")
        .args(args)
        .current_dir(workdir)
        .envs(env)
        .status()
        .with_context(|| "running git")?;
    if !status.success() {
        bail!("git failed with {status}");
    }
    Ok(())
}

fn resize_all_icons(repo: &Path) -> Result<()> {
    for density in [65534u32, 640, 480, 320, 240, 160, 120] {
        let directory = if density == 65534 {
            repo.join("icons")
        } else {
            repo.join(format!("icons-{density}"))
        };
        if !directory.is_dir() {
            continue;
        }
        let max = (density * 48 / 160).max(1);
        for entry in std::fs::read_dir(&directory)? {
            let path = entry?.path();
            if path.extension().and_then(|value| value.to_str()) != Some("png") {
                continue;
            }
            let Ok(image) = image::open(&path) else {
                eprintln!("warning: could not read icon {}", path.display());
                continue;
            };
            if image.width() <= max && image.height() <= max {
                continue;
            }
            let resized = image.resize(max, max, image::imageops::FilterType::Lanczos3);
            resized
                .save(&path)
                .with_context(|| format!("writing {}", path.display()))?;
            println!(
                "resized {} to {}x{}",
                path.display(),
                resized.width(),
                resized.height()
            );
        }
    }
    Ok(())
}

fn config_signing_identity() -> Option<(PathBuf, PathBuf)> {
    let config = read_config();
    Some((config.repo_key?, config.repo_cert?))
}

fn create_repo_key() -> Result<()> {
    let key_path = Path::new("keystore.pem");
    let cert_path = Path::new("keystore.cert.pem");
    if key_path.exists() || cert_path.exists() {
        bail!("refusing to overwrite an existing signing key");
    }
    let mut params = rcgen::CertificateParams::default();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "fdroidserver");
    params
        .distinguished_name
        .push(rcgen::DnType::OrganizationalUnitName, "F-Droid");
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(3650);
    let private_key =
        rsa::PrivateKey::new(&mut rand::rngs::SysRng, 2048).context("generating RSA key")?;
    let key_pem = private_key
        .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
        .context("encoding private key")?;
    let key_pair = rcgen::KeyPair::from_pem(&key_pem).context("loading generated key")?;
    let certificate = params
        .self_signed(&key_pair)
        .context("creating self-signed certificate")?;
    write_private_file(key_path, key_pem.as_bytes())?;
    std::fs::write(cert_path, certificate.pem())?;
    let fingerprint = apksigner_rs::pkcs12::certificate_sha256(&certificate.pem())
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let mut config: serde_yaml::Value = std::fs::read_to_string("config.yml")
        .ok()
        .and_then(|text| serde_yaml::from_str(&text).ok())
        .unwrap_or_else(|| serde_yaml::Value::Mapping(serde_yaml::Mapping::new()));
    if let Some(mapping) = config.as_mapping_mut() {
        for (key, value) in [
            ("repo_key", key_path.display().to_string()),
            ("repo_cert", cert_path.display().to_string()),
            ("repo_key_alias", "fdroidserver".to_owned()),
        ] {
            let key = serde_yaml::Value::String(key.to_owned());
            mapping
                .entry(key)
                .or_insert_with(|| serde_yaml::Value::String(value));
        }
    }
    write_metadata_atomically(Path::new("config.yml"), &serde_yaml::to_string(&config)?)?;
    println!(
        "created {} and {} fingerprint={fingerprint}",
        key_path.display(),
        cert_path.display()
    );
    Ok(())
}

fn skeleton_metadata(report: &ApkReport) -> Result<String> {
    let name = report
        .app_name
        .as_deref()
        .filter(|name| !name.is_empty())
        .unwrap_or(&report.package_name);
    if let Ok(template) = std::fs::read_to_string("template.yml") {
        let named = Regex::new(r#"(?im)^((?:Auto)?Name|Summary):[ '"]*$"#)?;
        let mut text = named
            .replace_all(&template, format!("${{1}} {name}"))
            .into_owned();
        let string_fields = [
            "AuthorEmail",
            "AuthorName",
            "AuthorPhone",
            "AuthorWebSite",
            "AutoName",
            "Bitcoin",
            "Changelog",
            "Donate",
            "IssueTracker",
            "Liberapay",
            "License",
            "Litecoin",
            "Name",
            "OpenCollective",
            "Repo",
            "RepoType",
            "SourceCode",
            "Summary",
            "UpdateCheckMode",
            "Video",
            "WebSite",
        ];
        let empty = Regex::new(&format!(r"(?m)^({}):\s*$", string_fields.join("|")))?;
        text = empty.replace_all(&text, "${1}: ''").into_owned();
        return Ok(text);
    }
    let category = std::env::current_dir()?
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(format!(
        "AuthorName: ''\nCategories:\n- {category}\nCurrentVersionCode: 2147483647\nIssueTracker: ''\nName: {name}\nSourceCode: ''\nSummary: ''\nWebSite: ''\n"
    ))
}

async fn update(args: UpdateArgs) -> Result<()> {
    let config: Config = match std::fs::read_to_string("config.yml") {
        Ok(contents) => serde_yaml::from_str(&contents).context("parsing config.yml")?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Config::default(),
        Err(error) => return Err(error).context("reading config.yml"),
    };
    if args.icons {
        resize_all_icons(&args.repo)?;
        return Ok(());
    }
    if args.create_key {
        create_repo_key()?;
        if args.address.is_none() && config.repo_url.is_none() {
            return Ok(());
        }
    }
    let address = args
        .address
        .or(config.repo_url)
        .context("--address or config.yml repo_url is required")?;
    let name = args
        .name
        .or(config.repo_name)
        .unwrap_or_else(|| "F-Droid repository".to_owned());
    let description = args
        .description
        .or(config.repo_description)
        .unwrap_or_default();
    let timestamp = args.timestamp.unwrap_or_else(now_millis);

    let verifier = NativeApkVerifier::new(Duration::from_secs(60));
    let mut apks = Vec::new();
    for entry in
        std::fs::read_dir(&args.repo).with_context(|| format!("reading {}", args.repo.display()))?
    {
        let path = entry?.path();
        if path.extension().is_some_and(|extension| extension == "apk") {
            apks.push(path);
        }
    }
    apks.sort();
    if apks.is_empty() {
        bail!("no APKs found in {}", args.repo.display());
    }

    let previous_added = previous_added_dates(&args.repo);
    let mut reports: Vec<(PathBuf, ApkReport)> = Vec::new();
    for path in apks {
        let report = verifier
            .verify(&path)
            .await
            .with_context(|| format!("verifying {}", path.display()))?;
        reports.push((path, report));
    }

    let mut apps: BTreeMap<String, SourceApplication> = BTreeMap::new();
    let mut categories = BTreeSet::new();
    let mut suggested_codes: BTreeMap<String, i64> = BTreeMap::new();
    for (mut path, report) in reports {
        if args.rename_apks {
            let desired = format!("{}_{}.apk", report.package_name, report.version_code);
            if path.file_name().and_then(|name| name.to_str()) != Some(desired.as_str()) {
                let destination = args.repo.join(&desired);
                if !destination.exists() {
                    std::fs::rename(&path, &destination)
                        .with_context(|| format!("renaming {}", path.display()))?;
                    path = destination;
                }
            }
        }
        let mut metadata_path = find_metadata(&args.metadata, &report.package_name)?;
        if metadata_path.is_none() && args.delete_unknown {
            std::fs::remove_file(&path).with_context(|| format!("deleting {}", path.display()))?;
            eprintln!("deleted unknown APK {}", path.display());
            continue;
        }
        if metadata_path.is_none() && args.create_metadata {
            let skeleton = skeleton_metadata(&report)?;
            let path = args.metadata.join(format!("{}.yml", report.package_name));
            std::fs::create_dir_all(&args.metadata)?;
            write_metadata_atomically(&path, &skeleton)?;
            metadata_path = Some(path);
        }
        let metadata: Metadata = match &metadata_path {
            Some(path) => serde_yaml::from_str(
                &std::fs::read_to_string(path)
                    .with_context(|| format!("reading {}", path.display()))?,
            )
            .with_context(|| format!("parsing {}", path.display()))?,
            None => Metadata::default(),
        };
        for category in &metadata.categories {
            categories.insert(category.clone());
        }
        let sha256 = file_sha256(&path)?;
        let added = match previous_added.get(&sha256) {
            Some(added) => *added,
            None if args.use_date_from_apk => modified_millis(&path)?,
            None => now_millis(),
        };
        let release = SourceRelease {
            version_code: report.version_code,
            version_name: report.version_name.clone(),
            min_sdk: report.min_sdk,
            target_sdk: report.target_sdk,
            max_sdk: report.max_sdk,
            signer_sha256: report.signer_sha256.clone(),
            channels: if metadata
                .current_version_code
                .is_some_and(|current| report.version_code > current)
            {
                vec!["Beta".to_owned()]
            } else {
                vec!["stable".to_owned()]
            },
            created_millis: added,
            apk_sha256: sha256,
            apk_size_bytes: i64::try_from(std::fs::metadata(&path)?.len()).unwrap_or(i64::MAX),
            permissions: report
                .permissions
                .iter()
                .map(|permission| SourcePermission {
                    name: permission.name.clone(),
                    max_sdk_version: permission.max_sdk_version,
                })
                .collect(),
            permissions_sdk_23: report
                .permissions_sdk_23
                .iter()
                .map(|permission| SourcePermission {
                    name: permission.name.clone(),
                    max_sdk_version: permission.max_sdk_version,
                })
                .collect(),
            features: report.features.clone(),
            native_code: report.native_code.clone(),
            legacy_sig: Some(fdroidserver_index::legacy_sig(&report.signer_certificate)),
        };
        let app = apps
            .entry(report.package_name.clone())
            .or_insert_with(|| SourceApplication {
                package_name: report.package_name.clone(),
                added_millis: added,
                last_updated_millis: added,
                license: Some(
                    metadata
                        .license
                        .clone()
                        .filter(|value| !value.trim().is_empty())
                        .unwrap_or_else(|| "Unknown".to_owned()),
                ),
                source_code: non_empty(metadata.source_code.clone()),
                issue_tracker: non_empty(metadata.issue_tracker.clone()),
                website: non_empty(metadata.website.clone()),
                changelog: non_empty(metadata.changelog.clone()),
                author_name: non_empty(metadata.author_name.clone()),
                author_email: non_empty(metadata.author_email.clone()),
                author_website: non_empty(metadata.author_website.clone()),
                donate_urls: metadata.donate.into_vec(),
                preferred_signer_sha256: Some(report.signer_sha256.clone()),
                localizations: vec![SourceLocalization {
                    locale: "en-US".to_owned(),
                    name: metadata
                        .name
                        .clone()
                        .filter(|value| !value.trim().is_empty())
                        .unwrap_or_else(|| report.package_name.clone()),
                    summary: metadata
                        .summary
                        .clone()
                        .filter(|value| !value.trim().is_empty())
                        .unwrap_or_default(),
                    description: metadata
                        .description
                        .clone()
                        .filter(|value| !value.trim().is_empty())
                        .unwrap_or_default(),
                }],
                categories: metadata.categories.clone(),
                assets: Vec::new(),
                releases: Vec::new(),
            });
        if let Some(code) = metadata.current_version_code {
            suggested_codes.insert(report.package_name.clone(), code);
        }
        app.added_millis = app.added_millis.min(added);
        app.last_updated_millis = app.last_updated_millis.max(added);
        app.releases.push(release);
    }

    let repo_icon = config
        .repo_icon
        .clone()
        .unwrap_or_else(|| "icon.png".to_owned());
    let icon_name = Path::new(&repo_icon)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("icon.png")
        .to_owned();
    let icon_dir = args.repo.join("icons");
    std::fs::create_dir_all(&icon_dir)?;
    let icon_path = icon_dir.join(&icon_name);
    if Path::new(&repo_icon).exists() {
        if Path::new(&repo_icon) != icon_path {
            std::fs::copy(&repo_icon, &icon_path)
                .with_context(|| format!("copying {repo_icon}"))?;
        }
    } else {
        eprintln!("repo_icon \"{repo_icon}\" does not exist, generating placeholder.");
        let code = qrcode::QrCode::new(address.as_bytes())
            .map_err(|error| anyhow::anyhow!("generating repo icon: {error}"))?;
        let image = code.render::<image::Luma<u8>>().build();
        image
            .save(&icon_path)
            .with_context(|| format!("writing {}", icon_path.display()))?;
    }
    let icon_file = fdroidserver_index::FileEntry::new(
        format!("/icons/{icon_name}"),
        sha256_hex(&std::fs::read(&icon_path)?),
        i64::try_from(std::fs::metadata(&icon_path)?.len()).unwrap_or(i64::MAX),
    );

    let category_config = read_categories_config()?;
    let primary_address = address.trim().trim_end_matches('/').to_owned();
    let source = SourceRepository {
        name,
        description,
        address,
        web_base_url: None,
        mirrors: config
            .mirrors
            .into_iter()
            .chain(args.mirrors)
            .map(|url| url.trim().trim_end_matches('/').to_owned())
            .filter(|url| !url.is_empty() && url != &primary_address)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|url| MirrorV2 {
                url,
                country_code: None,
                is_primary: false,
            })
            .collect(),
        timestamp,
        categories: categories
            .into_iter()
            .map(|key| {
                let (name, description) = category_config
                    .get(&key)
                    .cloned()
                    .unwrap_or_else(|| (key.clone(), String::new()));
                SourceCategory {
                    name,
                    key,
                    description,
                }
            })
            .collect(),
        channels: Vec::new(),
        applications: apps.into_values().collect(),
    };
    let mut spec = build_repository_spec(&source)?;
    spec.icon.insert("en-US".to_owned(), icon_file);
    for package in &mut spec.packages {
        if let Some(code) = suggested_codes.get(&package.package_name) {
            package.metadata.suggested_version_code = Some(*code);
        }
    }
    let index = fdroidserver_index::build_index(spec)?;
    let issues = fdroidserver_index::validate(&index);
    if !issues.is_empty() {
        bail!("index validation failed: {issues:?}");
    }
    let index_bytes = serialize_index(&index)?;
    let v1 = index.to_v1();
    let v1_bytes = serialize_index_v1(&v1)?;
    std::fs::write(args.repo.join("index-v2.json"), &index_bytes)?;
    write_index_snapshot(&args.repo, timestamp, &index_bytes)?;
    let mut entry = entry_for(&index_bytes, timestamp, index.packages.len());
    entry.diffs = incremental_diffs(&args.repo, timestamp, &index_bytes, args.pretty)?;
    let entry_bytes = serialize_entry(&entry)?;
    std::fs::write(args.repo.join("index-v1.json"), &v1_bytes)?;
    std::fs::write(args.repo.join("entry.json"), &entry_bytes)?;

    println!(
        "index-v2.json: {} packages, {} versions",
        index.packages.len(),
        index
            .packages
            .values()
            .map(|package| package.versions.len())
            .sum::<usize>()
    );
    Ok(())
}

fn read_categories_config() -> Result<BTreeMap<String, (String, String)>> {
    let path = Path::new("config/categories.yml");
    if !path.is_file() {
        return Ok(BTreeMap::new());
    }
    let value: serde_yaml::Value = serde_yaml::from_str(&std::fs::read_to_string(path)?)
        .context("parsing config/categories.yml")?;
    let mut categories = BTreeMap::new();
    if let Some(mapping) = value.as_mapping() {
        for (key, entry) in mapping {
            let Some(key) = key.as_str() else {
                continue;
            };
            let name = entry
                .get("name")
                .and_then(serde_yaml::Value::as_str)
                .unwrap_or(key)
                .to_owned();
            let description = entry
                .get("description")
                .and_then(serde_yaml::Value::as_str)
                .unwrap_or_default()
                .to_owned();
            categories.insert(key.to_owned(), (name, description));
        }
    }
    Ok(categories)
}

fn write_index_snapshot(repo: &Path, timestamp: i64, index_bytes: &[u8]) -> Result<()> {
    std::fs::create_dir_all("tmp")?;
    let prefix = format!("{}_", repo.to_string_lossy());
    let path = Path::new("tmp").join(format!("{prefix}{timestamp}.json"));
    std::fs::write(&path, index_bytes)?;
    let mut snapshots: Vec<PathBuf> = std::fs::read_dir("tmp")?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&prefix) && name.ends_with(".json"))
        })
        .collect();
    snapshots.sort();
    while snapshots.len() > 11 {
        std::fs::remove_file(snapshots.remove(0))?;
    }
    Ok(())
}

fn incremental_diffs(
    repo: &Path,
    timestamp: i64,
    index_bytes: &[u8],
    pretty: bool,
) -> Result<BTreeMap<String, fdroidserver_index::EntryFile>> {
    let prefix = format!("{}_", repo.to_string_lossy());
    let current = Path::new("tmp").join(format!("{prefix}{timestamp}.json"));
    let mut snapshots: Vec<PathBuf> = std::fs::read_dir("tmp")?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&prefix) && name.ends_with(".json"))
        })
        .collect();
    snapshots.sort();
    snapshots.retain(|path| path != &current);
    while snapshots.len() > 10 {
        snapshots.remove(0);
    }
    let diff_dir = repo.join("diff");
    if diff_dir.is_dir() {
        for entry in std::fs::read_dir(&diff_dir)? {
            let path = entry?.path();
            if path
                .extension()
                .is_some_and(|extension| extension == "json")
            {
                std::fs::remove_file(path)?;
            }
        }
    }
    let new: serde_json::Value = serde_json::from_slice(index_bytes)?;
    let mut diffs = BTreeMap::new();
    for snapshot in snapshots {
        let old: serde_json::Value = match std::fs::read(&snapshot)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        {
            Some(value) => value,
            None => continue,
        };
        let old_timestamp = old["repo"]["timestamp"].as_i64().unwrap_or_default();
        let patch = fdroidserver_index::diff(&old, &new);
        let bytes = if pretty {
            serde_json::to_vec_pretty(&patch)?
        } else {
            serde_json::to_vec(&patch)?
        };
        std::fs::create_dir_all(&diff_dir)?;
        std::fs::write(diff_dir.join(format!("{old_timestamp}.json")), &bytes)?;
        let num_packages = patch
            .get("packages")
            .and_then(|packages| {
                packages
                    .as_object()
                    .map(serde_json::Map::len)
                    .or_else(|| packages.as_array().map(Vec::len))
            })
            .unwrap_or_default();
        diffs.insert(
            old_timestamp.to_string(),
            fdroidserver_index::EntryFile {
                name: format!("/diff/{old_timestamp}.json"),
                sha256: sha256_hex(&bytes),
                size: i64::try_from(bytes.len()).unwrap_or(i64::MAX),
                num_packages: i64::try_from(num_packages).unwrap_or(i64::MAX),
            },
        );
    }
    Ok(diffs)
}

fn previous_added_dates(repo: &Path) -> BTreeMap<String, i64> {
    let Ok(bytes) = std::fs::read(repo.join("index-v2.json")) else {
        return BTreeMap::new();
    };
    let Ok(index) = serde_json::from_slice::<fdroidserver_index::IndexV2>(&bytes) else {
        return BTreeMap::new();
    };
    index
        .packages
        .values()
        .flat_map(|package| &package.versions)
        .map(|(hash, version)| (hash.clone(), version.added))
        .collect()
}

fn find_metadata(directory: &Path, package: &str) -> Result<Option<PathBuf>> {
    for extension in ["yml", "yaml"] {
        let path = directory.join(format!("{package}.{extension}"));
        if path.is_file() {
            return Ok(Some(path));
        }
    }
    Ok(None)
}
