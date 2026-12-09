//! Minimal `fdroid update`-compatible CLI.
//!
//! Reads APKs from `repo/` and metadata YAML from `metadata/`, then writes
//! `index-v2.json`, `index-v1.json` and `entry.json` without a database.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use serde::Deserialize;

mod btlog;
mod build;
mod checkupdates;
mod deploy;
mod git;
mod gpgsign;
mod import;
mod init;
mod install;
mod lint;
mod metadata;
mod mirror;
mod nightly;
mod publish;
mod readmeta;
mod rewritemeta;
mod scanner;
mod search;
mod server;
mod signapk;
mod signatures;
mod signindex;
mod update;
mod util;
mod verify;

use btlog::btlog;
use build::build;
use checkupdates::checkupdates;
use deploy::deploy;
use gpgsign::gpgsign;
use import::import_source;
use init::init;
use install::install;
use lint::lint;
use metadata::{canonical_metadata, read_categories_config, write_metadata_atomically};
use mirror::mirror;
use nightly::nightly;
use publish::publish;
use readmeta::readmeta;
use rewritemeta::rewritemeta;
use scanner::scanner as scanner_command;
use search::search;
use server::serve;
use signapk::signapk;
use signatures::signatures;
use signindex::signindex;
use update::update;
use util::sha256_hex;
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

fn config_signing_identity() -> Option<(PathBuf, PathBuf)> {
    let config = read_config();
    Some((config.repo_key?, config.repo_cert?))
}
