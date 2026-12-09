use std::path::{Path, PathBuf};
use std::process::Command;

fn env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn run(command: &mut Command, what: &str) -> std::process::Output {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{what}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn home() -> String {
    std::env::var("HOME").unwrap_or_default()
}

fn upstream_path() -> String {
    format!(
        "{}/.local/opt/jdk17/bin:{}",
        home(),
        env("PATH").unwrap_or_default()
    )
}

const REPO_ICON: &[u8] = &[
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
    0x89, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x60, 0x00, 0x00, 0x00,
    0x02, 0x00, 0x01, 0xe2, 0x21, 0xbc, 0x33, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
    0x42, 0x60, 0x82,
];

fn fixture(apk: &str, root: &Path, config: &str) -> PathBuf {
    let repo = root.join("repo");
    let metadata = root.join("metadata");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&metadata).unwrap();
    std::fs::create_dir_all(root.join("config")).unwrap();
    let apk_path = repo.join("weird.apk");
    std::fs::copy(apk, &apk_path).unwrap();
    set_mtime(&apk_path, 1_700_000_000);
    std::fs::write(
        metadata.join("io.alexis900.neolists.yml"),
        "Categories:\n- Productivity\nLicense: MIT\nSourceCode: https://github.com/alexis900/NeoLists\nName: NeoLists\nSummary: Shared offline lists\nDescription: Neo ecosystem lists app.\n",
    )
    .unwrap();
    std::fs::write(
        root.join("config/categories.yml"),
        "Productivity:\n  name: Productivity\n  description: Test category\n",
    )
    .unwrap();
    std::fs::write(root.join("repo_icon.png"), REPO_ICON).unwrap();
    std::fs::write(root.join("config.yml"), config).unwrap();
    repo
}

fn upstream_update_args(fdroid: &str, root: &Path, extra: &[&str]) {
    let mut command = Command::new(fdroid);
    command
        .args(["update", "--nosign", "--pretty"])
        .args(extra)
        .current_dir(root)
        .env("PATH", upstream_path())
        .env("LC_ALL", "C")
        .env("ANDROID_HOME", format!("{}/Android/Sdk", home()));
    run(&mut command, "upstream update");
}

fn our_update(root: &Path, timestamp: i64, extra: &[&str]) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command
        .args(["update", "--nosign", "--pretty"])
        .args(extra)
        .args(["--timestamp", &timestamp.to_string()])
        .current_dir(root);
    run(&mut command, "fdroidserver-rs update");
}

fn assert_artifacts_match(up_repo: &Path, our_repo: &Path) {
    for name in ["index-v2.json", "index-v1.json", "entry.json"] {
        let upstream_bytes = std::fs::read(up_repo.join(name)).unwrap();
        let our_bytes = std::fs::read(our_repo.join(name)).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&upstream_bytes),
            String::from_utf8_lossy(&our_bytes),
            "{name} differs from upstream"
        );
    }
}

fn fixture_dir(root: &Path, config: &str, apks: &[(&str, &str)]) -> PathBuf {
    let work = root.join("work");
    let repo = work.join("repo");
    let metadata = work.join("metadata");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::create_dir_all(&metadata).unwrap();
    std::fs::create_dir_all(work.join("config")).unwrap();
    for (source, name) in apks {
        let destination = repo.join(name);
        std::fs::copy(source, &destination).unwrap();
        set_mtime(&destination, 1_700_000_000);
    }
    std::fs::write(
        work.join("config/categories.yml"),
        "Productivity:\n  name: Productivity\n  description: Test category\n",
    )
    .unwrap();
    std::fs::write(work.join("repo_icon.png"), REPO_ICON).unwrap();
    std::fs::write(work.join("config.yml"), config).unwrap();
    work
}

fn timestamp_of(repo: &Path) -> i64 {
    let index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(repo.join("index-v2.json")).unwrap()).unwrap();
    index["repo"]["timestamp"].as_i64().unwrap()
}

fn set_mtime(path: &Path, seconds: u64) {
    let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    file.set_times(
        std::fs::FileTimes::new()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds)),
    )
    .unwrap();
}

fn problems_from_upstream_scanner(stderr: &str) -> Option<usize> {
    stderr.lines().find_map(|line| {
        let rest = line.split("Found ").nth(1)?;
        rest.split_whitespace().next()?.parse().ok()
    })
}

#[test]
fn update_artifacts_and_commands_match_upstream() {
    let (Some(fdroid), Some(apk), Some(keystore), Some(storepass), Some(alias)) = (
        env("FDROID"),
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_TEST_KEYSTORE"),
        env("FDROIDSERVER_TEST_STOREPASS"),
        env("FDROIDSERVER_TEST_KEY_ALIAS"),
    ) else {
        eprintln!("skipping: set FDROID and the APK/keystore fixtures");
        return;
    };
    let config = format!(
        "repo_url: https://example.org/fdroid/repo\nrepo_name: Test Repo\nrepo_description: Test repository\nrepo_icon: repo_icon.png\nkeystore: {keystore}\nrepo_keyalias: {alias}\nkeystorepass: {storepass}\nkeypass: {storepass}\nkeydname: CN=Test, OU=F-Droid\n"
    );

    let dir = tempfile::tempdir().unwrap();
    let upstream = dir.path().join("upstream");
    let ours = dir.path().join("ours");
    let up_repo = fixture(&apk, &upstream, &config);
    let our_repo = fixture(&apk, &ours, &config);

    upstream_update_args(
        &fdroid,
        &upstream,
        &["--rename-apks", "--use-date-from-apk"],
    );
    let timestamp = timestamp_of(&up_repo);
    our_update(&ours, timestamp, &["--rename-apks", "--use-date-from-apk"]);

    let our_apk = std::fs::read_dir(&our_repo)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| path.extension().is_some_and(|extension| extension == "apk"))
        .unwrap();

    assert_artifacts_match(&up_repo, &our_repo);

    // readmeta is silent on success and takes no APPID positional argument.
    let mut command = Command::new(&fdroid);
    command
        .args(["readmeta"])
        .current_dir(&upstream)
        .env("LC_ALL", "C");
    let upstream_readmeta = run(&mut command, "upstream readmeta");
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command
        .args(["readmeta"])
        .current_dir(&ours)
        .env("LC_ALL", "C");
    let our_readmeta = run(&mut command, "fdroidserver-rs readmeta");
    assert_eq!(upstream_readmeta.stdout, our_readmeta.stdout);
    assert!(our_readmeta.stdout.is_empty());

    // lint is silent when the metadata is clean.
    let mut command = Command::new(&fdroid);
    command
        .args(["lint"])
        .current_dir(&upstream)
        .env("LC_ALL", "C");
    let upstream_lint = run(&mut command, "upstream lint");
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command.args(["lint"]).current_dir(&ours).env("LC_ALL", "C");
    let our_lint = run(&mut command, "fdroidserver-rs lint");
    assert_eq!(
        String::from_utf8_lossy(&upstream_lint.stdout),
        String::from_utf8_lossy(&our_lint.stdout)
    );
    assert!(our_lint.stdout.is_empty());

    // rewritemeta produces the same YAML document.
    let mut command = Command::new(&fdroid);
    command
        .args(["rewritemeta", "io.alexis900.neolists"])
        .current_dir(&upstream);
    run(&mut command, "upstream rewritemeta");
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command
        .args([
            "rewritemeta",
            "io.alexis900.neolists",
            "--metadata",
            ours.join("metadata").to_str().unwrap(),
        ])
        .current_dir(&ours);
    run(&mut command, "fdroidserver-rs rewritemeta");

    let upstream_meta: serde_yaml::Value = serde_yaml::from_str(
        &std::fs::read_to_string(upstream.join("metadata/io.alexis900.neolists.yml")).unwrap(),
    )
    .unwrap();
    let our_meta: serde_yaml::Value = serde_yaml::from_str(
        &std::fs::read_to_string(ours.join("metadata/io.alexis900.neolists.yml")).unwrap(),
    )
    .unwrap();
    assert_eq!(upstream_meta, our_meta);

    // scanner reports the same number of problems for the same APK.
    let mut command = Command::new(&fdroid);
    command
        .args(["scanner", our_apk.to_str().unwrap()])
        .current_dir(&ours)
        .env("PATH", upstream_path())
        .env("LC_ALL", "C")
        .env("ANDROID_HOME", format!("{}/Android/Sdk", home()));
    let upstream_scan = run(&mut command, "upstream scanner");
    let upstream_problems =
        problems_from_upstream_scanner(&String::from_utf8_lossy(&upstream_scan.stderr))
            .unwrap_or_default();

    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command
        .args(["scanner", "--apk", our_apk.to_str().unwrap()])
        .current_dir(&ours);
    let our_scan = run(&mut command, "fdroidserver-rs scanner");
    let our_stdout = String::from_utf8_lossy(&our_scan.stdout);
    let our_problems: usize = our_stdout
        .split("finding(s)")
        .next()
        .and_then(|prefix| prefix.trim().rsplit(' ').next())
        .and_then(|count| count.parse().ok())
        .unwrap_or_default();
    assert_eq!(upstream_problems, our_problems, "{our_stdout}");
}

#[test]
fn update_create_metadata_matches_upstream() {
    let (Some(fdroid), Some(apk), Some(keystore), Some(storepass), Some(alias)) = (
        env("FDROID"),
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_TEST_KEYSTORE"),
        env("FDROIDSERVER_TEST_STOREPASS"),
        env("FDROIDSERVER_TEST_KEY_ALIAS"),
    ) else {
        eprintln!("skipping: set FDROID and the APK/keystore fixtures");
        return;
    };
    let config = format!(
        "repo_url: https://example.org/fdroid/repo\nrepo_name: Test Repo\nrepo_description: Test repository\nrepo_icon: repo_icon.png\nkeystore: {keystore}\nrepo_keyalias: {alias}\nkeystorepass: {storepass}\nkeypass: {storepass}\nkeydname: CN=Test, OU=F-Droid\n"
    );
    let dir = tempfile::tempdir().unwrap();
    let upstream = fixture_dir(&dir.path().join("up"), &config, &[(&apk, "weird.apk")]);
    let ours = fixture_dir(&dir.path().join("rs"), &config, &[(&apk, "weird.apk")]);

    upstream_update_args(
        &fdroid,
        &upstream,
        &["--rename-apks", "--create-metadata", "--use-date-from-apk"],
    );
    let timestamp = timestamp_of(&upstream.join("repo"));
    our_update(
        &ours,
        timestamp,
        &["--rename-apks", "--create-metadata", "--use-date-from-apk"],
    );

    let upstream_meta =
        std::fs::read_to_string(upstream.join("metadata/io.alexis900.neolists.yml")).unwrap();
    let our_meta =
        std::fs::read_to_string(ours.join("metadata/io.alexis900.neolists.yml")).unwrap();
    assert_eq!(upstream_meta, our_meta);
    assert_artifacts_match(&upstream.join("repo"), &ours.join("repo"));
}

#[test]
fn update_delete_unknown_matches_upstream() {
    let (Some(fdroid), Some(apk), Some(keystore), Some(storepass), Some(alias)) = (
        env("FDROID"),
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_TEST_KEYSTORE"),
        env("FDROIDSERVER_TEST_STOREPASS"),
        env("FDROIDSERVER_TEST_KEY_ALIAS"),
    ) else {
        eprintln!("skipping: set FDROID and the APK/keystore fixtures");
        return;
    };
    let config = format!(
        "repo_url: https://example.org/fdroid/repo\nrepo_name: Test Repo\nrepo_description: Test repository\nrepo_icon: repo_icon.png\nkeystore: {keystore}\nrepo_keyalias: {alias}\nkeystorepass: {storepass}\nkeypass: {storepass}\nkeydname: CN=Test, OU=F-Droid\n"
    );
    let dir = tempfile::tempdir().unwrap();
    let upstream = fixture_dir(&dir.path().join("up"), &config, &[(&apk, "weird.apk")]);
    let ours = fixture_dir(&dir.path().join("rs"), &config, &[(&apk, "weird.apk")]);
    for root in [&upstream, &ours] {
        std::fs::remove_file(root.join("config/categories.yml")).unwrap();
    }

    upstream_update_args(&fdroid, &upstream, &["--delete-unknown"]);
    let timestamp = timestamp_of(&upstream.join("repo"));
    our_update(&ours, timestamp, &["--delete-unknown"]);

    for root in [&upstream, &ours] {
        let apks: Vec<_> = std::fs::read_dir(root.join("repo"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .path()
                    .extension()
                    .is_some_and(|extension| extension == "apk")
            })
            .collect();
        assert!(apks.is_empty(), "unknown APK was not deleted in {root:?}");
    }
    assert_artifacts_match(&upstream.join("repo"), &ours.join("repo"));
}

#[test]
fn update_multiple_versions_match_upstream() {
    let (Some(fdroid), Some(apk), Some(keystore), Some(storepass), Some(alias)) = (
        env("FDROID"),
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_TEST_KEYSTORE"),
        env("FDROIDSERVER_TEST_STOREPASS"),
        env("FDROIDSERVER_TEST_KEY_ALIAS"),
    ) else {
        eprintln!("skipping: set FDROID and the APK/keystore fixtures");
        return;
    };
    let second = Path::new(&apk)
        .ancestors()
        .nth(7)
        .map(|root| root.join("NeoList-0.2.3-release.apk"));
    let Some(second) = second.filter(|path| path.is_file()) else {
        eprintln!("skipping: second APK fixture is not available");
        return;
    };
    let config = format!(
        "repo_url: https://example.org/fdroid/repo\nrepo_name: Test Repo\nrepo_description: Test repository\nrepo_icon: repo_icon.png\nkeystore: {keystore}\nrepo_keyalias: {alias}\nkeystorepass: {storepass}\nkeypass: {storepass}\nkeydname: CN=Test, OU=F-Droid\n"
    );
    let metadata = "Categories:\n- Productivity\nLicense: MIT\nSourceCode: https://github.com/alexis900/NeoLists\nName: NeoLists\nSummary: Shared offline lists\nDescription: Neo ecosystem lists app.\nCurrentVersionCode: 5\n";
    let dir = tempfile::tempdir().unwrap();
    let upstream = fixture_dir(
        &dir.path().join("up"),
        &config,
        &[(&apk, "a.apk"), (second.to_str().unwrap(), "b.apk")],
    );
    let ours = fixture_dir(
        &dir.path().join("rs"),
        &config,
        &[(&apk, "a.apk"), (second.to_str().unwrap(), "b.apk")],
    );
    for root in [&upstream, &ours] {
        std::fs::write(root.join("metadata/io.alexis900.neolists.yml"), metadata).unwrap();
        set_mtime(&root.join("repo/a.apk"), 1_700_000_000);
        set_mtime(&root.join("repo/b.apk"), 1_700_000_000);
    }

    upstream_update_args(
        &fdroid,
        &upstream,
        &["--rename-apks", "--use-date-from-apk"],
    );
    let timestamp = timestamp_of(&upstream.join("repo"));
    our_update(&ours, timestamp, &["--rename-apks", "--use-date-from-apk"]);

    assert_artifacts_match(&upstream.join("repo"), &ours.join("repo"));
}

#[test]
fn update_second_run_preserves_added_and_generates_diffs() {
    let (Some(fdroid), Some(apk), Some(keystore), Some(storepass), Some(alias)) = (
        env("FDROID"),
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_TEST_KEYSTORE"),
        env("FDROIDSERVER_TEST_STOREPASS"),
        env("FDROIDSERVER_TEST_KEY_ALIAS"),
    ) else {
        eprintln!("skipping: set FDROID and the APK/keystore fixtures");
        return;
    };
    let second = Path::new(&apk)
        .ancestors()
        .nth(7)
        .map(|root| root.join("NeoList-0.2.3-release.apk"));
    let Some(second) = second.filter(|path| path.is_file()) else {
        eprintln!("skipping: second APK fixture is not available");
        return;
    };
    let config = format!(
        "repo_url: https://example.org/fdroid/repo\nrepo_name: Test Repo\nrepo_description: Test repository\nrepo_icon: repo_icon.png\nkeystore: {keystore}\nrepo_keyalias: {alias}\nkeystorepass: {storepass}\nkeypass: {storepass}\nkeydname: CN=Test, OU=F-Droid\n"
    );
    let metadata = "Categories:\n- Productivity\nLicense: MIT\nSourceCode: https://github.com/alexis900/NeoLists\nName: NeoLists\nSummary: Shared offline lists\nDescription: Neo ecosystem lists app.\nCurrentVersionCode: 5\n";
    let dir = tempfile::tempdir().unwrap();
    let upstream = fixture_dir(
        &dir.path().join("up"),
        &config,
        &[(&apk, "a.apk"), (second.to_str().unwrap(), "b.apk")],
    );
    let ours = fixture_dir(
        &dir.path().join("rs"),
        &config,
        &[(&apk, "a.apk"), (second.to_str().unwrap(), "b.apk")],
    );
    for root in [&upstream, &ours] {
        std::fs::write(root.join("metadata/io.alexis900.neolists.yml"), metadata).unwrap();
    }

    upstream_update_args(&fdroid, &upstream, &["--rename-apks"]);
    let first_timestamp = timestamp_of(&upstream.join("repo"));

    // Seed our checkout with upstream's previous index and snapshot cache.
    std::fs::copy(
        upstream.join("repo/index-v2.json"),
        ours.join("repo/index-v2.json"),
    )
    .unwrap();
    let ours_tmp = ours.join("tmp");
    std::fs::create_dir_all(&ours_tmp).unwrap();
    for entry in std::fs::read_dir(upstream.join("tmp")).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            std::fs::copy(&path, ours_tmp.join(path.file_name().unwrap())).unwrap();
        }
    }

    std::thread::sleep(std::time::Duration::from_secs(2));
    upstream_update_args(&fdroid, &upstream, &["--rename-apks"]);
    let second_timestamp = timestamp_of(&upstream.join("repo"));
    assert!(second_timestamp > first_timestamp);
    our_update(&ours, second_timestamp, &["--rename-apks"]);

    assert_artifacts_match(&upstream.join("repo"), &ours.join("repo"));
    let upstream_diff = upstream
        .join("repo")
        .join(format!("diff/{first_timestamp}.json"));
    let our_diff = ours
        .join("repo")
        .join(format!("diff/{first_timestamp}.json"));
    assert_eq!(
        std::fs::read_to_string(upstream_diff).unwrap(),
        std::fs::read_to_string(our_diff).unwrap()
    );
}

fn generate_gpg_key(home: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(home).unwrap();
    std::fs::set_permissions(home, std::fs::Permissions::from_mode(0o700)).unwrap();
    let status = Command::new("gpg")
        .args(["--batch", "--homedir"])
        .arg(home)
        .args(["--pinentry-mode", "loopback", "--passphrase", ""])
        .args([
            "--quick-gen-key",
            "F-Droid Test <fixture@example.org>",
            "rsa2048",
            "sign",
            "0",
        ])
        .status()
        .unwrap();
    assert!(status.success());
}

fn asc_files(repo: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(repo)
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name.ends_with(".asc"))
        .collect();
    names.sort();
    names
}

#[test]
fn gpgsign_signs_the_same_repo_files_as_upstream() {
    if !Command::new("gpg")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
    {
        eprintln!("skipping: gpg is not installed");
        return;
    }
    let (Some(fdroid), Some(apk), Some(keystore), Some(storepass), Some(alias)) = (
        env("FDROID"),
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_TEST_KEYSTORE"),
        env("FDROIDSERVER_TEST_STOREPASS"),
        env("FDROIDSERVER_TEST_KEY_ALIAS"),
    ) else {
        eprintln!("skipping: set FDROID and the APK/keystore fixtures");
        return;
    };
    let second = Path::new(&apk)
        .ancestors()
        .nth(7)
        .map(|root| root.join("NeoList-0.2.3-release.apk"));
    let Some(second) = second.filter(|path| path.is_file()) else {
        eprintln!("skipping: second APK fixture is not available");
        return;
    };
    let config = format!(
        "repo_url: https://example.org/fdroid/repo\nrepo_name: Test Repo\nrepo_description: Test repository\nrepo_icon: repo_icon.png\nkeystore: {keystore}\nrepo_keyalias: {alias}\nkeystorepass: {storepass}\nkeypass: {storepass}\nkeydname: CN=Test, OU=F-Droid\n"
    );
    let metadata = "Categories:\n- Productivity\nLicense: MIT\nSourceCode: https://github.com/alexis900/NeoLists\nName: NeoLists\nSummary: Shared offline lists\nDescription: Neo ecosystem lists app.\n";
    let dir = tempfile::tempdir().unwrap();
    let upstream = fixture_dir(
        &dir.path().join("up"),
        &config,
        &[(&apk, "a.apk"), (second.to_str().unwrap(), "b.apk")],
    );
    let ours = fixture_dir(
        &dir.path().join("rs"),
        &config,
        &[(&apk, "a.apk"), (second.to_str().unwrap(), "b.apk")],
    );
    for root in [&upstream, &ours] {
        std::fs::write(root.join("metadata/io.alexis900.neolists.yml"), metadata).unwrap();
    }
    let home = dir.path().join("gnupg");
    generate_gpg_key(&home);
    for root in [&upstream, &ours] {
        let mut config = std::fs::read_to_string(root.join("config.yml")).unwrap();
        config.push_str(&format!(
            "gpghome: {}\ngpgkey: fixture@example.org\n",
            home.display()
        ));
        std::fs::write(root.join("config.yml"), config).unwrap();
    }

    upstream_update_args(&fdroid, &upstream, &["--rename-apks"]);
    let timestamp = timestamp_of(&upstream.join("repo"));
    our_update(&ours, timestamp, &["--rename-apks"]);

    let mut command = Command::new(&fdroid);
    command
        .args(["gpgsign"])
        .current_dir(&upstream)
        .env("LC_ALL", "C")
        .env("GNUPGHOME", &home);
    run(&mut command, "upstream gpgsign");

    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command
        .args([
            "gpgsign",
            "--gpghome",
            home.to_str().unwrap(),
            "--gpgkey",
            "fixture@example.org",
        ])
        .current_dir(&ours);
    run(&mut command, "fdroidserver-rs gpgsign");

    let upstream_files = asc_files(&upstream.join("repo"));
    let our_files = asc_files(&ours.join("repo"));
    assert_eq!(upstream_files, our_files);
    assert!(upstream_files.contains(&"index-v2.json.asc".to_owned()));

    for name in &upstream_files {
        let output = Command::new("gpg")
            .args(["--homedir", home.to_str().unwrap(), "--verify"])
            .arg(ours.join("repo").join(name))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{name} does not verify: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

fn zip_payload(repo: &Path) -> Vec<(String, u32, u64)> {
    let file = std::fs::File::open(repo).unwrap();
    let mut archive = zip::ZipArchive::new(file).unwrap();
    let mut entries = Vec::new();
    for index in 0..archive.len() {
        let entry = archive.by_index(index).unwrap();
        let name = entry.name().unwrap().into_owned();
        let signature_file = name == "META-INF/MANIFEST.MF"
            || (name.starts_with("META-INF/")
                && (name.ends_with(".SF")
                    || name.ends_with(".RSA")
                    || name.ends_with(".DSA")
                    || name.ends_with(".EC")));
        if signature_file {
            continue;
        }
        entries.push((name, entry.crc32(), entry.size()));
    }
    entries.sort();
    entries
}

#[test]
fn publish_signs_the_same_apk_and_signer_index_as_upstream() {
    let (Some(fdroid), Some(apk), Some(keystore), Some(storepass), Some(alias)) = (
        env("FDROID"),
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_TEST_KEYSTORE"),
        env("FDROIDSERVER_TEST_STOREPASS"),
        env("FDROIDSERVER_TEST_KEY_ALIAS"),
    ) else {
        eprintln!("skipping: set FDROID and the APK/keystore fixtures");
        return;
    };
    let config = format!(
        "repo_url: https://example.org/fdroid/repo\nrepo_name: Test Repo\nrepo_description: Test repository\nrepo_icon: repo_icon.png\nkeystore: {keystore}\nrepo_keyalias: {alias}\nkeystorepass: {storepass}\nkeypass: {storepass}\nkeydname: CN=Test, OU=F-Droid\nkeyaliases:\n  io.alexis900.neolists: {alias}\n"
    );
    let metadata = "Categories:\n- Productivity\nLicense: MIT\nSourceCode: https://github.com/alexis900/NeoLists\nName: NeoLists\nSummary: Shared offline lists\nDescription: Neo ecosystem lists app.\nCurrentVersionCode: 33\n";
    let dir = tempfile::tempdir().unwrap();
    let mut roots = Vec::new();
    for name in ["up", "rs"] {
        let root = dir.path().join(name).join("work");
        std::fs::create_dir_all(root.join("unsigned")).unwrap();
        std::fs::create_dir_all(root.join("repo")).unwrap();
        std::fs::create_dir_all(root.join("metadata")).unwrap();
        std::fs::write(root.join("config.yml"), &config).unwrap();
        std::fs::write(root.join("metadata/io.alexis900.neolists.yml"), metadata).unwrap();
        std::fs::copy(&apk, root.join("unsigned/io.alexis900.neolists_33.apk")).unwrap();
        roots.push(root);
    }
    let upstream = &roots[0];
    let ours = &roots[1];

    let mut command = Command::new(&fdroid);
    command
        .args(["publish"])
        .current_dir(upstream)
        .env("PATH", upstream_path())
        .env("LC_ALL", "C")
        .env("ANDROID_HOME", format!("{}/Android/Sdk", home()));
    run(&mut command, "upstream publish");

    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command
        .args([
            "publish",
            "--keystore",
            &keystore,
            "--storepass",
            &storepass,
            "--key-alias",
            &alias,
        ])
        .current_dir(ours);
    run(&mut command, "fdroidserver-rs publish");

    assert_eq!(
        std::fs::read_to_string(upstream.join("repo/signer-index.json")).unwrap(),
        std::fs::read_to_string(ours.join("repo/signer-index.json")).unwrap()
    );
    assert!(ours.join("repo/signer-index.jar").is_file());

    let name = "io.alexis900.neolists_33.apk";
    assert_eq!(
        zip_payload(&upstream.join("repo").join(name)),
        zip_payload(&ours.join("repo").join(name))
    );
    assert!(ours.join("repo").join(format!("{name}.idsig")).is_file());
    if let Some(apksigner) = env("FDROIDSERVER_APKSIGNER") {
        let output = Command::new(&apksigner)
            .args(["verify", "--v4-signature-file"])
            .arg(ours.join("repo").join(format!("{name}.idsig")))
            .arg(ours.join("repo").join(name))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "apksigner rejected the v4 sidecar: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    if let Some(apksigner) = env("FDROIDSERVER_APKSIGNER") {
        let digest = |path: &Path| {
            let output = Command::new(&apksigner)
                .args(["verify", "--print-certs", path.to_str().unwrap()])
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            stdout
                .lines()
                .find_map(|line| {
                    line.strip_prefix("Signer #1 certificate SHA-256 digest: ")
                        .map(str::trim)
                        .map(str::to_owned)
                })
                .unwrap_or_default()
        };
        assert_eq!(
            digest(&upstream.join("repo").join(name)),
            digest(&ours.join("repo").join(name))
        );
    }
    let jar_names = |path: &Path| {
        let file = std::fs::File::open(path).unwrap();
        let mut archive = zip::ZipArchive::new(file).unwrap();
        let mut names: Vec<String> = (0..archive.len())
            .map(|index| {
                archive
                    .by_index(index)
                    .unwrap()
                    .name()
                    .unwrap()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    };
    // jarsigner is not reproducible (current timestamps and Created-By/JDK
    // version), so compare the signature files semantically instead of bytes.
    let canonical = |path: &Path| {
        let file = std::fs::File::open(path).unwrap();
        let mut archive = zip::ZipArchive::new(file).unwrap();
        ["META-INF/MANIFEST.MF", "META-INF/NEOSTORE.SF"]
            .iter()
            .map(|name| {
                let mut text = String::new();
                std::io::Read::read_to_string(&mut archive.by_name(name).unwrap(), &mut text)
                    .unwrap();
                let text: String = text
                    .lines()
                    .filter(|line| {
                        !line.starts_with("Created-By:") && !line.contains("-Digest-Manifest")
                    })
                    .map(|line| format!("{line}\n"))
                    .collect();
                (*name, text)
            })
            .collect::<Vec<_>>()
    };
    let upstream_jar = upstream.join("repo/signer-index.jar");
    let our_jar = ours.join("repo/signer-index.jar");
    assert_eq!(jar_names(&upstream_jar), jar_names(&our_jar));
    assert_eq!(canonical(&upstream_jar), canonical(&our_jar));
    apksigner_rs::v1::verify_apk_v1(&upstream_jar).unwrap();
    apksigner_rs::v1::verify_apk_v1(&our_jar).unwrap();

    if let Some(jarsigner) = env("FDROIDSERVER_TEST_JARSIGNER") {
        let output = Command::new(jarsigner)
            .args(["-verify"])
            .arg(ours.join("repo/signer-index.jar"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn publish_generates_missing_alias_like_upstream() {
    let (Some(fdroid), Some(apk), Some(keystore), Some(storepass), Some(keytool)) = (
        env("FDROID"),
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_TEST_KEYSTORE"),
        env("FDROIDSERVER_TEST_STOREPASS"),
        env("FDROIDSERVER_KEYTOOL"),
    ) else {
        eprintln!("skipping: set FDROID, APK, keystore and keytool fixtures");
        return;
    };
    let metadata = "Categories:\n- Productivity\nLicense: MIT\nSourceCode: https://github.com/alexis900/NeoLists\nName: NeoLists\nSummary: Shared offline lists\nDescription: Neo ecosystem lists app.\nCurrentVersionCode: 33\n";
    let dir = tempfile::tempdir().unwrap();
    let mut roots = Vec::new();
    for name in ["up", "rs"] {
        let root = dir.path().join(name).join("work");
        std::fs::create_dir_all(root.join("unsigned")).unwrap();
        std::fs::create_dir_all(root.join("repo")).unwrap();
        std::fs::create_dir_all(root.join("metadata")).unwrap();
        let p12 = root.join("keys.p12");
        std::fs::copy(&keystore, &p12).unwrap();
        std::fs::write(
            root.join("config.yml"),
            format!(
                "repo_url: https://example.org/fdroid/repo\nrepo_name: Test Repo\nrepo_description: Test repository\nkeystore: {}\nrepo_keyalias: neostore-m0\nkeystorepass: {storepass}\nkeypass: {storepass}\nkeydname: CN=Generated Test, O=F-Droid, C=ES\n",
                p12.display()
            ),
        )
        .unwrap();
        std::fs::write(root.join("metadata/io.alexis900.neolists.yml"), metadata).unwrap();
        std::fs::copy(&apk, root.join("unsigned/io.alexis900.neolists_33.apk")).unwrap();
        roots.push(root);
    }
    let upstream = &roots[0];
    let ours = &roots[1];

    let mut command = Command::new(&fdroid);
    command
        .args(["publish"])
        .current_dir(upstream)
        .env("PATH", upstream_path())
        .env("LC_ALL", "C")
        .env("ANDROID_HOME", format!("{}/Android/Sdk", home()));
    run(&mut command, "upstream publish");

    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command
        .args([
            "publish",
            "--keystore",
            ours.join("keys.p12").to_str().unwrap(),
            "--storepass",
            &storepass,
        ])
        .env_remove("FDROIDSERVER_REPO_KEY_ALIAS")
        .current_dir(ours);
    run(&mut command, "fdroidserver-rs publish");

    let alias = "5c3830c8";
    for root in [upstream, ours] {
        let output = Command::new(&keytool)
            .args([
                "-list",
                "-keystore",
                root.join("keys.p12").to_str().unwrap(),
                "-storepass",
                &storepass,
            ])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stdout).contains(alias),
            "alias {alias} was not generated in {root:?}"
        );
        let signer = std::fs::read_to_string(root.join("repo/signer-index.json")).unwrap();
        assert!(signer.contains("io.alexis900.neolists"), "{signer}");
        assert!(root.join("repo/io.alexis900.neolists_33.apk").is_file());
        assert!(
            root.join("repo/io.alexis900.neolists_33.apk.idsig")
                .is_file()
        );
        assert!(root.join("repo/signer-index.jar").is_file());
    }
}

fn tree_hashes(root: &Path) -> std::collections::BTreeMap<String, String> {
    fn walk(root: &Path, directory: &Path, out: &mut std::collections::BTreeMap<String, String>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let relative = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                if relative.starts_with("repo/status/") {
                    continue;
                }
                out.insert(relative, sha256_file(&path));
            }
        }
    }
    let mut out = std::collections::BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn sha256_file(path: &Path) -> String {
    use sha2::Digest as _;
    let bytes = std::fs::read(path).unwrap();
    sha2::Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn deploy_local_copy_matches_upstream() {
    if !Command::new("rsync")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
    {
        eprintln!("skipping: rsync is not installed");
        return;
    }
    let (Some(fdroid), Some(apk), Some(keystore), Some(storepass), Some(alias)) = (
        env("FDROID"),
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_TEST_KEYSTORE"),
        env("FDROIDSERVER_TEST_STOREPASS"),
        env("FDROIDSERVER_TEST_KEY_ALIAS"),
    ) else {
        eprintln!("skipping: set FDROID and the APK/keystore fixtures");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let seed = dir.path().join("seed");
    std::fs::create_dir_all(seed.join("repo")).unwrap();
    std::fs::create_dir_all(seed.join("metadata")).unwrap();
    std::fs::write(
        seed.join("metadata/io.alexis900.neolists.yml"),
        "Name: NeoLists\nSummary: Lists\nDescription: Lists app\nLicense: MIT\nCategories:\n  - Productivity\n",
    )
    .unwrap();
    std::fs::write(
        seed.join("config.yml"),
        "repo_url: https://example.org/fdroid/repo\nrepo_name: Test\nrepo_description: Test\nrepo_icon: repo_icon.png\n",
    )
    .unwrap();
    std::fs::write(seed.join("repo_icon.png"), REPO_ICON).unwrap();
    std::fs::copy(&apk, seed.join("repo/a.apk")).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command
        .args([
            "update",
            "--nosign",
            "--rename-apks",
            "--address",
            "https://example.org/fdroid/repo",
        ])
        .current_dir(&seed);
    run(&mut command, "seed update");
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command
        .args([
            "signindex",
            "--repo",
            "repo",
            "--keystore",
            &keystore,
            "--storepass",
            &storepass,
            "--key-alias",
            &alias,
        ])
        .current_dir(&seed);
    run(&mut command, "seed signindex");

    let mut roots = Vec::new();
    for name in ["up", "rs"] {
        let root = dir.path().join(name).join("work");
        std::fs::create_dir_all(root.join("fdroid")).unwrap();
        std::fs::create_dir_all(root.join("repo")).unwrap();
        for entry in std::fs::read_dir(seed.join("repo")).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                copy_tree(&path, &root.join("repo").join(path.file_name().unwrap()));
            } else {
                std::fs::copy(&path, root.join("repo").join(path.file_name().unwrap())).unwrap();
            }
        }
        std::fs::write(
            root.join("config.yml"),
            "repo_url: https://example.org/fdroid/repo\nrepo_name: Test\nrepo_description: Test\n",
        )
        .unwrap();
        roots.push(root);
    }
    let upstream = &roots[0];
    let ours = &roots[1];

    let mut command = Command::new(&fdroid);
    command
        .args([
            "deploy",
            "--local-copy-dir",
            upstream.join("fdroid").to_str().unwrap(),
        ])
        .current_dir(upstream)
        .env("LC_ALL", "C");
    run(&mut command, "upstream deploy");
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command
        .args([
            "deploy",
            "--local-copy-dir",
            ours.join("fdroid").to_str().unwrap(),
        ])
        .current_dir(ours);
    run(&mut command, "fdroidserver-rs deploy");

    assert_eq!(
        tree_hashes(&upstream.join("fdroid")),
        tree_hashes(&ours.join("fdroid"))
    );

    for root in [upstream, ours] {
        std::fs::remove_file(root.join("repo/fingerprint.txt")).unwrap();
    }
    let mut command = Command::new(&fdroid);
    command
        .args([
            "deploy",
            "--local-copy-dir",
            upstream.join("fdroid").to_str().unwrap(),
        ])
        .current_dir(upstream)
        .env("LC_ALL", "C");
    run(&mut command, "upstream deploy (delete)");
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command
        .args([
            "deploy",
            "--local-copy-dir",
            ours.join("fdroid").to_str().unwrap(),
        ])
        .current_dir(ours);
    run(&mut command, "fdroidserver-rs deploy (delete)");
    assert_eq!(
        tree_hashes(&upstream.join("fdroid")),
        tree_hashes(&ours.join("fdroid"))
    );
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let path = entry.unwrap().path();
        let destination = to.join(path.file_name().unwrap());
        if path.is_dir() {
            copy_tree(&path, &destination);
        } else {
            std::fs::copy(&path, &destination).unwrap();
        }
    }
}

#[test]
fn import_gradle_fixture_matches_upstream() {
    if !Command::new("git")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
    {
        eprintln!("skipping: git is not installed");
        return;
    }
    let Some(fdroid) = env("FDROID") else {
        eprintln!("skipping: set FDROID");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let seed = dir.path().join("seed");
    std::fs::create_dir_all(seed.join("app/src/main")).unwrap();
    std::fs::write(
        seed.join("app/src/main/AndroidManifest.xml"),
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" package=\"io.example.demo\">\n    <application android:label=\"Demo App\" />\n</manifest>\n",
    )
    .unwrap();
    std::fs::write(
        seed.join("app/build.gradle"),
        "android {\n    defaultConfig {\n        applicationId \"io.example.demo\"\n        versionCode 7\n        versionName \"1.2.3\"\n    }\n}\n",
    )
    .unwrap();
    std::fs::write(
        seed.join("settings.gradle"),
        "rootProject.name = 'Demo App'\n",
    )
    .unwrap();
    std::fs::write(
        seed.join("config.yml"),
        "repo_url: https://example.org/fdroid/repo\nrepo_name: Test\nrepo_description: Test\n",
    )
    .unwrap();
    for args in [
        vec!["init", "-q"],
        vec!["config", "user.email", "fixture@example.org"],
        vec!["config", "user.name", "Fixture"],
        vec!["add", "-A"],
        vec!["commit", "-qm", "fixture"],
        vec!["remote", "add", "origin", "https://example.org/demo.git"],
    ] {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(&seed)
                .status()
                .unwrap()
                .success()
        );
    }
    let upstream = dir.path().join("up");
    let ours = dir.path().join("rs");
    copy_tree(&seed, &upstream);
    copy_tree(&seed, &ours);

    let mut command = Command::new(&fdroid);
    command
        .args(["import"])
        .current_dir(&upstream)
        .env("LC_ALL", "C");
    run(&mut command, "upstream import");
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command.args(["import"]).current_dir(&ours);
    run(&mut command, "fdroidserver-rs import");

    let upstream_meta: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(upstream.join(".fdroid.yml")).unwrap())
            .unwrap();
    let our_meta: serde_yaml::Value =
        serde_yaml::from_str(&std::fs::read_to_string(ours.join(".fdroid.yml")).unwrap()).unwrap();
    assert_eq!(upstream_meta, our_meta);
}

#[test]
fn nightly_show_secret_var_matches_upstream() {
    if !Command::new("openssl")
        .arg("version")
        .output()
        .is_ok_and(|output| output.status.success())
    {
        eprintln!("skipping: openssl is not installed");
        return;
    }
    let (Some(fdroid), Some(keytool)) = (env("FDROID"), env("FDROIDSERVER_KEYTOOL")) else {
        eprintln!("skipping: set FDROID and FDROIDSERVER_KEYTOOL");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let keystore = dir.path().join("debug.keystore");
    assert!(
        Command::new(&keytool)
            .args([
                "-genkeypair",
                "-keystore",
                keystore.to_str().unwrap(),
                "-storetype",
                "PKCS12",
                "-alias",
                "androiddebugkey",
                "-storepass",
                "android",
                "-keypass",
                "android",
                "-keyalg",
                "RSA",
                "-keysize",
                "2048",
                "-validity",
                "10000",
                "-dname",
                "CN=Android Debug,O=Android,C=US",
            ])
            .status()
            .unwrap()
            .success()
    );
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();

    let mut command = Command::new(&fdroid);
    command
        .args([
            "nightly",
            "--keystore",
            keystore.to_str().unwrap(),
            "--show-secret-var",
        ])
        .current_dir(dir.path())
        .env("HOME", &home)
        .env("PATH", upstream_path())
        .env("LC_ALL", "C");
    let upstream = run(&mut command, "upstream nightly --show-secret-var");
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command
        .args([
            "nightly",
            "--keystore",
            keystore.to_str().unwrap(),
            "--show-secret-var",
        ])
        .current_dir(dir.path());
    let ours = run(&mut command, "fdroidserver-rs nightly --show-secret-var");

    let base64_line = |output: &[u8]| {
        String::from_utf8_lossy(output)
            .lines()
            .map(str::trim)
            .rfind(|line| !line.is_empty() && !line.contains(' ') && !line.starts_with('/'))
            .unwrap()
            .to_owned()
    };
    let upstream_secret = base64_line(&upstream.stdout);
    let our_secret = base64_line(&ours.stdout);
    assert_eq!(upstream_secret, our_secret);
    use base64::Engine as _;
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(&our_secret)
            .unwrap(),
        std::fs::read(&keystore).unwrap()
    );
}

#[test]
fn checkupdates_tags_metadata_matches_upstream() {
    if !Command::new("git")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
    {
        eprintln!("skipping: git is not installed");
        return;
    }
    let Some(fdroid) = env("FDROID") else {
        eprintln!("skipping: set FDROID");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    std::fs::create_dir_all(&source).unwrap();
    let git = |cwd: &Path, args: &[&str]| {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(cwd)
                .env("GIT_AUTHOR_NAME", "Fixture")
                .env("GIT_AUTHOR_EMAIL", "fixture@example.org")
                .env("GIT_COMMITTER_NAME", "Fixture")
                .env("GIT_COMMITTER_EMAIL", "fixture@example.org")
                .status()
                .unwrap()
                .success()
        );
    };
    git(&source, &["init", "-q"]);
    std::fs::write(source.join("app"), "v1\n").unwrap();
    git(&source, &["add", "-A"]);
    git(&source, &["commit", "-qm", "v1"]);
    git(&source, &["tag", "v1.1.0-11"]);
    std::fs::write(source.join("app"), "v2\n").unwrap();
    git(&source, &["add", "-A"]);
    git(&source, &["commit", "-qm", "v2"]);
    git(&source, &["tag", "v1.2.0-12"]);

    let mut roots = Vec::new();
    for name in ["up", "rs"] {
        let root = dir.path().join(name).join("work");
        std::fs::create_dir_all(root.join("metadata")).unwrap();
        std::fs::write(
            root.join("metadata/io.example.tags.yml"),
            format!(
                "Name: Tags App\nSummary: Tags\nDescription: Tags app\nLicense: MIT\nCategories:\n  - Development\nRepoType: git\nRepo: {}\nUpdateCheckMode: Tags\nUpdateCheckData: '|-([0-9]+)$|.|^(v[0-9.]+)-[0-9]+$'\nCurrentVersion: v1.0.0\nCurrentVersionCode: 10\n",
                source.display()
            ),
        )
        .unwrap();
        std::fs::write(
            root.join("config.yml"),
            "repo_url: https://example.org/fdroid/repo\nrepo_name: Test\nrepo_description: Test\n",
        )
        .unwrap();
        git(&root, &["init", "-q"]);
        git(&root, &["add", "-A"]);
        git(&root, &["commit", "-qm", "fixture"]);
        roots.push(root);
    }
    let upstream = &roots[0];
    let ours = &roots[1];

    let mut command = Command::new(&fdroid);
    command
        .args(["checkupdates", "io.example.tags", "--commit"])
        .current_dir(upstream)
        .env("LC_ALL", "C")
        .env("PATH", upstream_path());
    run(&mut command, "upstream checkupdates");
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command
        .args([
            "checkupdates",
            "io.example.tags",
            "--metadata",
            "metadata",
            "--commit",
        ])
        .current_dir(ours);
    run(&mut command, "fdroidserver-rs checkupdates");

    let upstream_meta: serde_yaml::Value = serde_yaml::from_str(
        &std::fs::read_to_string(upstream.join("metadata/io.example.tags.yml")).unwrap(),
    )
    .unwrap();
    let our_meta: serde_yaml::Value = serde_yaml::from_str(
        &std::fs::read_to_string(ours.join("metadata/io.example.tags.yml")).unwrap(),
    )
    .unwrap();
    assert_eq!(upstream_meta["CurrentVersion"], our_meta["CurrentVersion"]);
    assert_eq!(
        upstream_meta["CurrentVersionCode"],
        our_meta["CurrentVersionCode"]
    );
}

#[test]
fn signindex_signs_the_same_jars_as_upstream() {
    let (Some(fdroid), Some(keystore), Some(storepass), Some(alias), Some(jarsigner)) = (
        env("FDROID"),
        env("FDROIDSERVER_TEST_KEYSTORE"),
        env("FDROIDSERVER_TEST_STOREPASS"),
        env("FDROIDSERVER_TEST_KEY_ALIAS"),
        env("FDROIDSERVER_TEST_JARSIGNER"),
    ) else {
        eprintln!("skipping: set FDROID, keystore and jarsigner fixtures");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let mut roots = Vec::new();
    for name in ["up", "rs"] {
        let root = dir.path().join(name).join("work");
        std::fs::create_dir_all(root.join("repo")).unwrap();
        std::fs::write(
            root.join("repo/index-v1.json"),
            "{\"repo\":{},\"requests\":{},\"apps\":[],\"packages\":{}}",
        )
        .unwrap();
        let file = std::fs::File::create(root.join("repo/index_unsigned.jar")).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        zip.start_file(
            "index.xml",
            zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated),
        )
        .unwrap();
        std::io::Write::write_all(&mut zip, b"<fdroid/>").unwrap();
        zip.finish().unwrap();
        std::fs::write(
            root.join("config.yml"),
            format!(
                "repo_url: https://example.org/fdroid/repo\nrepo_name: Test\nrepo_description: Test\nkeystore: {keystore}\nrepo_keyalias: {alias}\nkeystorepass: {storepass}\nkeypass: {storepass}\nkeydname: CN=Test\n"
            ),
        )
        .unwrap();
        roots.push(root);
    }
    let upstream = &roots[0];
    let ours = &roots[1];

    let mut command = Command::new(&fdroid);
    command
        .args(["signindex"])
        .current_dir(upstream)
        .env("PATH", upstream_path())
        .env("LC_ALL", "C")
        .env("ANDROID_HOME", format!("{}/Android/Sdk", home()));
    run(&mut command, "upstream signindex");
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command
        .args([
            "signindex",
            "--repo",
            "repo",
            "--keystore",
            &keystore,
            "--storepass",
            &storepass,
            "--key-alias",
            &alias,
        ])
        .current_dir(ours);
    run(&mut command, "fdroidserver-rs signindex");

    for jar_name in ["index-v1.jar", "index.jar"] {
        assert!(upstream.join("repo").join(jar_name).is_file());
        let ours_jar = ours.join("repo").join(jar_name);
        assert!(ours_jar.is_file());
        let output = Command::new(&jarsigner)
            .args(["-verify"])
            .arg(&ours_jar)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{jar_name}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert!(!ours.join("repo/index_unsigned.jar").exists());

    let names = |path: &Path| {
        let file = std::fs::File::open(path).unwrap();
        let mut archive = zip::ZipArchive::new(file).unwrap();
        let mut names: Vec<String> = (0..archive.len())
            .map(|index| {
                archive
                    .by_index(index)
                    .unwrap()
                    .name()
                    .unwrap()
                    .into_owned()
            })
            .filter(|name| !name.starts_with("META-INF/"))
            .collect();
        names.sort();
        names
    };
    for jar_name in ["index-v1.jar", "index.jar"] {
        assert_eq!(
            names(&upstream.join("repo").join(jar_name)),
            names(&ours.join("repo").join(jar_name))
        );
    }
}

#[test]
fn lint_output_matches_upstream() {
    let Some(fdroid) = env("FDROID") else {
        eprintln!("skipping: set FDROID");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let mut roots = Vec::new();
    for name in ["up", "rs"] {
        let root = dir.path().join(name).join("work");
        std::fs::create_dir_all(root.join("metadata")).unwrap();
        std::fs::create_dir_all(root.join("repo")).unwrap();
        std::fs::write(
            root.join("metadata/io.example.lint.yml"),
            "Name: Lint App\nSummary: Lint\nDescription: Lint app\nCategories:\n  - Development\n",
        )
        .unwrap();
        std::fs::write(
            root.join("config.yml"),
            "repo_url: https://example.org/fdroid/repo\nrepo_name: Test\nrepo_description: Test\n",
        )
        .unwrap();
        roots.push(root);
    }
    let upstream = &roots[0];
    let ours = &roots[1];

    let mut command = Command::new(&fdroid);
    command
        .args(["lint"])
        .current_dir(upstream)
        .env("LC_ALL", "C");
    let upstream_output = command.output().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command.args(["lint"]).current_dir(ours);
    let our_output = command.output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&upstream_output.stdout),
        String::from_utf8_lossy(&our_output.stdout)
    );
    assert_eq!(
        upstream_output.status.success(),
        our_output.status.success()
    );
    assert!(!upstream_output.status.success());
}

fn strip_apk_signing_block(bytes: &[u8]) -> Vec<u8> {
    let eocd = (0..bytes.len().saturating_sub(3))
        .rev()
        .find(|offset| bytes.get(*offset..*offset + 4) == Some(b"PK\x05\x06"))
        .unwrap();
    let cd_offset = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    assert_eq!(&bytes[cd_offset - 16..cd_offset], b"APK Sig Block 42");
    let block_size =
        u64::from_le_bytes(bytes[cd_offset - 24..cd_offset - 16].try_into().unwrap()) as usize;
    let start = cd_offset - block_size - 8;
    let mut output = bytes[..start].to_vec();
    output.extend_from_slice(&bytes[cd_offset..]);
    let new_eocd = eocd - (cd_offset - start);
    output[new_eocd + 16..new_eocd + 20].copy_from_slice(&(start as u32).to_le_bytes());
    output
}

fn static_server(root: PathBuf) -> u16 {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buffer = [0u8; 4096];
            let read = stream.read(&mut buffer).unwrap_or(0);
            let request = String::from_utf8_lossy(&buffer[..read]);
            let path = request
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("/")
                .trim_start_matches('/');
            let candidate = root.join(path);
            match std::fs::read(&candidate) {
                Ok(bytes) => {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        bytes.len()
                    );
                    let _ = stream.write_all(&bytes);
                }
                Err(_) => {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
            }
        }
    });
    port
}

#[test]
fn mirror_downloads_the_same_payload_as_upstream() {
    let (Some(fdroid), Some(apk), Some(keystore), Some(storepass), Some(alias)) = (
        env("FDROID"),
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_TEST_KEYSTORE"),
        env("FDROIDSERVER_TEST_STOREPASS"),
        env("FDROIDSERVER_TEST_KEY_ALIAS"),
    ) else {
        eprintln!("skipping: set FDROID and the APK/keystore fixtures");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let seed = dir.path().join("seed");
    std::fs::create_dir_all(seed.join("repo")).unwrap();
    std::fs::create_dir_all(seed.join("metadata")).unwrap();
    std::fs::create_dir_all(seed.join("icons")).unwrap();
    std::fs::copy(&apk, seed.join("repo/a.apk")).unwrap();
    std::fs::write(
        seed.join("metadata/io.alexis900.neolists.yml"),
        "Name: NeoLists\nSummary: Lists\nDescription: Lists app\nLicense: MIT\nCategories:\n  - Productivity\n",
    )
    .unwrap();
    std::fs::write(seed.join("icons/icon.png"), REPO_ICON).unwrap();
    std::fs::write(
        seed.join("config.yml"),
        "repo_url: https://example.org/fdroid/repo\nrepo_name: Test\nrepo_description: Test\n",
    )
    .unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command
        .args([
            "update",
            "--nosign",
            "--rename-apks",
            "--address",
            "https://example.org/fdroid/repo",
        ])
        .current_dir(&seed);
    run(&mut command, "seed update");
    let index_path = seed.join("repo/index-v1.json");
    let mut index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&index_path).unwrap()).unwrap();
    index["apps"][0]["icon"] = serde_json::Value::String("icon.png".to_owned());
    std::fs::write(&index_path, serde_json::to_vec_pretty(&index).unwrap()).unwrap();
    std::fs::create_dir_all(seed.join("repo/icons")).unwrap();
    std::fs::create_dir_all(seed.join("repo/icons-160")).unwrap();
    std::fs::write(seed.join("repo/icons/icon.png"), REPO_ICON).unwrap();
    std::fs::write(seed.join("repo/icons-160/icon.png"), REPO_ICON).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command
        .args([
            "signindex",
            "--repo",
            "repo",
            "--keystore",
            &keystore,
            "--storepass",
            &storepass,
            "--key-alias",
            &alias,
        ])
        .current_dir(&seed);
    run(&mut command, "seed signindex");

    let port = static_server(seed.clone());
    let base = format!("http://127.0.0.1:{port}");
    let upstream_dir = dir.path().join("up");
    let ours_dir = dir.path().join("rs");
    let mut command = Command::new(&fdroid);
    command
        .args([
            "mirror",
            &base,
            "--output-dir",
            upstream_dir.to_str().unwrap(),
        ])
        .current_dir(dir.path())
        .env("LC_ALL", "C");
    run(&mut command, "upstream mirror");
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command
        .args(["mirror", &base, "--output-dir", ours_dir.to_str().unwrap()])
        .current_dir(dir.path());
    run(&mut command, "fdroidserver-rs mirror");

    let payload = |root: &Path| {
        tree_hashes(root)
            .into_iter()
            .filter(|(name, _)| {
                let base = name.trim_start_matches("repo/");
                !(base.starts_with("index")
                    || base.starts_with("entry")
                    || base.starts_with("status/")
                    || base == "status")
            })
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    assert_eq!(payload(&upstream_dir), payload(&ours_dir));
    assert!(
        payload(&ours_dir)
            .keys()
            .any(|name| name.ends_with("icons/icon.png"))
    );
}

#[test]
fn readmeta_edge_cases_match_upstream() {
    let Some(fdroid) = env("FDROID") else {
        eprintln!("skipping: set FDROID");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let mut roots = Vec::new();
    for name in ["up", "rs"] {
        let root = dir.path().join(name).join("work");
        std::fs::create_dir_all(root.join("metadata")).unwrap();
        std::fs::write(
            root.join("metadata/io.example.partial.yml"),
            "Summary: Only summary\nDescription: Missing name and license\nCategories:\n  - Development\n",
        )
        .unwrap();
        std::fs::write(
            root.join("config.yml"),
            "repo_url: https://example.org/fdroid/repo\nrepo_name: Test\nrepo_description: Test\n",
        )
        .unwrap();
        roots.push(root);
    }
    let upstream = &roots[0];
    let ours = &roots[1];

    let mut command = Command::new(&fdroid);
    command
        .args(["readmeta"])
        .current_dir(upstream)
        .env("LC_ALL", "C");
    let upstream_output = command.output().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command.args(["readmeta"]).current_dir(ours);
    let our_output = command.output().unwrap();
    assert!(upstream_output.status.success());
    assert!(our_output.status.success());
    assert_eq!(upstream_output.stdout, our_output.stdout);
    assert!(our_output.stdout.is_empty());

    for root in [upstream, ours] {
        std::fs::write(
            root.join("metadata/io.example.broken.yml"),
            "Name: [unterminated\n",
        )
        .unwrap();
    }
    let mut command = Command::new(&fdroid);
    command
        .args(["readmeta"])
        .current_dir(upstream)
        .env("LC_ALL", "C");
    let upstream_output = command.output().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command.args(["readmeta"]).current_dir(ours);
    let our_output = command.output().unwrap();
    assert!(!upstream_output.status.success());
    assert!(!our_output.status.success());
}

#[test]
fn btlog_matches_upstream_file_set_and_indexes() {
    let (Some(fdroid), Some(apk), Some(keystore), Some(storepass), Some(alias)) = (
        env("FDROID"),
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_TEST_KEYSTORE"),
        env("FDROIDSERVER_TEST_STOREPASS"),
        env("FDROIDSERVER_TEST_KEY_ALIAS"),
    ) else {
        eprintln!("skipping: set FDROID and the APK/keystore fixtures");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let seed = dir.path().join("seed");
    std::fs::create_dir_all(seed.join("repo")).unwrap();
    std::fs::create_dir_all(seed.join("metadata")).unwrap();
    std::fs::copy(&apk, seed.join("repo/a.apk")).unwrap();
    std::fs::write(
        seed.join("metadata/io.alexis900.neolists.yml"),
        "Name: NeoLists\nSummary: Lists\nDescription: Lists app\nLicense: MIT\nCategories:\n  - Productivity\n",
    )
    .unwrap();
    std::fs::write(
        seed.join("config.yml"),
        "repo_url: https://example.org/fdroid/repo\nrepo_name: Test\nrepo_description: Test\n",
    )
    .unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command
        .args([
            "update",
            "--nosign",
            "--rename-apks",
            "--address",
            "https://example.org/fdroid/repo",
        ])
        .current_dir(&seed);
    run(&mut command, "seed update");
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command
        .args([
            "signindex",
            "--repo",
            "repo",
            "--keystore",
            &keystore,
            "--storepass",
            &storepass,
            "--key-alias",
            &alias,
        ])
        .current_dir(&seed);
    run(&mut command, "seed signindex");
    // index.jar requires an index_unsigned.jar; create one like update --nosign does.
    let file = std::fs::File::create(seed.join("repo/index_unsigned.jar")).unwrap();
    let mut zip = zip::ZipWriter::new(file);
    zip.start_file(
        "index.xml",
        zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated),
    )
    .unwrap();
    std::io::Write::write_all(&mut zip, b"<fdroid/>").unwrap();
    zip.finish().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command
        .args([
            "signindex",
            "--repo",
            "repo",
            "--keystore",
            &keystore,
            "--storepass",
            &storepass,
            "--key-alias",
            &alias,
        ])
        .current_dir(&seed);
    run(&mut command, "seed signindex jar");

    let port = static_server(seed.clone());
    let url = format!("http://127.0.0.1:{port}");
    let mut roots = Vec::new();
    for name in ["up", "rs"] {
        let root = dir.path().join(name).join("log");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("README"), "init\n").unwrap();
        for args in [
            vec!["init", "-q"],
            vec!["config", "user.email", "fixture@example.org"],
            vec!["config", "user.name", "Fixture"],
            vec!["add", "-A"],
            vec!["commit", "-qm", "init"],
        ] {
            assert!(
                Command::new("git")
                    .args(args)
                    .current_dir(&root)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        roots.push(root);
    }
    let upstream = &roots[0];
    let ours = &roots[1];

    let mut command = Command::new(&fdroid);
    command
        .args([
            "btlog",
            "--git-repo",
            upstream.to_str().unwrap(),
            "--url",
            &url,
        ])
        .current_dir(dir.path())
        .env("LC_ALL", "C");
    run(&mut command, "upstream btlog");
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command
        .args(["btlog", "--git-repo", ours.to_str().unwrap(), "--url", &url])
        .current_dir(dir.path());
    run(&mut command, "fdroidserver-rs btlog");

    let files = |root: &Path| {
        tree_hashes(root)
            .into_keys()
            .filter(|name| !name.starts_with(".git/") && name != "README")
            .collect::<Vec<_>>()
    };
    assert_eq!(files(upstream), files(ours));

    let upstream_index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(upstream.join("repo/index-v2.json")).unwrap())
            .unwrap();
    let our_index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(ours.join("repo/index-v2.json")).unwrap()).unwrap();
    assert_eq!(upstream_index, our_index);

    for jar in ["index.jar", "index-v1.jar", "entry.jar"] {
        let names = |path: &Path| {
            let file = std::fs::File::open(path).unwrap();
            let mut archive = zip::ZipArchive::new(file).unwrap();
            let mut names: Vec<String> = (0..archive.len())
                .map(|index| {
                    archive
                        .by_index(index)
                        .unwrap()
                        .name()
                        .unwrap()
                        .into_owned()
                })
                .collect();
            names.sort();
            names
        };
        assert_eq!(
            names(&upstream.join("repo").join(jar)),
            names(&ours.join("repo").join(jar))
        );
    }
}

#[test]
fn verify_reproducible_build_matches_upstream() {
    let (Some(fdroid), Some(apk), Some(apksigner)) = (
        env("FDROID"),
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_APKSIGNER"),
    ) else {
        eprintln!("skipping: set FDROID, APK and apksigner fixtures");
        return;
    };
    let name = "io.alexis900.neolists_33.apk";
    let dir = tempfile::tempdir().unwrap();
    let mut roots = Vec::new();
    for prefix in ["up", "rs"] {
        let root = dir.path().join(prefix).join("work");
        std::fs::create_dir_all(root.join("unsigned")).unwrap();
        std::fs::create_dir_all(root.join("tmp")).unwrap();
        let signed = std::fs::read(&apk).unwrap();
        std::fs::write(
            root.join("unsigned").join(name),
            strip_apk_signing_block(&signed),
        )
        .unwrap();
        std::fs::copy(&apk, root.join("tmp").join(name)).unwrap();
        roots.push(root);
    }
    let upstream = &roots[0];
    let ours = &roots[1];

    let mut command = Command::new(&fdroid);
    command
        .args([
            "verify",
            "io.alexis900.neolists",
            "--reuse-remote-apk",
            "--output-json",
        ])
        .current_dir(upstream)
        .env("PATH", upstream_path())
        .env("LC_ALL", "C")
        .env("ANDROID_HOME", format!("{}/Android/Sdk", home()));
    run(&mut command, "upstream verify");
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command
        .args(["verify", "--reuse-remote-apk", "--output-json"])
        .current_dir(ours);
    run(&mut command, "fdroidserver-rs verify");

    let report = |root: &Path| {
        let value: serde_json::Value = serde_json::from_slice(
            &std::fs::read(root.join("unsigned").join(format!("{name}.json"))).unwrap(),
        )
        .unwrap();
        value.as_object().unwrap().values().next().unwrap().clone()
    };
    let upstream_report = report(upstream);
    let our_report = report(ours);
    assert_eq!(upstream_report["verified"], true);
    assert_eq!(our_report["verified"], true);
    assert_eq!(
        upstream_report["local"]["sha256"],
        our_report["local"]["sha256"]
    );
    assert_eq!(
        upstream_report["remote"]["sha256"],
        our_report["remote"]["sha256"]
    );
    assert_eq!(
        upstream_report["local"]["packageName"],
        our_report["local"]["packageName"]
    );
    assert_eq!(
        upstream_report["local"]["versionCode"],
        our_report["local"]["versionCode"]
    );
    for root in [upstream, ours] {
        assert!(root.join("tmp").join(format!("sigcp_{name}")).is_file());
        assert!(root.join("unsigned/verified.json").is_file());
        assert!(root.join("unsigned/io.alexis900.neolists.json").is_file());
    }

    let output = Command::new(&apksigner)
        .args(["verify"])
        .arg(ours.join("tmp").join(format!("sigcp_{name}")))
        .output()
        .unwrap();
    assert!(output.status.success());
}

#[test]
fn verify_v1_transplant_restores_the_signed_apk() {
    let (Some(apk), Some(apksigner), Some(keystore), Some(storepass), Some(alias)) = (
        env("FDROIDSERVER_TEST_APK"),
        env("FDROIDSERVER_APKSIGNER"),
        env("FDROIDSERVER_TEST_KEYSTORE"),
        env("FDROIDSERVER_TEST_STOREPASS"),
        env("FDROIDSERVER_TEST_KEY_ALIAS"),
    ) else {
        eprintln!("skipping: set APK, apksigner and keystore fixtures");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let signed_path = dir.path().join("signed.apk");
    assert!(
        Command::new(&apksigner)
            .args([
                "sign",
                "--v1-signing-enabled",
                "true",
                "--v2-signing-enabled",
                "true",
                "--v3-signing-enabled",
                "false",
                "--v4-signing-enabled",
                "false",
                "--ks",
                &keystore,
                "--ks-pass",
                &format!("pass:{storepass}"),
                "--ks-key-alias",
                &alias,
                "--out",
                signed_path.to_str().unwrap(),
            ])
            .arg(&apk)
            .status()
            .unwrap()
            .success()
    );
    // The release APK is v2-signed but has no v1 signature: removing its
    // signing block yields the "unsigned" counterpart of the v1+v2 APK.
    let app = std::fs::read(&apk).unwrap();
    let unsigned = strip_apk_signing_block(&app);
    let signed = std::fs::read(&signed_path).unwrap();

    let name = "io.alexis900.neolists_33.apk";
    let root = dir.path().join("work");
    std::fs::create_dir_all(root.join("unsigned")).unwrap();
    std::fs::create_dir_all(root.join("tmp")).unwrap();
    std::fs::write(root.join("unsigned").join(name), &unsigned).unwrap();
    std::fs::write(root.join("tmp").join(name), &signed).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_fdroidserver"));
    command
        .args(["verify", "--reuse-remote-apk", "--output-json"])
        .current_dir(&root);
    run(&mut command, "fdroidserver-rs v1 verify");

    let sigcp = root.join("tmp").join(format!("sigcp_{name}"));
    assert_eq!(std::fs::read(&sigcp).unwrap(), signed);
    let output = Command::new(&apksigner)
        .args(["verify", "--verbose", "--min-sdk-version", "21"])
        .arg(&sigcp)
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("v1 scheme (JAR signing): true"), "{stdout}");
    assert!(
        stdout.contains("v2 scheme (APK Signature Scheme v2): true"),
        "{stdout}"
    );
    let report: serde_json::Value = serde_json::from_slice(
        &std::fs::read(root.join("unsigned").join(format!("{name}.json"))).unwrap(),
    )
    .unwrap();
    assert_eq!(
        report.as_object().unwrap().values().next().unwrap()["verified"],
        true
    );
}
