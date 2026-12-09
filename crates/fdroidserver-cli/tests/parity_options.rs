use std::process::Command;

fn help(command: &str) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
        .args([command, "--help"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{command} --help failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn upstream_option_surface_is_present() {
    let expected: &[(&str, &[&str])] = &[
        (
            "build",
            &[
                "--latest",
                "--stop",
                "--test",
                "--server",
                "--on-server",
                "--skip-scan",
                "--scan-binary",
                "--no-tarball",
                "--no-refresh",
                "--refresh-scanner",
                "--force",
                "--all",
                "--keep-when-not-allowed",
                "--wiki",
            ],
        ),
        (
            "update",
            &[
                "--create-key",
                "--create-metadata",
                "--delete-unknown",
                "--icons",
                "--pretty",
                "--clean",
                "--nosign",
                "--use-date-from-apk",
                "--rename-apks",
                "--allow-disabled-algorithms",
            ],
        ),
        (
            "deploy",
            &[
                "--identity-file",
                "--local-copy-dir",
                "--no-checksum",
                "--no-keep-git-mirror-archive",
            ],
        ),
        ("install", &["--all", "--privacy-mode", "--yes", "--no"]),
        (
            "verify",
            &["--clean-up-verified", "--reuse-remote-apk", "--output-json"],
        ),
        (
            "checkupdates",
            &[
                "--auto",
                "--autoonly",
                "--commit",
                "--merge-request",
                "--allow-dirty",
            ],
        ),
        (
            "import",
            &[
                "--url",
                "--subdir",
                "--categories",
                "--license",
                "--omit-disable",
                "--rev",
            ],
        ),
        ("rewritemeta", &["--list", "--stdin"]),
        ("lint", &["--format", "--force-yamllint"]),
        (
            "scanner",
            &[
                "--allow-debuggable",
                "--force",
                "--json",
                "--refresh",
                "--exit-code",
            ],
        ),
        (
            "nightly",
            &[
                "--keystore",
                "--show-secret-var",
                "--keep-private-keys",
                "--no-deploy",
                "--file",
                "--no-checksum",
                "--archive-older",
            ],
        ),
        (
            "mirror",
            &[
                "--all",
                "--archive",
                "--build-logs",
                "--pgp-signatures",
                "--src-tarballs",
                "--output-dir",
            ],
        ),
        ("btlog", &["--git-repo", "--url", "--git-remote"]),
        ("signatures", &["--no-check-https"]),
    ];
    for (command, flags) in expected {
        let text = help(command);
        for flag in *flags {
            assert!(
                text.contains(flag),
                "{command} is missing upstream flag {flag}\n{text}"
            );
        }
    }
}
