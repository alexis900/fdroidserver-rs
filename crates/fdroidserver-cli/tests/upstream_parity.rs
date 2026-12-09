use std::collections::BTreeSet;
use std::process::Command;

fn options(text: &str) -> BTreeSet<String> {
    text.split_whitespace()
        .filter_map(|token| {
            let token = token.trim_matches(|character: char| {
                !character.is_ascii_alphanumeric()
                    && character != '-'
                    && character != '_'
                    && character != '='
            });
            token
                .strip_prefix("--")
                .map(|option| option.split('=').next().unwrap_or(option).to_owned())
        })
        .filter(|option| !option.is_empty() && option != "help")
        .collect()
}

#[test]
fn matches_upstream_command_and_option_surface_when_available() {
    let Some(upstream) = std::env::var_os("FDROID") else {
        eprintln!("skipping: set FDROID=/path/to/fdroid to compare with upstream");
        return;
    };
    let commands = [
        "build",
        "init",
        "publish",
        "gpgsign",
        "update",
        "deploy",
        "verify",
        "checkupdates",
        "import",
        "install",
        "readmeta",
        "rewritemeta",
        "lint",
        "scanner",
        "signindex",
        "btlog",
        "signatures",
        "nightly",
        "mirror",
    ];
    for command in commands {
        let upstream_help = Command::new(&upstream)
            .args([command, "--help"])
            .output()
            .unwrap();
        if !upstream_help.status.success() {
            eprintln!("skipping {command}: upstream help failed");
            continue;
        }
        let upstream_text = format!(
            "{}{}",
            String::from_utf8_lossy(&upstream_help.stdout),
            String::from_utf8_lossy(&upstream_help.stderr)
        );
        let ours = Command::new(env!("CARGO_BIN_EXE_fdroidserver"))
            .args([command, "--help"])
            .output()
            .unwrap();
        assert!(ours.status.success(), "{command}: our help failed");
        let our_text = format!(
            "{}{}",
            String::from_utf8_lossy(&ours.stdout),
            String::from_utf8_lossy(&ours.stderr)
        );
        let our_options = options(&our_text);
        for option in options(&upstream_text) {
            assert!(
                our_options.contains(&option),
                "{command}: missing upstream --{option}\nupstream:\n{upstream_text}\nours:\n{our_text}"
            );
        }
    }
}
