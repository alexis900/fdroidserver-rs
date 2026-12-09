//! Rust-purity boundary check.
//!
//! Fails when production code invokes a non-Rust tool or when Python files are
//! present. External runtime tools that are explicitly out of scope (`git`,
//! `rsync`, `gpg`, bubblewrap and the recipe shell) are allowed; Java/Android
//! SDK tools are only accepted through an explicit allowlist entry.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const ALLOWED_TOOLS: &[&str] = &["git", "rsync", "gpg", "sh", "bwrap"];

fn main() -> ExitCode {
    let mut root = PathBuf::from(".");
    let mut allowlist = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--root" => {
                if let Some(value) = args.next() {
                    root = PathBuf::from(value);
                }
            }
            "--allowlist" => allowlist = args.next().map(PathBuf::from),
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
    }
    let allowlist = allowlist.unwrap_or_else(|| root.join("purity-allowlist.txt"));
    match check(&root, &allowlist) {
        Ok(violations) if violations.is_empty() => {
            println!("purity check OK");
            ExitCode::SUCCESS
        }
        Ok(violations) => {
            for violation in violations {
                eprintln!("{violation}");
            }
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("purity check failed: {error}");
            ExitCode::from(2)
        }
    }
}

fn check(root: &Path, allowlist: &Path) -> Result<Vec<String>, String> {
    let allow = load_allowlist(allowlist)?;
    let mut violations = Vec::new();
    let crates = root.join("crates");
    if !crates.is_dir() {
        return Err(format!("{} does not exist", crates.display()));
    }
    let mut sources = Vec::new();
    collect(&crates, &mut sources, true)?;
    for path in sources {
        let relative = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let text = std::fs::read_to_string(&path)
            .map_err(|error| format!("reading {}: {error}", path.display()))?;
        for (index, line) in text.lines().enumerate() {
            if !line.contains("Command::new(") {
                continue;
            }
            let Some(tool) = tool_of(line) else {
                continue;
            };
            if let Some(kind) = &tool.kind
                && ALLOWED_TOOLS.contains(&kind.as_str())
            {
                continue;
            }
            let allowed = allow
                .get(&relative)
                .is_some_and(|entries| entries.iter().any(|entry| line.contains(entry)));
            if !allowed {
                violations.push(format!(
                    "{}:{}: non-Rust tool invocation: {}",
                    relative,
                    index + 1,
                    line.trim()
                ));
            }
        }
    }
    collect_python(root, root, &mut violations, true)?;
    Ok(violations)
}

struct Tool {
    #[allow(dead_code)]
    expression: String,
    kind: Option<String>,
}

fn tool_of(line: &str) -> Option<Tool> {
    let start = line.find("Command::new(")? + "Command::new(".len();
    let rest = &line[start..];
    let end = rest.find(')').unwrap_or(rest.len());
    let expression = rest[..end].trim().to_owned();
    let trimmed = expression.trim().trim_start_matches('&');
    let kind = trimmed.rsplit('.').next().map(|value| {
        value
            .trim_matches(|character: char| {
                !character.is_alphanumeric() && character != '_' && character != '+'
            })
            .to_owned()
    });
    Some(Tool { expression, kind })
}

type Allowlist = BTreeMap<String, Vec<String>>;

fn load_allowlist(path: &Path) -> Result<Allowlist, String> {
    let mut allowlist: Allowlist = BTreeMap::new();
    let Ok(text) = std::fs::read_to_string(path) else {
        return Ok(allowlist);
    };
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(3, '|');
        let (Some(file), Some(snippet)) = (parts.next(), parts.next()) else {
            return Err(format!(
                "{}:{}: expected path|snippet|reason",
                path.display(),
                index + 1
            ));
        };
        allowlist
            .entry(file.trim().to_owned())
            .or_default()
            .push(snippet.trim().to_owned());
    }
    Ok(allowlist)
}

fn collect(directory: &Path, files: &mut Vec<PathBuf>, production: bool) -> Result<(), String> {
    let entries = std::fs::read_dir(directory)
        .map_err(|error| format!("reading {}: {error}", directory.display()))?;
    for entry in entries {
        let path = entry.map_err(|error| error.to_string())?.path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if path.is_dir() {
            if matches!(name, "target" | ".git" | "purity-check") {
                continue;
            }
            if production || matches!(name, "src" | "tests" | "examples") {
                collect(&path, files, production)?;
            }
        } else if path.extension().and_then(|value| value.to_str()) == Some("rs")
            && production
            && path
                .components()
                .any(|component| component.as_os_str() == "src")
        {
            files.push(path);
        }
    }
    Ok(())
}

fn collect_python(
    root: &Path,
    directory: &Path,
    violations: &mut Vec<String>,
    _unused: bool,
) -> Result<(), String> {
    let entries = std::fs::read_dir(directory)
        .map_err(|error| format!("reading {}: {error}", directory.display()))?;
    for entry in entries {
        let path = entry.map_err(|error| error.to_string())?.path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if path.is_dir() {
            if matches!(name, "target" | ".git") {
                continue;
            }
            collect_python(root, &path, violations, true)?;
        } else if path.extension().and_then(|value| value.to_str()) == Some("py") {
            let relative = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            violations.push(format!("{relative}: Python files are not allowed"));
        }
    }
    Ok(())
}
