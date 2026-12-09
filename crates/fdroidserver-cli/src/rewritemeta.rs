//! Canonical metadata rewriting.

use std::collections::BTreeSet;

use anyhow::{Context, Result, bail};

use super::{RewritemetaArgs, canonical_metadata, write_metadata_atomically};

pub(crate) fn rewritemeta(args: RewritemetaArgs) -> Result<()> {
    if args.stdin {
        let mut text = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)?;
        let canonical = canonical_metadata(&text).context("refusing to rewrite stdin")?;
        print!("{canonical}");
        return Ok(());
    }
    if !args.metadata.is_dir() {
        bail!(
            "metadata directory {} does not exist",
            args.metadata.display()
        );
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
    let mut errors = Vec::new();
    let mut changed = 0usize;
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
        let original = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) => {
                errors.push(format!("{}: {error}", path.display()));
                continue;
            }
        };
        let canonical = match canonical_metadata(&original) {
            Ok(canonical) => canonical,
            Err(error) => {
                errors.push(format!("{}: {error:#}", path.display()));
                continue;
            }
        };
        if canonical == original {
            continue;
        }
        changed += 1;
        if args.list {
            println!("{}", path.display());
            continue;
        }
        if let Err(error) = write_metadata_atomically(&path, &canonical) {
            errors.push(format!("{}: {error:#}", path.display()));
        }
    }
    for appid in &wanted {
        if !found.contains(*appid) {
            errors.push(format!("{appid}: metadata file not found"));
        }
    }
    if !errors.is_empty() {
        for error in &errors {
            eprintln!("{error}");
        }
        bail!("rewritemeta failed: {} error(s)", errors.len());
    }
    if args.list {
        println!("{changed} file(s) would be rewritten");
    } else {
        println!("rewrote {changed} file(s)");
    }
    Ok(())
}
