//! Metadata linting.

use std::collections::BTreeSet;

use anyhow::{Context, Result, bail};

use super::{LintArgs, canonical_metadata, read_categories_config};

pub(crate) fn lint(args: LintArgs) -> Result<()> {
    let mut errors = 0usize;
    let mut warnings = 0usize;
    let mut metadata_packages = BTreeSet::new();
    let category_keys: BTreeSet<String> = read_categories_config()?.into_keys().collect();
    let approved_licenses: BTreeSet<&str> = [
        "0BSD",
        "Apache-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "CC0-1.0",
        "GPL-2.0-only",
        "GPL-2.0-or-later",
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "ISC",
        "LGPL-2.1-only",
        "LGPL-2.1-or-later",
        "LGPL-3.0-only",
        "LGPL-3.0-or-later",
        "MIT",
        "MPL-2.0",
        "Unlicense",
    ]
    .into_iter()
    .collect();

    if !args.metadata.is_dir() {
        bail!(
            "metadata directory {} does not exist",
            args.metadata.display()
        );
    }
    let wanted: BTreeSet<&str> = args.appids.iter().map(String::as_str).collect();
    let mut found = BTreeSet::new();
    for entry in std::fs::read_dir(&args.metadata)? {
        let path = entry?.path();
        if !matches!(
            path.extension().and_then(|extension| extension.to_str()),
            Some("yml" | "yaml")
        ) {
            continue;
        }
        let package = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or_default()
            .to_owned();
        if !wanted.is_empty() && !wanted.contains(package.as_str()) {
            continue;
        }
        found.insert(package.clone());
        metadata_packages.insert(package.clone());
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        if args.format
            && let Ok(canonical) = canonical_metadata(&text)
            && canonical != text
        {
            println!(
                "warning: {}: formatting differs from rewritemeta",
                path.display()
            );
            warnings += 1;
        }
        let value: serde_yaml::Value = match serde_yaml::from_str(&text) {
            Ok(value) => value,
            Err(error) => {
                println!("error: {}: invalid YAML: {error}", path.display());
                errors += 1;
                continue;
            }
        };
        for field in ["Name", "Summary", "Description"] {
            if value
                .get(field)
                .and_then(serde_yaml::Value::as_str)
                .is_none_or(|text| text.trim().is_empty())
            {
                println!("error: {}: missing {field}", path.display());
                errors += 1;
            }
        }
        if let Some(categories) = value
            .get("Categories")
            .and_then(serde_yaml::Value::as_sequence)
        {
            for category in categories.iter().filter_map(serde_yaml::Value::as_str) {
                if !category_keys.contains(category) {
                    println!("{package}: Categories '{category}' is not valid");
                    warnings += 1;
                }
            }
        }
        let license = value
            .get("License")
            .and_then(serde_yaml::Value::as_str)
            .filter(|license| !license.trim().is_empty())
            .unwrap_or("Unknown");
        if !approved_licenses.contains(license) {
            println!(
                "{package}: Unexpected license tag \"{license}\"! Only use FSF or OSI approved tags from https://spdx.org/license-list"
            );
            warnings += 1;
        }
        if let Some(builds) = value.get("Builds").and_then(serde_yaml::Value::as_sequence) {
            for (index, build) in builds.iter().enumerate() {
                let code = build.get("versionCode").and_then(serde_yaml::Value::as_i64);
                if code.is_none_or(|code| code <= 0) {
                    println!(
                        "error: {}: Builds[{index}].versionCode must be positive",
                        path.display()
                    );
                    errors += 1;
                }
                if build
                    .get("build")
                    .and_then(serde_yaml::Value::as_str)
                    .is_none_or(|script| script.trim().is_empty())
                {
                    println!("error: {}: Builds[{index}].build is empty", path.display());
                    errors += 1;
                }
            }
        }
    }
    for appid in &wanted {
        if !found.contains(*appid) {
            println!("error: metadata file for {appid} not found");
            errors += 1;
        }
    }
    let index_path = args.repo.join("index-v2.json");
    if let Ok(bytes) = std::fs::read(&index_path) {
        let index: fdroidserver_index::IndexV2 =
            serde_json::from_slice(&bytes).context("parsing index-v2.json")?;
        for package in index.packages.keys() {
            if !metadata_packages.contains(package) {
                println!("warning: index has {package} without metadata file");
                warnings += 1;
            }
        }
        for package in &metadata_packages {
            if !index.packages.contains_key(package) {
                println!("warning: metadata {package} has no package in the index");
                warnings += 1;
            }
        }
    }
    if errors > 0 || warnings > 0 {
        bail!("lint failed: {errors} errors, {warnings} warnings");
    }
    Ok(())
}
