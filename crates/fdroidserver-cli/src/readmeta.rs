//! Read and summarize metadata YAML files.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::Serialize;

use super::ReadMetaArgs;

pub(crate) fn readmeta(args: ReadMetaArgs) -> Result<()> {
    if !args.metadata.is_dir() {
        bail!(
            "metadata directory {} does not exist",
            args.metadata.display()
        );
    }
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&args.metadata)? {
        let path = entry?.path();
        if matches!(
            path.extension().and_then(|extension| extension.to_str()),
            Some("yml" | "yaml")
        ) {
            files.push(path);
        }
    }
    files.sort();
    let mut summaries = BTreeMap::new();
    for path in files {
        let appid = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or_default()
            .to_owned();
        let summary = read_metadata_summary(&path)?;
        summaries.insert(appid, summary);
    }
    // fdroidserver's readmeta is silent unless it finds metadata problems.
    if args.json {
        println!("{}", serde_json::to_string_pretty(&summaries)?);
    }
    Ok(())
}

fn read_metadata_summary(path: &Path) -> Result<MetadataSummary> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let value: serde_yaml::Value =
        serde_yaml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    let string = |field: &str| -> String {
        value
            .get(field)
            .and_then(serde_yaml::Value::as_str)
            .filter(|text| !text.trim().is_empty())
            .unwrap_or_default()
            .to_owned()
    };
    let categories = value
        .get("Categories")
        .and_then(serde_yaml::Value::as_sequence)
        .map(|items| {
            items
                .iter()
                .filter_map(serde_yaml::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let builds = value
        .get("Builds")
        .and_then(serde_yaml::Value::as_sequence)
        .map(|items| {
            items
                .iter()
                .filter_map(|build| build.get("versionCode").and_then(serde_yaml::Value::as_i64))
                .collect()
        })
        .unwrap_or_default();
    Ok(MetadataSummary {
        name: string("Name"),
        summary: string("Summary"),
        description: string("Description"),
        license: string("License"),
        categories,
        source_code: value
            .get("SourceCode")
            .and_then(serde_yaml::Value::as_str)
            .map(str::to_owned),
        repo: value
            .get("Repo")
            .and_then(serde_yaml::Value::as_str)
            .map(str::to_owned),
        builds,
    })
}

#[derive(Debug, Serialize)]

struct MetadataSummary {
    name: String,
    summary: String,
    description: String,
    license: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    categories: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    repo: Option<String>,
    builds: Vec<i64>,
}
