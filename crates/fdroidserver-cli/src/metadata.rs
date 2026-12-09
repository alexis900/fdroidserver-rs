//! Canonical metadata ordering and atomic writes.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result, bail};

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

pub(crate) fn canonical_metadata(text: &str) -> Result<String> {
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

pub(crate) fn write_metadata_atomically(path: &Path, contents: &str) -> Result<()> {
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

pub(crate) fn read_categories_config() -> Result<BTreeMap<String, (String, String)>> {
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
