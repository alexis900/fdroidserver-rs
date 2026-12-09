//! Query the generated `index-v2.json`.

use anyhow::{Context, Result};

use super::SearchArgs;

pub(crate) fn search(args: SearchArgs) -> Result<()> {
    let index: fdroidserver_index::IndexV2 = serde_json::from_slice(
        &std::fs::read(args.repo.join("index-v2.json")).context("reading index-v2.json")?,
    )
    .context("parsing index-v2.json")?;
    let needle = args.query.to_lowercase();
    let mut results = Vec::new();
    for (package_name, package) in &index.packages {
        let mut haystack = package_name.clone();
        for map in [
            &package.metadata.name,
            &package.metadata.summary,
            &package.metadata.description,
        ]
        .into_iter()
        .flatten()
        {
            haystack.push(' ');
            haystack.push_str(&map.values().cloned().collect::<Vec<_>>().join(" "));
        }
        haystack.push(' ');
        haystack.push_str(&package.metadata.categories.join(" "));
        if !haystack.to_lowercase().contains(&needle) {
            continue;
        }
        let version = package
            .versions
            .values()
            .max_by_key(|version| version.manifest.version_code);
        let name = package
            .metadata
            .name
            .as_ref()
            .and_then(|map| map.get("en-US").or_else(|| map.values().next()))
            .cloned()
            .unwrap_or_else(|| package_name.clone());
        let summary = package
            .metadata
            .summary
            .as_ref()
            .and_then(|map| map.get("en-US").or_else(|| map.values().next()))
            .cloned()
            .unwrap_or_default();
        results.push(serde_json::json!({
            "package": package_name,
            "name": name,
            "summary": summary,
            "version_code": version.map(|value| value.manifest.version_code),
            "version_name": version.map(|value| value.manifest.version_name.clone()),
        }));
        if results.len() >= args.limit {
            break;
        }
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&results)?);
    } else if results.is_empty() {
        println!("no results for {:?}", args.query);
    } else {
        for item in &results {
            println!(
                "{} {} ({}) - {}: {}",
                item["package"].as_str().unwrap_or_default(),
                item["version_name"].as_str().unwrap_or_default(),
                item["version_code"].as_i64().unwrap_or_default(),
                item["name"].as_str().unwrap_or_default(),
                item["summary"].as_str().unwrap_or_default()
            );
        }
    }
    Ok(())
}
