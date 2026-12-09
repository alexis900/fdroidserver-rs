//! Non-free, tracking and prebuilt-binary scanner.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::Serialize;

use super::ScannerArgs;

pub(crate) fn scanner(args: ScannerArgs) -> Result<()> {
    if args.source.is_none() && args.apks.is_empty() {
        bail!("pass a source tree or at least one --apk");
    }
    let excludes: Vec<String> = args
        .excludes
        .iter()
        .map(|exclude| exclude.trim_matches('/').to_owned())
        .filter(|exclude| !exclude.is_empty())
        .collect();
    let mut findings = Vec::new();
    let mut labels = Vec::new();
    if let Some(source) = &args.source {
        let source = source
            .canonicalize()
            .with_context(|| format!("resolving {}", source.display()))?;
        labels.push(source.display().to_string());
        if source.is_dir() {
            scan_directory(
                &source,
                &source,
                &excludes,
                !args.no_binaries,
                &mut findings,
                0,
            )?;
        } else if source.extension().and_then(|value| value.to_str()) == Some("apk") {
            scan_apk(&source, &mut findings)?;
        } else {
            bail!("{} is neither a directory nor an APK", source.display());
        }
    }
    for apk in &args.apks {
        let apk = apk
            .canonicalize()
            .with_context(|| format!("resolving {}", apk.display()))?;
        labels.push(apk.display().to_string());
        scan_apk(&apk, &mut findings)?;
    }
    findings.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then(left.line.cmp(&right.line))
            .then(left.anti_feature.cmp(&right.anti_feature))
            .then(left.signature.cmp(&right.signature))
    });

    if args.json {
        println!("{}", serde_json::to_string_pretty(&findings)?);
    } else {
        for finding in &findings {
            match finding.line {
                Some(line) => println!(
                    "{}:{}: {}: {}",
                    finding.path, line, finding.anti_feature, finding.signature
                ),
                None => println!(
                    "{}: {}: {}",
                    finding.path, finding.anti_feature, finding.signature
                ),
            }
        }
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for finding in &findings {
            *counts.entry(finding.anti_feature.as_str()).or_default() += 1;
        }
        let summary = counts
            .iter()
            .map(|(feature, count)| format!("{count} {feature}"))
            .collect::<Vec<_>>()
            .join(", ");
        let label = labels.join(", ");
        if findings.is_empty() {
            println!("scanner: 0 finding(s) in {label}");
        } else {
            println!(
                "scanner: {} finding(s) in {label} ({summary})",
                findings.len()
            );
        }
    }
    if args.exit_code && !findings.is_empty() {
        std::process::exit(1);
    }
    Ok(())
}

#[derive(Debug, Serialize)]
pub(crate) struct ScanFinding {
    #[serde(rename = "antiFeature")]
    pub(crate) anti_feature: String,
    pub(crate) path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) line: Option<usize>,
    pub(crate) signature: String,
}

fn scan_signing_blocks(path: &Path, findings: &mut Vec<ScanFinding>) -> Result<()> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let search_start = bytes.len().saturating_sub(65_557);
    let Some(eocd) = (search_start..bytes.len().saturating_sub(3))
        .rev()
        .find(|offset| bytes.get(*offset..*offset + 4) == Some(b"PK\x05\x06"))
    else {
        return Ok(());
    };
    let read_u32 = |offset: usize| -> Option<usize> {
        bytes
            .get(offset..offset + 4)
            .map(|raw| u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize)
    };
    let Some(cd_offset) = read_u32(eocd + 16) else {
        return Ok(());
    };
    if cd_offset < 32 || bytes.get(cd_offset - 16..cd_offset) != Some(b"APK Sig Block 42") {
        return Ok(());
    }
    let Some(block_size) = bytes.get(cd_offset - 24..cd_offset - 16).map(|raw| {
        u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]) as usize
    }) else {
        return Ok(());
    };
    if block_size < 24 || block_size > cd_offset - 8 {
        return Ok(());
    }
    let block_start = cd_offset - block_size - 8;
    let Some(pairs_end) = cd_offset.checked_sub(24) else {
        return Ok(());
    };
    let mut cursor = block_start + 8;
    while cursor + 8 <= pairs_end {
        let Some(length) = bytes.get(cursor..cursor + 8).map(|raw| {
            u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]) as usize
        }) else {
            break;
        };
        if length < 4 || cursor + 8 + length > pairs_end {
            break;
        }
        let id = u32::from_le_bytes([
            bytes[cursor + 8],
            bytes[cursor + 9],
            bytes[cursor + 10],
            bytes[cursor + 11],
        ]);
        if let Some((_, label)) = APK_SIGNING_BLOCK_IDS.iter().find(|(known, _)| *known == id) {
            findings.push(ScanFinding {
                anti_feature: "NonFreeAssets".to_owned(),
                path: path.display().to_string(),
                line: None,
                signature: (*label).to_owned(),
            });
        }
        cursor += 8 + length;
    }
    Ok(())
}

pub(crate) fn scan_apk(path: &Path, findings: &mut Vec<ScanFinding>) -> Result<()> {
    scan_signing_blocks(path, findings)?;
    let file = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut archive =
        zip::ZipArchive::new(file).with_context(|| format!("reading {}", path.display()))?;
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        let name = entry.name()?.into_owned();
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".apk") {
            findings.push(ScanFinding {
                anti_feature: "NonFreeAssets".to_owned(),
                path: format!("{}!{name}", path.display()),
                line: None,
                signature: "embedded APK".to_owned(),
            });
            continue;
        }
        if !(lower.ends_with(".dex") || lower.ends_with(".so")) {
            continue;
        }
        if entry.size() > 64 * 1024 * 1024 {
            continue;
        }
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut bytes)?;
        for (pattern, feature) in SCAN_SIGNATURES {
            for variant in signature_variants(pattern) {
                let key = (name.clone(), variant.clone());
                if seen.contains(&key) {
                    continue;
                }
                if bytes
                    .windows(variant.len())
                    .any(|window| window == variant.as_bytes())
                {
                    seen.insert(key);
                    findings.push(ScanFinding {
                        anti_feature: (*feature).to_owned(),
                        path: format!("{}!{name}", path.display()),
                        line: None,
                        signature: (*pattern).to_owned(),
                    });
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn scan_directory(
    root: &Path,
    directory: &Path,
    excludes: &[String],
    binaries: bool,
    findings: &mut Vec<ScanFinding>,
    depth: usize,
) -> Result<()> {
    if depth > 20 {
        return Ok(());
    }
    let entries =
        std::fs::read_dir(directory).with_context(|| format!("reading {}", directory.display()))?;
    let mut entries: Vec<_> = entries.filter_map(Result::ok).collect();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let relative = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if excludes
            .iter()
            .any(|exclude| relative == *exclude || relative.starts_with(&format!("{exclude}/")))
        {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() {
            if matches!(
                name.as_str(),
                ".git" | ".gradle" | "build" | "node_modules" | "target" | "tmp" | ".idea"
            ) || name.starts_with('.')
            {
                continue;
            }
            scan_directory(root, &path, excludes, binaries, findings, depth + 1)?;
            continue;
        }
        let extension = path
            .extension()
            .and_then(|extension| extension.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if binaries && is_prebuilt_binary(&name, &extension) {
            findings.push(ScanFinding {
                anti_feature: "NonFreeAssets".to_owned(),
                path: relative.clone(),
                line: None,
                signature: "prebuilt binary".to_owned(),
            });
            if matches!(extension.as_str(), "so" | "dex")
                && let Ok(bytes) = std::fs::read(&path)
            {
                scan_binary_signatures(&relative, &bytes, findings);
            }
            continue;
        }
        if !SCAN_TEXT_EXTENSIONS.contains(&extension.as_str()) {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if bytes.len() > 2 * 1024 * 1024 {
            continue;
        }
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        let mut reported: BTreeSet<&str> = BTreeSet::new();
        for (index, line) in text.lines().enumerate() {
            for (pattern, feature) in SCAN_SIGNATURES {
                if line.contains(pattern) && reported.insert(pattern) {
                    findings.push(ScanFinding {
                        anti_feature: (*feature).to_owned(),
                        path: relative.clone(),
                        line: Some(index + 1),
                        signature: (*pattern).to_owned(),
                    });
                }
            }
        }
    }
    Ok(())
}

fn scan_binary_signatures(path: &str, bytes: &[u8], findings: &mut Vec<ScanFinding>) {
    for (pattern, feature) in SCAN_SIGNATURES {
        for variant in signature_variants(pattern) {
            if bytes
                .windows(variant.len())
                .any(|window| window == variant.as_bytes())
            {
                findings.push(ScanFinding {
                    anti_feature: (*feature).to_owned(),
                    path: path.to_owned(),
                    line: None,
                    signature: (*pattern).to_owned(),
                });
                break;
            }
        }
    }
}

const SCAN_SIGNATURES: &[(&str, &str)] = &[
    ("com.google.android.gms.ads", "Ads"),
    ("com.google.android.gms.analytics", "Tracking"),
    ("com.google.android.gms.tagmanager", "Tracking"),
    ("com.google.firebase", "Tracking"),
    ("com.crashlytics", "Tracking"),
    ("com.facebook.ads", "Ads"),
    ("com.facebook.appevents", "Tracking"),
    ("com.mopub", "Ads"),
    ("com.unity3d.ads", "Ads"),
    ("com.applovin", "Ads"),
    ("com.chartboost", "Ads"),
    ("com.ironsource", "Ads"),
    ("com.vungle", "Ads"),
    ("com.adcolony", "Ads"),
    ("com.startapp", "Ads"),
    ("com.amazon.device.ads", "Ads"),
    ("com.smaato", "Ads"),
    ("com.google.ads", "Ads"),
    ("com.inmobi", "Ads"),
    ("com.revmob", "Ads"),
    ("com.tapjoy", "Ads"),
    ("com.supersonicads", "Ads"),
    ("com.yandex.mobile.ads", "Ads"),
    ("com.burstly", "Ads"),
    ("com.mixpanel.android", "Tracking"),
    ("com.amplitude.api", "Tracking"),
    ("com.segment.analytics", "Tracking"),
    ("com.flurry.android", "Tracking"),
    ("com.appsflyer", "Tracking"),
    ("com.adjust.sdk", "Tracking"),
    ("com.braze", "Tracking"),
    ("io.sentry", "Tracking"),
    ("com.bugsnag.android", "Tracking"),
    ("com.newrelic.agent", "Tracking"),
    ("com.google.android.gms.measurement", "Tracking"),
    ("com.google.firebase.crashlytics", "Tracking"),
    ("com.localytics", "Tracking"),
    ("com.countly", "Tracking"),
    ("com.uxcam", "Tracking"),
    ("com.datadog.android", "Tracking"),
    ("com.microsoft.appcenter", "Tracking"),
    ("com.onesignal", "Tracking"),
    ("com.clevertap", "Tracking"),
    ("com.kumulos", "Tracking"),
    ("com.amazon.device.iap", "NonFreeComp"),
    ("com.unity3d.player", "NonFreeComp"),
    ("com.google.android.vending.licensing", "NonFreeComp"),
    ("com.helpshift", "NonFreeComp"),
    ("com.urbanairship", "NonFreeComp"),
    ("com.google.android.play", "NonFreeNet"),
    ("com.google.android.gms.gcm", "NonFreeNet"),
    ("com.amazonaws", "NonFreeNet"),
];

const SCAN_TEXT_EXTENSIONS: &[&str] = &[
    "java",
    "kt",
    "kts",
    "gradle",
    "groovy",
    "xml",
    "properties",
    "smali",
    "json",
    "toml",
    "pro",
    "txt",
    "md",
];

const APK_SIGNING_BLOCK_IDS: &[(u32, &str)] = &[
    (0x2146_444E, "Google Play Signature aka \"Frosting\""),
    (0x7177_7777, "Meituan payload"),
    (0x504B_4453, "Dependency metadata"),
];

fn signature_variants(pattern: &str) -> [String; 2] {
    [pattern.to_owned(), pattern.replace('.', "/")]
}

fn is_prebuilt_binary(name: &str, extension: &str) -> bool {
    if matches!(name, "gradle-wrapper.jar" | "gradlew" | "gradlew.bat") {
        return false;
    }
    matches!(
        extension,
        "a" | "aar" | "class" | "dex" | "jar" | "so" | "wasm" | "zip"
    ) || name.contains(".so.")
}
