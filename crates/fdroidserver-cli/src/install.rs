//! Install published packages on a device over the native ADB client.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use fdroidserver_apk::{ApkReport, ApkVerifier, NativeApkVerifier};

use super::{InstallArgs, apk_files};

pub(crate) async fn install(args: InstallArgs) -> Result<()> {
    if args.no {
        println!("install skipped (--no)");
        return Ok(());
    }
    if args.package.is_none() && !args.all {
        bail!("pass a package or --all");
    }
    let verifier = NativeApkVerifier::new(Duration::from_secs(60));
    let mut candidates = Vec::new();
    for path in apk_files(&args.repo)? {
        let report = verifier
            .verify(&path)
            .await
            .with_context(|| format!("verifying {}", path.display()))?;
        if let Some(package) = &args.package
            && &report.package_name != package
        {
            continue;
        }
        if let Some(code) = args.version_code
            && report.version_code != code
        {
            continue;
        }
        candidates.push((path, report));
    }
    if candidates.is_empty() {
        bail!("no matching APK found in {}", args.repo.display());
    }
    let selected: Vec<(PathBuf, ApkReport)> =
        if args.all || args.version_code.is_some() {
            candidates
        } else {
            let mut best: BTreeMap<String, (PathBuf, ApkReport)> = BTreeMap::new();
            for (path, report) in candidates {
                let replace = best.get(&report.package_name).is_none_or(
                    |(_, last): &(PathBuf, ApkReport)| report.version_code > last.version_code,
                );
                if replace {
                    best.insert(report.package_name.clone(), (path, report));
                }
            }
            best.into_values().collect()
        };

    let adb = fdroidserver_adb::AdbClient::new(args.adb_server.clone(), args.device.clone());
    for (path, report) in selected {
        adb.install(&path)
            .with_context(|| format!("installing {}", path.display()))?;
        let installed = adb.dumpsys(&report.package_name)?;
        let code = installed
            .split_whitespace()
            .find_map(|token| token.strip_prefix("versionCode="))
            .and_then(|value| value.parse::<i64>().ok());
        if code != Some(report.version_code) {
            bail!(
                "installed versionCode for {} is {:?}, expected {}",
                report.package_name,
                code,
                report.version_code
            );
        }
        println!(
            "installed {} {} ({}) from {}",
            report.package_name,
            report.version_name,
            report.version_code,
            path.display()
        );
    }
    Ok(())
}
