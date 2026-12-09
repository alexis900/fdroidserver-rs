//! Reproducible-build verification and native APK signature transplant.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use super::VerifyArgs;
use crate::util::sha256_hex;

pub(crate) fn verify(args: VerifyArgs) -> Result<()> {
    if Path::new("unsigned").is_dir()
        && std::fs::read_dir("unsigned")
            .map(|entries| {
                entries.filter_map(Result::ok).any(|entry| {
                    entry
                        .path()
                        .extension()
                        .is_some_and(|extension| extension == "apk")
                })
            })
            .unwrap_or(false)
    {
        return verify_reproducible(&args);
    }
    let repo = &args.repo;
    let index_bytes = std::fs::read(repo.join("index-v2.json")).context("reading index-v2.json")?;
    let index: fdroidserver_index::IndexV2 =
        serde_json::from_slice(&index_bytes).context("parsing index-v2.json")?;
    let _v1: fdroidserver_index::IndexV1 = serde_json::from_slice(
        &std::fs::read(repo.join("index-v1.json")).context("reading index-v1.json")?,
    )
    .context("parsing index-v1.json")?;
    let entry_bytes = std::fs::read(repo.join("entry.json")).context("reading entry.json")?;
    let entry: fdroidserver_index::Entry =
        serde_json::from_slice(&entry_bytes).context("parsing entry.json")?;
    let issues = fdroidserver_index::validate(&index);
    if !issues.is_empty() {
        bail!("index validation failed: {issues:?}");
    }
    if entry.index.sha256 != sha256_hex(&index_bytes)
        || entry.index.size != i64::try_from(index_bytes.len()).unwrap_or(i64::MAX)
    {
        bail!("entry.json does not match index-v2.json");
    }
    let mut files: BTreeMap<String, (String, i64)> = BTreeMap::new();
    collect_files(&serde_json::to_value(&index)?, &mut files)?;
    for diff in entry.diffs.values() {
        files.insert(diff.name.clone(), (diff.sha256.clone(), diff.size));
    }
    let mut checked = 0usize;
    for (name, (sha256, size)) in &files {
        let path = repo.join(name.trim_start_matches('/'));
        let bytes =
            std::fs::read(&path).with_context(|| format!("missing referenced file {name}"))?;
        if sha256_hex(&bytes) != *sha256 {
            bail!("hash mismatch for {name}");
        }
        if i64::try_from(bytes.len()).unwrap_or(i64::MAX) != *size {
            bail!("size mismatch for {name}");
        }
        checked += 1;
    }
    fdroidserver_repo::verify_jar_contents(&repo.join("entry.jar"), &entry_bytes)
        .context("verifying entry.jar")?;
    if args.output_json {
        println!(
            "{}",
            serde_json::json!({
                "status": "ok",
                "repo": repo.display().to_string(),
                "packages": index.packages.len(),
                "versions": index.packages.values().map(|package| package.versions.len()).sum::<usize>(),
                "files": checked,
                "diffs": entry.diffs.len(),
            })
        );
    } else {
        println!(
            "verify OK: {} packages, {} versions, {} files, {} diffs",
            index.packages.len(),
            index
                .packages
                .values()
                .map(|package| package.versions.len())
                .sum::<usize>(),
            checked,
            entry.diffs.len()
        );
    }
    Ok(())
}

fn verify_reproducible(args: &VerifyArgs) -> Result<()> {
    let mut verified = 0usize;
    let mut not_verified = 0usize;
    let mut apks: Vec<PathBuf> = std::fs::read_dir("unsigned")?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "apk"))
        .collect();
    apks.sort();
    for unsigned in &apks {
        let name = unsigned
            .file_name()
            .context("unsigned APK has no name")?
            .to_string_lossy()
            .into_owned();
        let remote = Path::new("tmp").join(&name);
        if !args.reuse_remote_apk || !remote.is_file() {
            not_verified += 1;
            eprintln!("{name}: remote APK is not cached (use --reuse-remote-apk)");
            continue;
        }
        let result = (|| -> Result<()> {
            apksigner_rs::verify_apk_signature(&remote)
                .map_err(|error| anyhow::anyhow!("verification of signed APK failed: {error}"))?;
            if !same_apk_payload(&remote, unsigned)? {
                bail!("APK contents differ from unsigned APK");
            }
            Ok(())
        })();
        match result {
            Ok(()) => {
                verified += 1;
                let signature_copied = Path::new("tmp").join(format!("sigcp_{name}"));
                transplant_apk_signatures(&remote, unsigned, &signature_copied)?;
                apksigner_rs::verify_apk_signature(&signature_copied).map_err(|error| {
                    anyhow::anyhow!(
                        "verification of APK with transplanted signature failed: {error}"
                    )
                })?;
                if args.output_json {
                    write_verify_report(&name, &remote, unsigned)?;
                }
                if args.clean_up_verified {
                    let _ = std::fs::remove_file(&remote);
                    let _ = std::fs::remove_file(&signature_copied);
                    let _ = std::fs::remove_file(unsigned);
                }
                println!("{name}: successfully verified");
            }
            Err(error) => {
                not_verified += 1;
                eprintln!("{name}: NOT verified - {error:#}");
            }
        }
    }
    if not_verified > 0 {
        bail!("{not_verified} APK(s) NOT verified");
    }
    println!("{verified} successfully verified");
    Ok(())
}

fn transplant_apk_signatures(signed: &Path, unsigned: &Path, output: &Path) -> Result<()> {
    let signed_bytes = std::fs::read(signed)?;
    let mut unsigned_bytes = std::fs::read(unsigned)?;
    if !apk_has_v1_signature(&unsigned_bytes) {
        unsigned_bytes = add_v1_signatures(&signed_bytes, &unsigned_bytes)?;
    }
    if let Some(block) = apk_signing_block(&signed_bytes) {
        if apk_signing_block(&unsigned_bytes).is_some() {
            bail!("unsigned APK already contains an APK Signing Block");
        }
        unsigned_bytes = insert_signing_block(&unsigned_bytes, &block)?;
    }
    std::fs::write(output, unsigned_bytes)?;
    Ok(())
}

fn apk_has_v1_signature(bytes: &[u8]) -> bool {
    let Ok(mut archive) = zip::ZipArchive::new(std::io::Cursor::new(bytes)) else {
        return false;
    };
    for index in 0..archive.len() {
        let Ok(entry) = archive.by_index(index) else {
            return false;
        };
        let Ok(name) = entry.name() else {
            return false;
        };
        let upper = name.to_ascii_uppercase();
        if upper.starts_with("META-INF/")
            && (upper.ends_with(".SF")
                || upper.ends_with(".RSA")
                || upper.ends_with(".DSA")
                || upper.ends_with(".EC"))
        {
            return true;
        }
    }
    false
}

fn is_signature_entry(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper == "META-INF/MANIFEST.MF"
        || (upper.starts_with("META-INF/")
            && (upper.ends_with(".SF")
                || upper.ends_with(".RSA")
                || upper.ends_with(".DSA")
                || upper.ends_with(".EC")))
}

struct CentralEntry {
    raw: Vec<u8>,
    name: String,
    offset: usize,
    compressed_size: usize,
    flags: u16,
}

fn central_entries(bytes: &[u8]) -> Result<(Vec<CentralEntry>, usize, usize, usize)> {
    let eocd = find_eocd_bytes(bytes).context("APK has no EOCD")?;
    let cd_offset = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    let cd_size = u32::from_le_bytes(bytes[eocd + 12..eocd + 16].try_into().unwrap()) as usize;
    if cd_offset > bytes.len() || cd_offset + cd_size > bytes.len() {
        bail!("invalid central directory");
    }
    let mut entries = Vec::new();
    let mut position = cd_offset;
    while position < cd_offset + cd_size {
        let header = bytes
            .get(position..position + 46)
            .context("truncated central directory")?;
        if &header[..4] != b"PK\x01\x02" {
            bail!("invalid central directory entry");
        }
        let flags = u16::from_le_bytes(header[8..10].try_into().unwrap());
        let compressed_size = u32::from_le_bytes(header[20..24].try_into().unwrap()) as usize;
        let name_len = u16::from_le_bytes(header[28..30].try_into().unwrap()) as usize;
        let extra_len = u16::from_le_bytes(header[30..32].try_into().unwrap()) as usize;
        let comment_len = u16::from_le_bytes(header[32..34].try_into().unwrap()) as usize;
        let offset = u32::from_le_bytes(header[42..46].try_into().unwrap()) as usize;
        let length = 46 + name_len + extra_len + comment_len;
        let raw = bytes
            .get(position..position + length)
            .context("truncated central directory entry")?
            .to_vec();
        let name = String::from_utf8_lossy(
            bytes
                .get(position + 46..position + 46 + name_len)
                .context("truncated entry name")?,
        )
        .into_owned();
        entries.push(CentralEntry {
            raw,
            name,
            offset,
            compressed_size,
            flags,
        });
        position += length;
    }
    Ok((entries, cd_offset, cd_size, eocd))
}

fn local_entry_len(bytes: &[u8], entry: &CentralEntry) -> Result<usize> {
    let header = bytes
        .get(entry.offset..entry.offset + 30)
        .context("truncated local file header")?;
    if &header[..4] != b"PK\x03\x04" {
        bail!("invalid local file header for {}", entry.name);
    }
    let name_len = u16::from_le_bytes(header[26..28].try_into().unwrap()) as usize;
    let extra_len = u16::from_le_bytes(header[28..30].try_into().unwrap()) as usize;
    Ok(30 + name_len + extra_len + entry.compressed_size)
}

/// Appends the v1 signature entries of `signed` to `unsigned` without
/// recompressing or rewriting any entry, like apksigcopier's ``do_copy``.
fn add_v1_signatures(signed: &[u8], unsigned: &[u8]) -> Result<Vec<u8>> {
    let (signed_entries, signed_cd, _, _) = central_entries(signed)?;
    let (unsigned_entries, unsigned_cd, _, unsigned_eocd) = central_entries(unsigned)?;
    if unsigned_entries
        .iter()
        .any(|entry| is_signature_entry(&entry.name))
    {
        bail!("unsigned APK already contains v1 signature entries");
    }
    let signatures: Vec<&CentralEntry> = signed_entries
        .iter()
        .filter(|entry| is_signature_entry(&entry.name))
        .collect();
    let Some(first) = signatures.first() else {
        return Ok(unsigned.to_vec());
    };
    let start = first.offset;
    let mut expected = start;
    for entry in &signatures {
        if entry.offset != expected {
            bail!("v1 signature entries are not contiguous");
        }
        if entry.flags & 0x08 != 0 {
            bail!("v1 signature entries use data descriptors");
        }
        expected = entry.offset + local_entry_len(signed, entry)?;
    }
    let signed_payload_end = apk_signing_block_start(signed).unwrap_or(signed_cd);
    if expected > signed_payload_end {
        bail!("v1 signature entries overlap the signing block");
    }
    if signed
        .get(expected..signed_payload_end)
        .is_none_or(|padding| padding.iter().any(|byte| *byte != 0))
    {
        bail!("v1 signature entries are not the last entries of the signed APK");
    }
    if signed_entries
        .iter()
        .any(|entry| !is_signature_entry(&entry.name) && entry.offset >= start)
    {
        bail!("signed APK has payload entries after its v1 signature");
    }
    if unsigned_entries.len() + signatures.len() > usize::from(u16::MAX) {
        bail!("too many ZIP entries");
    }
    let mut output = unsigned[..unsigned_cd].to_vec();
    output.extend_from_slice(&signed[start..signed_payload_end]);
    let mut directory = Vec::new();
    for entry in &unsigned_entries {
        directory.extend_from_slice(&entry.raw);
    }
    for entry in &signatures {
        let mut raw = entry.raw.clone();
        let offset = unsigned_cd + (entry.offset - start);
        raw[42..46].copy_from_slice(&u32::try_from(offset)?.to_le_bytes());
        directory.extend_from_slice(&raw);
    }
    let cd_offset = output.len();
    output.extend_from_slice(&directory);
    let mut eocd = unsigned[unsigned_eocd..].to_vec();
    let count = u16::try_from(unsigned_entries.len() + signatures.len())?;
    eocd[8..10].copy_from_slice(&count.to_le_bytes());
    eocd[10..12].copy_from_slice(&count.to_le_bytes());
    eocd[12..16].copy_from_slice(&u32::try_from(directory.len())?.to_le_bytes());
    eocd[16..20].copy_from_slice(&u32::try_from(cd_offset)?.to_le_bytes());
    output.extend_from_slice(&eocd);
    Ok(output)
}

fn apk_signing_block_start(bytes: &[u8]) -> Option<usize> {
    let eocd = find_eocd_bytes(bytes)?;
    let cd_offset = u32::from_le_bytes(bytes.get(eocd + 16..eocd + 20)?.try_into().ok()?) as usize;
    if cd_offset < 32 || bytes.get(cd_offset - 16..cd_offset)? != b"APK Sig Block 42" {
        return None;
    }
    let block_size =
        u64::from_le_bytes(bytes.get(cd_offset - 24..cd_offset - 16)?.try_into().ok()?) as usize;
    if block_size < 24 || block_size > cd_offset - 8 {
        return None;
    }
    Some(cd_offset - block_size - 8)
}

fn apk_signing_block(bytes: &[u8]) -> Option<Vec<u8>> {
    let start = apk_signing_block_start(bytes)?;
    let eocd = find_eocd_bytes(bytes)?;
    let cd_offset = u32::from_le_bytes(bytes.get(eocd + 16..eocd + 20)?.try_into().ok()?) as usize;
    bytes.get(start..cd_offset).map(<[u8]>::to_vec)
}

fn insert_signing_block(bytes: &[u8], block: &[u8]) -> Result<Vec<u8>> {
    let eocd = find_eocd_bytes(bytes).context("APK has no EOCD")?;
    let cd_offset = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    if cd_offset > bytes.len() {
        bail!("invalid central directory offset");
    }
    let mut output = Vec::with_capacity(bytes.len() + block.len());
    output.extend_from_slice(&bytes[..cd_offset]);
    output.extend_from_slice(block);
    output.extend_from_slice(&bytes[cd_offset..]);
    let new_eocd = eocd + block.len();
    let new_cd = u32::try_from(cd_offset + block.len()).context("APK too large")?;
    output[new_eocd + 16..new_eocd + 20].copy_from_slice(&new_cd.to_le_bytes());
    Ok(output)
}

fn find_eocd_bytes(bytes: &[u8]) -> Option<usize> {
    let start = bytes.len().saturating_sub(65_557);
    (start..bytes.len().saturating_sub(3))
        .rev()
        .find(|offset| bytes.get(*offset..*offset + 4) == Some(b"PK\x05\x06"))
}

fn same_apk_payload(signed: &Path, unsigned: &Path) -> Result<bool> {
    fn entries(path: &Path) -> Result<BTreeMap<String, (u32, u64)>> {
        let file =
            std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let mut archive =
            zip::ZipArchive::new(file).with_context(|| format!("reading {}", path.display()))?;
        let mut map = BTreeMap::new();
        for index in 0..archive.len() {
            let entry = archive.by_index(index)?;
            let name = entry.name()?.into_owned();
            let upper = name.to_ascii_uppercase();
            let signature = upper == "META-INF/MANIFEST.MF"
                || (upper.starts_with("META-INF/")
                    && (upper.ends_with(".SF")
                        || upper.ends_with(".RSA")
                        || upper.ends_with(".DSA")
                        || upper.ends_with(".EC")));
            if signature {
                continue;
            }
            map.insert(name, (entry.crc32(), entry.size()));
        }
        Ok(map)
    }
    Ok(entries(signed)? == entries(unsigned)?)
}

fn write_verify_report(name: &str, remote: &Path, unsigned: &Path) -> Result<()> {
    let info = fdroidserver_apk::manifest::parse_apk(remote)?;
    let timestamp = std::fs::metadata(unsigned)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|modified| modified.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs())
        .unwrap_or_default();
    let entry = |path: &Path| {
        serde_json::json!({
            "file": path.display().to_string(),
            "sha256": sha256_hex(&std::fs::read(path).unwrap_or_default()),
            "timestamp": timestamp,
            "packageName": info.package_name,
            "versionCode": info.version_code,
            "versionName": info.version_name,
        })
    };
    let report = serde_json::json!({
        "url": format!("https://f-droid.org/repo/{name}"),
        "local": entry(unsigned),
        "remote": entry(remote),
        "verified": true,
    });
    let mut reports = serde_json::Map::new();
    reports.insert(timestamp.to_string(), report.clone());
    std::fs::write(
        unsigned.with_file_name(format!("{name}.json")),
        serde_json::to_vec(&serde_json::Value::Object(reports))?,
    )?;
    let appid = name
        .rsplit_once('_')
        .map(|(appid, _)| appid)
        .unwrap_or(name);
    std::fs::write(
        format!("unsigned/{appid}.json"),
        serde_json::to_vec(&serde_json::json!({
            "apkReports": [format!("unsigned/{name}.json")],
            "lastRunVerified": true,
        }))?,
    )?;
    std::fs::write(
        "unsigned/verified.json",
        serde_json::to_vec(&serde_json::json!({"packages": {info.package_name: [report]}}))?,
    )?;
    Ok(())
}

fn collect_files(
    value: &serde_json::Value,
    files: &mut BTreeMap<String, (String, i64)>,
) -> Result<()> {
    match value {
        serde_json::Value::Object(map) => {
            if let (Some(name), Some(sha256), Some(size)) = (
                map.get("name").and_then(serde_json::Value::as_str),
                map.get("sha256").and_then(serde_json::Value::as_str),
                map.get("size").and_then(serde_json::Value::as_i64),
            ) && name.starts_with('/')
                && sha256.len() == 64
            {
                files.insert(name.to_owned(), (sha256.to_owned(), size));
            }
            for child in map.values() {
                collect_files(child, files)?;
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_files(item, files)?;
            }
        }
        _ => {}
    }
    Ok(())
}
