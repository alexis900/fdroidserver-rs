//! Sign `unsigned/` APKs and publish the signer index.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use super::{
    ApkSigningIdentity, Config, IdentityOptions, PublishArgs, load_apk_identity, read_config,
};

pub(crate) fn publish(args: PublishArgs) -> Result<()> {
    let config = read_config();
    std::fs::create_dir_all(&args.repo)?;
    let hsm_configured = args.hsm_module.is_some()
        && args.hsm_token.is_some()
        && args.hsm_pin.is_some()
        && args.hsm_key.is_some()
        && args.hsm_cert.is_some();
    let fixed_identity =
        if args.key.is_some() || args.cert.is_some() || (hsm_configured && args.keystore.is_none())
        {
            Some(load_apk_identity(IdentityOptions {
                alias: &args.key_alias,
                key: args.key.as_deref(),
                cert: args.cert.as_deref(),
                keystore: None,
                storepass: None,
                hsm_module: args.hsm_module.as_deref(),
                hsm_token: args.hsm_token.as_deref(),
                hsm_pin: args.hsm_pin.as_deref(),
                hsm_key: args.hsm_key.as_deref(),
                hsm_cert: args.hsm_cert.as_deref(),
            })?)
        } else {
            None
        };
    let storepass = if fixed_identity.is_none() {
        Some(
            args.storepass
                .clone()
                .or_else(|| std::env::var("FDROIDSERVER_REPO_STOREPASS").ok())
                .context("--storepass or FDROIDSERVER_REPO_STOREPASS is required")?,
        )
    } else {
        None
    };
    let keystore_path = if fixed_identity.is_none() {
        Some(
            args.keystore
                .clone()
                .or_else(|| std::env::var_os("FDROIDSERVER_REPO_KEYSTORE").map(PathBuf::from))
                .context("--keystore or FDROIDSERVER_REPO_KEYSTORE is required")?,
        )
    } else {
        None
    };
    let mut keystore_bytes = if let Some(keystore) = &keystore_path {
        std::fs::read(keystore).with_context(|| format!("reading {}", keystore.display()))?
    } else {
        Vec::new()
    };

    let (filter_app, filter_code) = match &args.appid {
        Some(value) => match value.split_once(':') {
            Some((app, code)) => (
                Some(app.to_owned()),
                Some(code.parse::<i64>().context("parsing APPID:VERCODE")?),
            ),
            None => (Some(value.clone()), None),
        },
        None => (None, None),
    };

    let mut apks = Vec::new();
    if args.unsigned.is_dir() {
        for entry in std::fs::read_dir(&args.unsigned)
            .with_context(|| format!("reading {}", args.unsigned.display()))?
        {
            let path = entry?.path();
            if path.extension().is_some_and(|extension| extension == "apk") {
                apks.push(path);
            }
        }
    } else {
        bail!("{} does not exist", args.unsigned.display());
    }
    apks.sort();
    if apks.is_empty() {
        println!("no APKs in {}", args.unsigned.display());
        return Ok(());
    }

    let mut failures = Vec::new();
    let mut published: BTreeMap<String, String> = BTreeMap::new();
    for path in apks {
        let info = match fdroidserver_apk::manifest::parse_apk(&path) {
            Ok(info) => info,
            Err(error) => {
                eprintln!("{}: invalid APK: {error}", path.display());
                failures.push(path);
                continue;
            }
        };
        if let Some(app) = &filter_app
            && &info.package_name != app
        {
            continue;
        }
        if let Some(code) = filter_code
            && info.version_code != code
        {
            continue;
        }
        let metadata_path = args.metadata.join(format!("{}.yml", info.package_name));
        if !metadata_path.is_file() {
            eprintln!(
                "{}: unexpected package {}: {} is missing",
                path.display(),
                info.package_name,
                metadata_path.display()
            );
            failures.push(path);
            continue;
        }
        let file_name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        if args.repo.join(&file_name).exists() {
            eprintln!(
                "{}: {file_name} already exists in {}",
                path.display(),
                args.repo.display()
            );
            failures.push(path);
            continue;
        }
        let alias = publish_key_alias(&info.package_name, &config);
        let loaded_identity;
        let identity = if let Some(identity) = &fixed_identity {
            identity
        } else {
            let storepass = storepass.as_deref().unwrap_or_default();
            let mut loaded =
                apksigner_rs::pkcs12::load_pkcs12_entry(&keystore_bytes, storepass, &alias)
                    .or_else(|error| {
                        if alias != args.key_alias {
                            apksigner_rs::pkcs12::load_pkcs12_entry(
                                &keystore_bytes,
                                storepass,
                                &args.key_alias,
                            )
                        } else {
                            Err(error)
                        }
                    });
            if loaded.is_err() {
                let keydname = config
                    .keydname
                    .clone()
                    .unwrap_or_else(|| "CN=F-Droid".to_owned());
                let generated = apksigner_rs::pkcs12::generate_rsa_entry(&alias, &keydname, 2048)?;
                let mut entries =
                    apksigner_rs::pkcs12::load_pkcs12_entries(&keystore_bytes, storepass)?;
                entries.push(generated);
                keystore_bytes = apksigner_rs::pkcs12::create_pkcs12(&entries, storepass)?;
                if let Some(keystore) = &keystore_path {
                    std::fs::write(keystore, &keystore_bytes)
                        .with_context(|| format!("writing {}", keystore.display()))?;
                }
                loaded =
                    apksigner_rs::pkcs12::load_pkcs12_entry(&keystore_bytes, storepass, &alias);
            }
            match loaded {
                Ok(identity) => {
                    loaded_identity = ApkSigningIdentity::Pem {
                        key_pem: identity.key_pem(),
                        cert_pem: identity.cert_pem(),
                        fingerprint: apksigner_rs::pkcs12::sha256_hex(&identity.cert_der),
                    };
                    &loaded_identity
                }
                Err(error) => {
                    eprintln!(
                        "{}: key alias {alias} is not available ({error}); key generation is not implemented",
                        path.display()
                    );
                    failures.push(path);
                    continue;
                }
            }
        };
        match publish_one(&args, &path, &info, identity, &alias) {
            Ok(target) => {
                println!(
                    "published {} {} ({}) -> {}",
                    info.package_name,
                    info.version_name,
                    info.version_code,
                    target.display()
                );
                published.insert(info.package_name.clone(), identity.fingerprint().to_owned());
            }
            Err(error) => {
                eprintln!("{}: {error:#}", path.display());
                failures.push(path);
            }
        }
    }

    if !published.is_empty() {
        let repo_alias = config
            .repo_key_alias
            .clone()
            .unwrap_or_else(|| args.key_alias.clone());
        if let Some(identity) = &fixed_identity {
            if let ApkSigningIdentity::Pem {
                key_pem, cert_pem, ..
            } = identity
            {
                write_signer_index(&args.repo, &published, key_pem, cert_pem, &repo_alias)?;
            } else {
                write_signer_index_json(&args.repo, &published)?;
            }
        } else {
            let storepass = storepass.as_deref().unwrap_or_default();
            let repo_identity =
                apksigner_rs::pkcs12::load_pkcs12_entry(&keystore_bytes, storepass, &repo_alias)
                    .map_err(|error| anyhow::anyhow!(error.to_string()))?;
            write_signer_index(
                &args.repo,
                &published,
                &repo_identity.key_pem(),
                &repo_identity.cert_pem(),
                &repo_alias,
            )?;
        }
    }
    if !failures.is_empty() {
        eprintln!("{} APK(s) failed to publish", failures.len());
        if args.error_on_failed {
            bail!("{} APK(s) failed to publish", failures.len());
        }
    }
    Ok(())
}

fn publish_one(
    args: &PublishArgs,
    path: &Path,
    info: &fdroidserver_apk::manifest::ManifestInfo,
    identity: &ApkSigningIdentity,
    alias: &str,
) -> Result<PathBuf> {
    let metadata_path = args.metadata.join(format!("{}.yml", info.package_name));
    if !metadata_path.is_file() {
        bail!(
            "unexpected package {}: {} is missing",
            info.package_name,
            metadata_path.display()
        );
    }
    let name = path
        .file_name()
        .context("unsigned APK has no file name")?
        .to_string_lossy()
        .into_owned();
    let expected = format!("{}_{}.apk", info.package_name, info.version_code);
    if name != expected {
        bail!("invalid name for published file: {name} (expected {expected})");
    }
    let target = args.repo.join(&name);
    if target.exists() {
        bail!("{} already exists in {}", name, args.repo.display());
    }
    let temporary = args.repo.join(format!(".{name}.tmp"));
    identity
        .sign(path, &temporary, alias, args.min_sdk)
        .with_context(|| format!("signing {}", path.display()))?;
    let verified = apksigner_rs::verify_apk_signature(&temporary);
    let verified = match verified {
        Ok(signature) => signature,
        Err(error) => {
            let _ = std::fs::remove_file(&temporary);
            bail!("signed APK failed verification: {error}");
        }
    };
    if verified.signer_sha256 != identity.fingerprint() {
        let _ = std::fs::remove_file(&temporary);
        bail!(
            "signed APK signer {} does not match key {}",
            verified.signer_sha256,
            identity.fingerprint()
        );
    }
    std::fs::rename(&temporary, &target)
        .with_context(|| format!("moving signed APK to {}", target.display()))?;
    if let ApkSigningIdentity::Pem {
        key_pem, cert_pem, ..
    } = identity
    {
        let idsig = PathBuf::from(format!("{}.idsig", target.display()));
        apksigner_rs::v4::sign_apk_v4(&target, &idsig, key_pem, cert_pem)
            .with_context(|| format!("writing {}", idsig.display()))?;
    }
    let stem = name.trim_end_matches(".apk");
    let tarball = args.unsigned.join(format!("{stem}_src.tar.gz"));
    if tarball.is_file() {
        std::fs::copy(&tarball, args.repo.join(format!("{stem}_src.tar.gz")))?;
    }
    Ok(target)
}

fn publish_key_alias(appid: &str, config: &Config) -> String {
    fn digest(value: &str) -> String {
        use md5::{Digest, Md5};
        let hex = format!("{:x}", Md5::digest(value.as_bytes()));
        hex[..8].to_owned()
    }
    match config.keyaliases.get(appid) {
        Some(alias) if alias.starts_with('@') => digest(&alias[1..]),
        Some(alias) => alias.clone(),
        None => digest(appid),
    }
}

fn signer_index_json(published: &BTreeMap<String, String>) -> String {
    format!(
        "{{{}}}",
        published
            .iter()
            .map(|(appid, fingerprint)| format!(
                "{}: {{\"signer\": {}}}",
                serde_json::to_string(appid).unwrap_or_else(|_| format!("\"{appid}\"")),
                serde_json::to_string(fingerprint).unwrap_or_else(|_| format!("\"{fingerprint}\""))
            ))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn write_signer_index_json(repo: &Path, published: &BTreeMap<String, String>) -> Result<()> {
    std::fs::write(repo.join("signer-index.json"), signer_index_json(published))?;
    Ok(())
}

fn write_signer_index(
    repo: &Path,
    published: &BTreeMap<String, String>,
    key_pem: &str,
    cert_pem: &str,
    alias: &str,
) -> Result<()> {
    use std::io::Write as _;
    let json = signer_index_json(published);
    std::fs::write(repo.join("signer-index.json"), &json)?;
    let jar_path = repo.join("signer-index.jar");
    let file = std::fs::File::create(&jar_path)
        .with_context(|| format!("creating {}", jar_path.display()))?;
    let mut jar = zip::ZipWriter::new(file);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    jar.start_file("signer-index.json", options)?;
    jar.write_all(json.as_bytes())?;
    jar.finish()?;
    apksigner_rs::jar::sign_jar_v1_jarsigner(
        "signer-index.json",
        json.as_bytes(),
        key_pem,
        cert_pem,
        alias,
        &jar_path,
    )
    .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    Ok(())
}
