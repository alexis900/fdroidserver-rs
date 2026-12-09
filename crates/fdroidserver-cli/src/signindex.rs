//! Sign `index.jar`, `index-v1.jar` and `entry.jar` with the repository key.

use anyhow::{Context, Result, bail};

use super::{SignIndexArgs, config_signing_identity, read_config};
use crate::util::sha256_hex;

pub(crate) fn signindex(args: SignIndexArgs) -> Result<()> {
    let entry_bytes = match std::fs::read(args.repo.join("entry.json")) {
        Ok(bytes) => {
            let entry: fdroidserver_index::Entry =
                serde_json::from_slice(&bytes).context("parsing entry.json")?;
            let index =
                std::fs::read(args.repo.join("index-v2.json")).context("reading index-v2.json")?;
            if entry.index.sha256 != sha256_hex(&index) {
                bail!("entry.json does not match index-v2.json");
            }
            Some(bytes)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).context("reading entry.json"),
    };
    let jar = args.repo.join("entry.jar");
    let key_alias = read_config()
        .repo_key_alias
        .unwrap_or_else(|| args.key_alias.clone());
    let use_hsm = args.key.is_none() && args.cert.is_none() && args.keystore.is_none();
    if use_hsm
        && let (Some(module), Some(token), Some(pin), Some(key_label), Some(cert)) = (
            &args.hsm_module,
            &args.hsm_token,
            &args.hsm_pin,
            &args.hsm_key,
            &args.hsm_cert,
        )
    {
        let cert_pem =
            std::fs::read_to_string(cert).with_context(|| format!("reading {}", cert.display()))?;
        let signer = apksigner_rs::hsm::HsmSigner::open(
            module.to_str().unwrap_or_default(),
            token,
            pin,
            key_label,
            &cert_pem,
        )
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        if let Some(entry_bytes) = &entry_bytes {
            apksigner_rs::jar::sign_jar_v1_with_key(
                "entry.json",
                entry_bytes,
                &signer,
                &key_alias,
                &jar,
            )
            .context("signing entry.jar with HSM")?;
        }
        let fingerprint = apksigner_rs::pkcs12::certificate_sha256(&cert_pem)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        std::fs::write(
            args.repo.join("fingerprint.txt"),
            format!("{fingerprint}\n"),
        )?;
        println!("signed fingerprint={fingerprint}");
        return Ok(());
    }
    let (key_pem, cert_pem, fingerprint) = if let (Some(key), Some(cert)) = (&args.key, &args.cert)
    {
        let key_pem =
            std::fs::read_to_string(key).with_context(|| format!("reading {}", key.display()))?;
        let cert_pem =
            std::fs::read_to_string(cert).with_context(|| format!("reading {}", cert.display()))?;
        let fingerprint = apksigner_rs::pkcs12::certificate_sha256(&cert_pem)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        (key_pem, cert_pem, fingerprint)
    } else if args.keystore.is_none()
        && let Some((key, cert)) = config_signing_identity()
    {
        let key_pem =
            std::fs::read_to_string(&key).with_context(|| format!("reading {}", key.display()))?;
        let cert_pem = std::fs::read_to_string(&cert)
            .with_context(|| format!("reading {}", cert.display()))?;
        let fingerprint = apksigner_rs::pkcs12::certificate_sha256(&cert_pem)
            .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        (key_pem, cert_pem, fingerprint)
    } else {
        let keystore = args
            .keystore
            .context("--keystore or --key/--cert is required")?;
        let storepass = args.storepass.context("--storepass is required")?;
        let identity = apksigner_rs::pkcs12::load_pkcs12_entry(
            &std::fs::read(&keystore).with_context(|| format!("reading {}", keystore.display()))?,
            &storepass,
            &key_alias,
        )
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
        (
            identity.key_pem(),
            identity.cert_pem(),
            apksigner_rs::pkcs12::sha256_hex(&identity.cert_der),
        )
    };
    if let Some(entry_bytes) = &entry_bytes {
        apksigner_rs::jar::sign_jar_v1(
            "entry.json",
            entry_bytes,
            &key_pem,
            &cert_pem,
            &key_alias,
            &jar,
        )
        .context("signing entry.jar in Rust")?;
    }

    let v1_path = args.repo.join("index-v1.json");
    if let Ok(v1_bytes) = std::fs::read(&v1_path) {
        apksigner_rs::jar::sign_jar_v1(
            "index-v1.json",
            &v1_bytes,
            &key_pem,
            &cert_pem,
            &key_alias,
            &args.repo.join("index-v1.jar"),
        )
        .context("signing index-v1.jar in Rust")?;
        println!("signed {}", args.repo.join("index-v1.jar").display());
    }

    let unsigned_jar = args.repo.join("index_unsigned.jar");
    if let Ok(bytes) = std::fs::read(&unsigned_jar) {
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes))
            .context("reading index_unsigned.jar")?;
        let mut entries = Vec::new();
        for index in 0..archive.len() {
            let mut entry = archive.by_index(index)?;
            let name = entry.name()?.into_owned();
            if name.starts_with("META-INF/") {
                continue;
            }
            let mut content = Vec::new();
            std::io::Read::read_to_end(&mut entry, &mut content)?;
            entries.push((name, content));
        }
        apksigner_rs::jar::sign_entries_v1(
            &entries,
            &key_pem,
            &cert_pem,
            &key_alias,
            &args.repo.join("index.jar"),
        )
        .context("signing index.jar in Rust")?;
        std::fs::remove_file(&unsigned_jar)?;
        println!("signed {}", args.repo.join("index.jar").display());
    }

    std::fs::write(
        args.repo.join("fingerprint.txt"),
        format!("{fingerprint}\n"),
    )?;
    if entry_bytes.is_some() {
        println!("signed {} fingerprint={fingerprint}", jar.display());
    } else {
        println!("signed index jars fingerprint={fingerprint}");
    }
    Ok(())
}
