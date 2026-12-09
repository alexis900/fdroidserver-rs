//! Extract signer fingerprints and signature schemes from APKs.

use anyhow::{Result, bail};
use serde::Serialize;

use super::{SignaturesArgs, apk_files};

#[derive(Debug, Serialize)]
struct ApkSignature {
    package: String,
    #[serde(rename = "versionCode")]
    version_code: i64,
    #[serde(rename = "versionName")]
    version_name: String,
    #[serde(rename = "signerSha256")]
    signer_sha256: String,
    schemes: Vec<String>,
    #[serde(rename = "multipleSigners")]
    multiple_signers: bool,
    #[serde(skip)]
    signer_certificate: Vec<u8>,
}

pub(crate) fn signatures(args: SignaturesArgs) -> Result<()> {
    let mut apks = args.apks.clone();
    if apks.is_empty() {
        apks = apk_files(&args.repo)?;
    }
    if apks.is_empty() {
        bail!("no APK supplied and none found in {}", args.repo.display());
    }
    if let Some(directory) = &args.write {
        std::fs::create_dir_all(directory)?;
    }
    if let Some(directory) = &args.certificates {
        std::fs::create_dir_all(directory)?;
    }
    let mut signatures = Vec::new();
    let mut failures = Vec::new();
    for path in apks {
        let result = (|| -> Result<ApkSignature> {
            let info = fdroidserver_apk::manifest::parse_apk(&path)
                .map_err(|error| anyhow::anyhow!("{error}"))?;
            let signature = apksigner_rs::verify_apk_signature(&path)
                .map_err(|error| anyhow::anyhow!("{error}"))?;
            Ok(ApkSignature {
                package: info.package_name,
                version_code: info.version_code,
                version_name: info.version_name,
                signer_sha256: signature.signer_sha256,
                schemes: signature.schemes,
                multiple_signers: signature.has_multiple_signers,
                signer_certificate: signature.signer_certificate,
            })
        })();
        match result {
            Ok(signature) => {
                if let Some(directory) = &args.write {
                    std::fs::write(
                        directory.join(format!(
                            "{}_{}.json",
                            signature.package, signature.version_code
                        )),
                        serde_json::to_vec_pretty(&signature)?,
                    )?;
                }
                if let Some(directory) = &args.certificates {
                    let certificate_dir =
                        directory.join(format!("{}_{}", signature.package, signature.version_code));
                    std::fs::create_dir_all(&certificate_dir)?;
                    let certificate = certificate_dir.join("signer-certificate.der");
                    std::fs::write(&certificate, &signature.signer_certificate)?;
                    if !args.json {
                        println!("certificate: {}", certificate.display());
                    }
                }
                if !args.json {
                    println!(
                        "{} {} ({}) sha256={} schemes={}{}",
                        signature.package,
                        signature.version_name,
                        signature.version_code,
                        signature.signer_sha256,
                        if signature.schemes.is_empty() {
                            "none".to_owned()
                        } else {
                            signature.schemes.join(",")
                        },
                        if signature.multiple_signers {
                            " multiple-signers"
                        } else {
                            ""
                        }
                    );
                }
                signatures.push(signature);
            }
            Err(error) => {
                eprintln!("{}: {error:#}", path.display());
                failures.push(path);
            }
        }
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&signatures)?);
    }
    if !failures.is_empty() {
        bail!("{} APK(s) without a verifiable signature", failures.len());
    }
    Ok(())
}
