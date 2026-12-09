//! Sign an APK directly with a PEM key or a PKCS#11 token.

use anyhow::{Context, Result};

use super::SignApkArgs;

pub(crate) fn signapk(args: SignApkArgs) -> Result<()> {
    let use_hsm = args.key.is_none() && args.cert.is_none();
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
        apksigner_rs::sign::sign_apk_v2_v3_with_signer(
            &args.input,
            &args.output,
            &signer,
            signer.certificate_der(),
            args.min_sdk,
        )
        .context("signing APK with the HSM")?;
        println!(
            "signed {} -> {} with HSM ({})",
            args.input.display(),
            args.output.display(),
            if signer.is_ecdsa() {
                "ECDSA P-256"
            } else {
                "RSA"
            }
        );
        return Ok(());
    }
    let key = args.key.context("--key/--cert or --hsm-* is required")?;
    let cert = args.cert.context("--key/--cert or --hsm-* is required")?;
    apksigner_rs::sign::sign_apk_v1_v2_v3(
        &args.input,
        &args.output,
        &std::fs::read_to_string(&key).with_context(|| format!("reading {}", key.display()))?,
        &std::fs::read_to_string(&cert).with_context(|| format!("reading {}", cert.display()))?,
        &args.key_alias,
        args.min_sdk,
    )
    .context("signing APK in Rust")?;
    println!(
        "signed {} -> {}",
        args.input.display(),
        args.output.display()
    );
    Ok(())
}
