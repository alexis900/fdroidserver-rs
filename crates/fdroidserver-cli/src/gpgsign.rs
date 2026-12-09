//! Detached PGP signatures for repository artifacts.

use anyhow::{Context, Result, bail};

use super::{GpgsignArgs, NO_GPG_SIGNED_FILES, read_config};

pub(crate) fn gpgsign(args: GpgsignArgs) -> Result<()> {
    if !args.repo.is_dir() {
        bail!(
            "repository directory {} does not exist",
            args.repo.display()
        );
    }
    let config = read_config();
    let gpghome = args.gpghome.or(config.gpghome);
    let gpgkey = args.gpgkey.or(config.gpgkey);
    let mut signed = 0usize;
    let mut skipped = 0usize;
    let mut failures = 0usize;
    let mut files: Vec<String> = std::fs::read_dir(&args.repo)?
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| !name.starts_with('.') && name.contains('.'))
        .filter(|name| {
            !(name.ends_with(".asc")
                || name.ends_with(".sig")
                || name.ends_with(".idsig")
                || name.ends_with(".log.gz"))
        })
        .filter(|name| !NO_GPG_SIGNED_FILES.contains(&name.as_str()))
        .filter(|name| name != "index_unsigned.jar")
        .collect();
    files.sort();
    for name in &files {
        let file = args.repo.join(name);
        let signature = args.repo.join(format!("{name}.asc"));
        if signature.exists() && !args.force {
            skipped += 1;
            continue;
        }
        let temporary = args.repo.join(format!(".{name}.asc.part"));
        let _ = std::fs::remove_file(&temporary);
        let mut command = std::process::Command::new(&args.gpg);
        command
            .args(["--batch", "--yes", "--armor", "--detach-sign", "--output"])
            .arg(&temporary);
        if let Some(home) = &gpghome {
            command.arg("--homedir").arg(home);
        }
        if let Some(key) = &gpgkey {
            command.arg("--local-user").arg(key);
        }
        command.arg(&file);
        let status = command
            .status()
            .with_context(|| format!("running {}", args.gpg.display()));
        match status {
            Ok(status) if status.success() && temporary.is_file() => {
                std::fs::rename(&temporary, &signature)
                    .with_context(|| format!("moving {} into place", signature.display()))?;
                println!("signed {name} -> {}", signature.display());
                signed += 1;
            }
            Ok(status) => {
                let _ = std::fs::remove_file(&temporary);
                eprintln!("{name}: gpg failed with {status}");
                failures += 1;
            }
            Err(error) => {
                let _ = std::fs::remove_file(&temporary);
                eprintln!("{name}: {error:#}");
                failures += 1;
            }
        }
    }
    if failures > 0 {
        bail!("gpgsign failed for {failures} file(s)");
    }
    println!("gpgsign: signed {signed}, skipped {skipped} existing signature(s)");
    Ok(())
}
