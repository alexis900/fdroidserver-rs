use std::collections::BTreeMap;
use std::io::Read;
use std::net::TcpListener;
use std::path::Path;

use fdroidserver_build::BuildSandbox;

fn python() -> Option<String> {
    for entry in std::env::split_paths(&std::env::var_os("PATH")?) {
        let candidate = entry.join("python3");
        if candidate.is_file() {
            return Some(candidate.display().to_string());
        }
    }
    None
}

#[test]
fn runs_build_in_isolated_namespace() {
    let Some(python) = python() else {
        eprintln!("skipping: python3 is required for the network assertion");
        return;
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().take(4) {
            drop(stream);
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let source = dir.path().join("source");
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(home.join(".ssh/id_test"), b"secret").unwrap();
    std::fs::write(home.join(".fdroid-secret"), b"secret").unwrap();

    let mut sandbox = BuildSandbox::from_env();
    sandbox.allow_rw(&source);
    if !sandbox.is_enabled() {
        eprintln!("skipping: bubblewrap is not available");
        return;
    }

    let mut env = BTreeMap::new();
    env.insert(
        "PATH".to_owned(),
        std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned()),
    );
    env.insert("HOME".to_owned(), home.display().to_string());
    let script = format!(
        r#"
echo wrote > out.txt
test -f out.txt
test -z "${{CARGO_MANIFEST_DIR:-}}" || {{ echo env-leak > env-leak.txt; exit 12; }}
if [ -e "$HOME/.ssh" ]; then echo home-leak > home-leak.txt; exit 13; fi
if [ -e "$HOME/.fdroid-secret" ]; then echo home-leak > home-leak.txt; exit 13; fi
echo -n unavailable > /etc/fdroid-pwned 2>/dev/null && {{ echo root-writable > root.txt; exit 14; }}
{python} - <<'PY'
import socket, sys
s = socket.socket()
s.settimeout(2)
try:
    s.connect(("127.0.0.1", {port}))
except OSError:
    sys.exit(0)
sys.exit(15)
PY
"#
    );
    // `CARGO_MANIFEST_DIR` is set in this process but absent from `env`; the
    // sandbox clears the inherited environment instead of passing it through.
    let output = sandbox
        .run_script(&script, &source, &env)
        .expect("sandboxed build");
    assert!(
        output.status.success(),
        "status={:?}\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(source.join("out.txt"))
            .unwrap()
            .trim(),
        "wrote"
    );
    assert!(!source.join("env-leak.txt").exists(), "secret env leaked");
    assert!(
        !source.join("home-leak.txt").exists(),
        "home directory leaked"
    );
    assert!(
        !source.join("root.txt").exists(),
        "root filesystem was writable"
    );
    assert!(!Path::new("/etc/fdroid-pwned").exists());

    // The host listener is reachable from the supervisor, proving the failure
    // above came from the sandbox network namespace and not from a dead host.
    let mut probe = std::net::TcpStream::connect(("127.0.0.1", port)).expect("host listener");
    let mut buffer = [0u8; 1];
    let _ = probe.read(&mut buffer);

    let output = sandbox
        .run_script("exit 7", &source, &env)
        .expect("failing build");
    assert_eq!(output.status.code(), Some(7));
}
