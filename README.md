# fdroidserver-rs

Motor de repositorios F-Droid escrito en Rust. Genera `index-v2.json`,
`entry.json`, `entry.jar` firmado, diffs incrementales e `index-v1.json` desde un
conjunto de aplicaciones y APK ya verificados.

No es un clon completo de `fdroidserver`: es la parte de repositorio/publicación
extraída de NeoStore, con compatibilidad de formato y verificación semántica
contra `fdroidserver` para `index-v2` y `index-v1.json`.

## Crates

| Crate | Contenido |
|---|---|
| `fdroidserver-index` | Modelo F-Droid `index-v2`, `entry.json`, diffs RFC 7386 y conversión a `index-v1` |
| `fdroidserver-repo` | Materialización del repositorio, swap atómico, firma de `entry.jar` y verificación |
| `fdroidserver-signer` | Proceso firmador aislado por socket Unix |

## Uso como librería

```rust
use fdroidserver_repo::{SourceRepository, build_repository_spec, materialize};

let spec = build_repository_spec(&source)?;
materialize(spec, &blobs, Path::new("repo"), &signer)?;
```

`blobs` es un `BTreeMap<sha256, bytes>` con los APK, iconos y capturas. La
publicación se construye en un directorio temporal, se firma, se verifica y se
intercambia atómicamente con el repositorio vivo.

## Firmador aislado

El servidor no necesita el keystore: habla con `fdroidserver-signer` por un
socket Unix.

```sh
NEOSTORE_SIGNER_SOCKET=/run/neostore/signer.sock \
NEOSTORE_REPO_KEYSTORE=/ruta/repo-signing.p12 \
NEOSTORE_REPO_STOREPASS=... \
NEOSTORE_REPO_KEY_ALIAS=... \
NEOSTORE_APKSIGNER=/ruta/apksigner \
cargo run -p fdroidserver-signer
```

El firmador se niega a arrancar con `NEOSTORE_DATABASE_URL`, no abre puertos TCP
y crea el socket con permisos `0600`.

## Requisitos

- `apksigner` y `keytool` para firmar y verificar `entry.jar`.
- `aapt2`/`apksigner` no son necesarios para materializar si los APK ya vienen
  verificados.

## Tests

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
```

Los tests de firma real y de oráculo se omiten si no se configuran:

```sh
NEOSTORE_TEST_KEYSTORE=... \
NEOSTORE_TEST_STOREPASS=... \
NEOSTORE_TEST_KEY_ALIAS=... \
NEOSTORE_APKSIGNER=... NEOSTORE_KEYTOOL=... \
NEOSTORE_TEST_APK=... \
NEOSTORE_TEST_ORACLE_V1=/ruta/index-v1.json \
cargo test --workspace
```

## Estado y límites

- `index-v2`: completo (paquetes, versiones, assets, canales, diffs).
- `index-v1.json`: generado; falta `index-v1.jar` firmado y matriz con clientes
  anteriores a F-Droid 1.16.
- Firma: `entry.jar` con `apksigner` v1 y verificación con `keytool`.
- Snapshot: directorio inmutable + swap atómico y health check.
- No incluye `fdroid build`, metadatos YAML, `install`, `deploy`, mirrors ni la
  CLI completa de `fdroidserver`.

## Licencia

MIT.
