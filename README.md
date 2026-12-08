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
| `fdroidserver-apk` | Inspección y verificación de APK con `aapt2`/`apksigner` y sandbox |
| `fdroidserver-signer` | Proceso firmador aislado por socket Unix |
| `fdroidserver-cli` | CLI `fdroidserver update`: APKs + metadatos YAML → índices |

## CLI `fdroidserver update`

Genera `index-v2.json`, `index-v1.json` y `entry.json` desde un árbol
`repo/` + `metadata/`, sin base de datos. Lee `config.yml` si existe.

```sh
cargo run -p fdroidserver-cli -- update \
  --repo repo --metadata metadata \
  --address https://store.example/fdroid/repo
```

También acepta `--name`, `--description`, `--timestamp`, `--aapt2` y
`--apksigner`. Si un APK no tiene metadata, el comando falla para no publicar
metadatos incompletos.

## CLI `fdroidserver build`

Construye una receta local de `metadata/<package>.yml` y copia el APK
verificado a `repo/`.

```sh
fdroidserver build io.example.app \
  --source ruta/al/codigo \
  --metadata metadata --repo repo
```

- `Builds` admite `versionName`, `versionCode`, `commit`, `subdir`, `init`,
  `prebuild`, `build`, `output` y `srclibs`.
- Sin `--source`, clona `Repo` en `build/<package>` y hace checkout de `commit`.
- Los `srclibs` se clonan en `build/srclibs/<nombre>` y se exportan como
  `SRCLIB_<NOMBRE>`; también se sustituye `$$nombre$$` en las órdenes.
- Expone `$AAPT2`, `$APKSIGNER`, `$ZIPALIGN`, `$D8`, `$ANDROID_HOME` y
  `$BUILD_DIR` al script.
- Verifica package, `versionCode` y `versionName` del APK resultante.

Las recetas ejecutan órdenes locales: solo deben usarse con código de confianza.
El aislamiento tipo buildserver/VM de fdroidserver no está implementado.

## CLI `fdroidserver install`

Instala un APK del repositorio en un dispositivo conectado por adb:

```sh
fdroidserver install io.example.app --repo repo
```

- Verifica el APK con `fdroidserver-apk` antes de instalar.
- Ejecuta `adb install -r` y luego `adb shell dumpsys package <paquete>`.
- Comprueba que el `versionCode` instalado coincide con el APK.
- `--all` instala la última versión de cada paquete, `--version-code` fija una,
  `--device` elige el serial y `--adb` permite usar otro binario.

## CLI `fdroidserver deploy`

Publica el repositorio con `rsync` a un destino local o remoto:

```sh
fdroidserver deploy --repo repo --destination /var/www/fdroid/repo
fdroidserver deploy --repo repo --destination user@host:/srv/fdroid/repo --dry-run
```

Antes de copiar verifica `index-v2.json`, `index-v1.json`, `entry.json` y que
`entry.jar` contenga el `entry.json` servido. El destino también puede venir de
`deploy_destination` en `config.yml`.

## CLI `fdroidserver server`

Sirve el repositorio por HTTP con health check:

```sh
fdroidserver server --repo repo --bind 127.0.0.1:8080
```

- `GET /health`: `200 {"status":"ok","packages":N}` o `503` si el índice, el
  `entry.json` o el `entry.jar` no son válidos.
- Sirve `index-v2.json`, `index-v1.json`, `entry.jar`, APK, diffs e iconos.
- `Cache-Control: no-cache` para índices/entry y `immutable` para APK, diffs e
  iconos.
- `Content-Type` correcto y `X-Content-Type-Options: nosniff`.
- Bloquea path traversal fuera del directorio configurado.

## CLI `fdroidserver verify`

Comprueba la integridad del repositorio publicado:

```sh
fdroidserver verify --repo repo
```

- Valida `index-v2.json`, `index-v1.json` y `entry.json`.
- Comprueba que `entry.json` referencia el hash y tamaño reales del índice.
- Verifica hash y tamaño de cada APK, icono, captura y diff referenciado.
- Comprueba que `entry.jar` contiene exactamente el `entry.json` servido.
- Falla con un mensaje concreto si falta un fichero o no coincide.

## CLI `fdroidserver search` y `lint`

```sh
fdroidserver search NeoLists --repo repo
fdroidserver search lists --repo repo --json --limit 5
fdroidserver lint --metadata metadata --repo repo --strict
```

`search` consulta `index-v2.json` por package, nombre, resumen, descripción y
categorías, en cualquier locale. `lint` valida YAML de metadatos (campos
obligatorios, categorías, `Builds.versionCode`/`build`), avisa de metadatos sin
paquete en el índice o paquetes sin metadata y falla con `--strict` si hay
warnings.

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
- `fdroid update` (índices desde APK + metadatos YAML): implementado.
- `fdroid build` para recetas locales, `Repo`, `commit`, `subdir`, `srclibs` y
  pasos shell: implementado sin buildserver aislado.
- `fdroid install` vía adb con verificación del `versionCode` instalado:
  implementado.
- `fdroid deploy` con `rsync`, comprobación de integridad y `--dry-run`:
  implementado.
- `fdroid server` con health check, estáticos y cabeceras de caché: implementado.
- `fdroid verify` de hashes, ficheros, diffs y `entry.jar`: implementado.
- `fdroid search` y `fdroid lint` con tests de integración: implementados.
- No incluye mirrors, `signindex` ni la CLI completa de `fdroidserver`.

## Licencia

MIT.
