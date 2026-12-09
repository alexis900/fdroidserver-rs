//! Static HTTP server and mirror health endpoint.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::response::IntoResponse;

use super::{ServerArgs, ServerState, verify_repository};

pub(crate) async fn serve(args: ServerArgs) -> Result<()> {
    let repo = args
        .repo
        .canonicalize()
        .with_context(|| format!("resolving {}", args.repo.display()))?;
    let state = ServerState {
        repo,
        mirror_timeout: Duration::from_secs(args.mirror_timeout),
    };
    let app = axum::Router::new()
        .route("/health", axum::routing::get(health))
        .route("/health/mirrors", axum::routing::get(mirror_health))
        .route("/", axum::routing::get(static_root))
        .route("/{*path}", axum::routing::get(static_file))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(&args.bind)
        .await
        .with_context(|| format!("binding {}", args.bind))?;
    println!("serving {} on http://{}", args.repo.display(), args.bind);
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .context("serving repository")
}

async fn health(
    axum::extract::State(state): axum::extract::State<ServerState>,
) -> axum::response::Response {
    match verify_repository(&state.repo) {
        Ok(()) => {
            let index = std::fs::read(state.repo.join("index-v2.json")).ok();
            let packages = index
                .as_deref()
                .and_then(|bytes| serde_json::from_slice::<fdroidserver_index::IndexV2>(bytes).ok())
                .map(|index| index.packages.len())
                .unwrap_or(0);
            (
                axum::http::StatusCode::OK,
                axum::Json(serde_json::json!({"status": "ok", "packages": packages})),
            )
                .into_response()
        }
        Err(error) => (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({"status": "invalid", "error": error.to_string()})),
        )
            .into_response(),
    }
}

async fn mirror_health(
    axum::extract::State(state): axum::extract::State<ServerState>,
) -> axum::response::Response {
    let mirrors = match fdroidserver_mirror::configured_mirrors(&state.repo) {
        Ok(mirrors) => mirrors,
        Err(error) => {
            return (
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                axum::Json(serde_json::json!({"status": "invalid", "error": error.to_string()})),
            )
                .into_response();
        }
    };
    if mirrors.is_empty() {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({"status": "invalid", "error": "no mirrors configured"})),
        )
            .into_response();
    }
    let statuses = fdroidserver_mirror::check_mirrors(&mirrors, state.mirror_timeout).await;
    let healthy = statuses.iter().all(|status| status.healthy);
    let mirrors: Vec<serde_json::Value> = statuses
        .iter()
        .map(|status| {
            serde_json::json!({
                "url": status.url,
                "healthy": status.healthy,
                "httpStatus": status.http_status,
                "packages": status.packages,
                "error": status.error,
                "elapsedMillis": status.elapsed_millis,
            })
        })
        .collect();
    let code = if healthy {
        axum::http::StatusCode::OK
    } else {
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    };
    (
        code,
        axum::Json(serde_json::json!({
            "status": if healthy { "ok" } else { "degraded" },
            "mirrors": mirrors,
        })),
    )
        .into_response()
}

async fn static_root(
    axum::extract::State(state): axum::extract::State<ServerState>,
) -> axum::response::Response {
    serve_path(&state.repo, "index.html").await
}

async fn static_file(
    axum::extract::State(state): axum::extract::State<ServerState>,
    axum::extract::Path(path): axum::extract::Path<String>,
) -> axum::response::Response {
    serve_path(&state.repo, &path).await
}

async fn serve_path(repo: &Path, path: &str) -> axum::response::Response {
    use axum::response::IntoResponse;
    let relative = path.trim_start_matches('/');
    let candidate = repo.join(relative);
    let Ok(canonical) = candidate.canonicalize() else {
        return axum::http::StatusCode::NOT_FOUND.into_response();
    };
    if !canonical.starts_with(repo) || !canonical.is_file() {
        return axum::http::StatusCode::NOT_FOUND.into_response();
    }
    let Ok(bytes) = tokio::fs::read(&canonical).await else {
        return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let cache = if relative.ends_with(".apk")
        || relative.starts_with("diff/")
        || relative.starts_with("icons/")
    {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    (
        [
            (axum::http::header::CONTENT_TYPE, content_type(&canonical)),
            (axum::http::header::CACHE_CONTROL, cache.to_owned()),
            (
                axum::http::header::X_CONTENT_TYPE_OPTIONS,
                "nosniff".to_owned(),
            ),
        ],
        bytes,
    )
        .into_response()
}

fn content_type(path: &Path) -> String {
    let value = match path.extension().and_then(|extension| extension.to_str()) {
        Some("json") => "application/json",
        Some("apk") => "application/vnd.android.package-archive",
        Some("jar") => "application/java-archive",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("pem") => "application/x-pem-file",
        Some("html") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        _ => "application/octet-stream",
    };
    value.to_owned()
}
