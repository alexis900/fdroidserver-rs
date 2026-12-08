//! Mirror discovery and health checks for published F-Droid repositories.
//!
//! A mirror is healthy when `<url>/index-v2.json` is reachable over HTTP(S) and
//! contains a valid index with at least one package. Deploy and server use the
//! same checks so operators see one consistent answer.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::{Duration, Instant};

use fdroidserver_index::IndexV2;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum MirrorError {
    #[error("reading {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("parsing {path}: {source}")]
    Parse {
        path: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("unsupported mirror URL: {0}")]
    Url(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorStatus {
    pub url: String,
    pub healthy: bool,
    pub http_status: Option<u16>,
    pub packages: Option<usize>,
    pub error: Option<String>,
    pub elapsed_millis: u128,
}

impl MirrorStatus {
    pub fn label(&self) -> &'static str {
        if self.healthy { "ok" } else { "failed" }
    }
}

/// Reads `repo.address` plus `repo.mirrors` from `index-v2.json`.
pub fn configured_mirrors(repo: &Path) -> Result<Vec<String>, MirrorError> {
    let path = repo.join("index-v2.json");
    let bytes = std::fs::read(&path).map_err(|source| MirrorError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let index: IndexV2 = serde_json::from_slice(&bytes).map_err(|source| MirrorError::Parse {
        path: path.display().to_string(),
        source,
    })?;
    let mut urls = BTreeSet::new();
    if !index.repo.address.trim().is_empty() {
        urls.insert(normalize(&index.repo.address));
    }
    for mirror in &index.repo.mirrors {
        if !mirror.url.trim().is_empty() {
            urls.insert(normalize(&mirror.url));
        }
    }
    Ok(urls.into_iter().collect())
}

/// Probes every URL concurrently. Results keep the input order.
pub async fn check_mirrors(urls: &[String], timeout: Duration) -> Vec<MirrorStatus> {
    let mut tasks = Vec::new();
    for url in urls {
        let url = url.clone();
        tasks.push(tokio::spawn(async move { probe(&url, timeout).await }));
    }
    let mut statuses = Vec::new();
    for task in tasks {
        match task.await {
            Ok(status) => statuses.push(status),
            Err(error) => statuses.push(MirrorStatus {
                url: "<join error>".to_owned(),
                healthy: false,
                http_status: None,
                packages: None,
                error: Some(error.to_string()),
                elapsed_millis: 0,
            }),
        }
    }
    statuses
}

pub async fn probe(url: &str, timeout: Duration) -> MirrorStatus {
    let started = Instant::now();
    let base = normalize(url);
    let index_url = format!("{base}/index-v2.json");
    if !(index_url.starts_with("http://") || index_url.starts_with("https://")) {
        return MirrorStatus {
            url: base,
            healthy: false,
            http_status: None,
            packages: None,
            error: Some(MirrorError::Url(index_url).to_string()),
            elapsed_millis: started.elapsed().as_millis(),
        };
    }
    let client = match reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
    {
        Ok(client) => client,
        Err(error) => {
            return MirrorStatus {
                url: base,
                healthy: false,
                http_status: None,
                packages: None,
                error: Some(error.to_string()),
                elapsed_millis: started.elapsed().as_millis(),
            };
        }
    };
    let response = match client.get(&index_url).send().await {
        Ok(response) => response,
        Err(error) => {
            return MirrorStatus {
                url: base,
                healthy: false,
                http_status: None,
                packages: None,
                error: Some(error.to_string()),
                elapsed_millis: started.elapsed().as_millis(),
            };
        }
    };
    let status = response.status().as_u16();
    if !response.status().is_success() {
        return MirrorStatus {
            url: base,
            healthy: false,
            http_status: Some(status),
            packages: None,
            error: Some(format!("HTTP {status} for {index_url}")),
            elapsed_millis: started.elapsed().as_millis(),
        };
    }
    let bytes = match response.bytes().await {
        Ok(bytes) => bytes,
        Err(error) => {
            return MirrorStatus {
                url: base,
                healthy: false,
                http_status: Some(status),
                packages: None,
                error: Some(error.to_string()),
                elapsed_millis: started.elapsed().as_millis(),
            };
        }
    };
    match serde_json::from_slice::<IndexV2>(&bytes) {
        Ok(index) if index.packages.is_empty() => MirrorStatus {
            url: base,
            healthy: false,
            http_status: Some(status),
            packages: Some(0),
            error: Some("index has no packages".to_owned()),
            elapsed_millis: started.elapsed().as_millis(),
        },
        Ok(index) => {
            let issues = fdroidserver_index::validate(&index);
            MirrorStatus {
                url: base,
                healthy: issues.is_empty(),
                http_status: Some(status),
                packages: Some(index.packages.len()),
                error: (!issues.is_empty()).then(|| format!("{issues:?}")),
                elapsed_millis: started.elapsed().as_millis(),
            }
        }
        Err(error) => MirrorStatus {
            url: base,
            healthy: false,
            http_status: Some(status),
            packages: None,
            error: Some(format!("invalid index-v2.json: {error}")),
            elapsed_millis: started.elapsed().as_millis(),
        },
    }
}

pub fn normalize(url: &str) -> String {
    url.trim().trim_end_matches('/').to_owned()
}
