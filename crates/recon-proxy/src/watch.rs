use crate::error::{ProxyError, Result};
use notify::{Event, RecursiveMode, Watcher};
use recon_core::{RequestSpec, Workspace};
use recon_scan::{ScanReport, SourceLocation, paths_match};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

/// Configuration for live debounced repository watch runs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchConfig {
    /// Workspace root path to watch recursively.
    pub root: PathBuf,
    /// Debounce window coalescing rapid editor saves (milliseconds).
    pub debounce_ms: u64,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            root: PathBuf::from("."),
            debounce_ms: 150,
        }
    }
}

/// Result of mapping changed file paths onto impacted workspace `.http` requests.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchSelection {
    /// Normalized workspace-relative changed file paths.
    pub changed_files: Vec<String>,
    /// Selected `.http` requests impacted by those edits.
    pub impacted_requests: Vec<RequestSpec>,
    /// True when config/env edits require executing the entire collection.
    pub full_suite: bool,
}

/// Computes the minimal subset of workspace `.http` requests affected by `changed_files`.
#[must_use]
pub fn select_impacted_requests(
    changed_files: &[PathBuf],
    ws: &Workspace,
    report: &ScanReport,
) -> WatchSelection {
    let canonical_root = ws.root.canonicalize().unwrap_or_else(|_| ws.root.clone());

    let mut rel_changed: Vec<String> = Vec::new();
    let mut full_suite = false;

    for raw in changed_files {
        let normalized = normalize_rel_path(raw, &ws.root, &canonical_root);
        if should_ignore_rel_path(&normalized) {
            continue;
        }
        if normalized == ".recon.toml"
            || normalized.starts_with(&format!("{}/", ws.config.environments_dir))
        {
            full_suite = true;
        }
        rel_changed.push(normalized);
    }

    rel_changed.sort();
    rel_changed.dedup();

    if full_suite {
        return WatchSelection {
            changed_files: rel_changed,
            impacted_requests: ws.requests.clone(),
            full_suite: true,
        };
    }

    let changed_set: HashSet<&str> = rel_changed.iter().map(String::as_str).collect();
    let mut impacted_route_indices: Vec<usize> = Vec::new();
    let mut dto_names: BTreeSet<String> = BTreeSet::new();

    for dto in &report.dtos {
        if changed_set.contains(dto.location.file.as_str()) {
            dto_names.insert(dto.name.clone());
        }
    }

    for (idx, route) in report.routes.iter().enumerate() {
        let file_touched = changed_set.contains(route.location.file.as_str());
        let dto_touched = route
            .request_dto
            .as_ref()
            .is_some_and(|d| dto_names.contains(d))
            || route
                .response_dto
                .as_ref()
                .is_some_and(|d| dto_names.contains(d));
        if file_touched || dto_touched {
            impacted_route_indices.push(idx);
        }
    }

    let mut selected = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();

    for req in &ws.requests {
        let mut hit = false;

        if let Some(sf) = &req.source_file
            && changed_set.contains(sf.as_str())
        {
            hit = true;
        }

        if !hit
            && let Some(tag) = &req.handler_location
            && let Some(loc) = SourceLocation::parse_handler_tag(tag)
            && changed_set.contains(loc.file.as_str())
        {
            hit = true;
        }

        if !hit {
            hit = impacted_route_indices.iter().any(|&idx| {
                let r = &report.routes[idx];
                r.method == req.method && paths_match(&req.url, &r.path)
            });
        }

        if hit && seen_ids.insert(req.id.clone()) {
            selected.push(req.clone());
        }
    }

    WatchSelection {
        changed_files: rel_changed,
        impacted_requests: selected,
        full_suite: false,
    }
}

/// Watches `config.root` recursively using `notify` (`8.2`), debouncing saves over `debounce_ms`
/// and invoking `on_change` until `shutdown_rx` resolves or Ctrl-C is pressed.
pub async fn run_watch_loop<F, Fut>(
    config: WatchConfig,
    mut on_change: F,
    shutdown_rx: Option<oneshot::Receiver<()>>,
) -> Result<()>
where
    F: FnMut(Vec<PathBuf>) -> Fut,
    Fut: Future<Output = ()>,
{
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<PathBuf>>();
    let mut watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
        if let Ok(event) = res
            && !event.paths.is_empty()
        {
            let _ = tx.send(event.paths);
        }
    })
    .map_err(|e| ProxyError::Watcher(e.to_string()))?;

    watcher
        .watch(&config.root, RecursiveMode::Recursive)
        .map_err(|e| ProxyError::Watcher(e.to_string()))?;

    let debounce = Duration::from_millis(config.debounce_ms.max(25));
    let mut shutdown_fut = shutdown_rx;

    loop {
        let first_batch = tokio::select! {
            maybe_paths = rx.recv() => match maybe_paths {
                Some(p) => p,
                None => break,
            },
            _ = async {
                if let Some(ref mut rx_stop) = shutdown_fut {
                    let _ = rx_stop.await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => break,
            _ = tokio::signal::ctrl_c() => break,
        };

        let mut pending: BTreeSet<PathBuf> = first_batch.into_iter().collect();
        tokio::time::sleep(debounce).await;
        while let Ok(more) = rx.try_recv() {
            pending.extend(more);
        }

        let batch: Vec<PathBuf> = pending
            .into_iter()
            .filter(|p| {
                let s = p.to_string_lossy().replace('\\', "/");
                !should_ignore_rel_path(&s)
            })
            .collect();
        if !batch.is_empty() {
            on_change(batch).await;
        }
    }

    drop(watcher);
    Ok(())
}

fn normalize_rel_path(path: &Path, root: &Path, canonical_root: &Path) -> String {
    let stripped = path
        .strip_prefix(canonical_root)
        .or_else(|_| path.strip_prefix(root))
        .unwrap_or(path);
    stripped
        .to_string_lossy()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

fn should_ignore_rel_path(rel: &str) -> bool {
    let segments = [".git/", ".recon/", "target/", "node_modules/", "dist/"];
    segments
        .iter()
        .any(|seg| rel.starts_with(seg) || rel.contains(&format!("/{seg}")))
        || rel.ends_with('~')
        || rel.ends_with(".swp")
        || rel.ends_with(".tmp")
}
