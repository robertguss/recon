use crate::error::{Result, ScanError};
use crate::model::{DiscoveredRoute, ScanReport, SyncSummary, paths_match};
use recon_core::http_file::serialize_http_file;
use recon_core::{AssertionSpec, BodySpec, KeyValue, RequestSpec, Workspace};
use std::collections::BTreeSet;

/// Matches discovered code routes against existing workspace `.http` files, stamping
/// `# @handler <file>:<line>` onto matched requests without clobbering user edits,
/// and optionally appending undiscovered endpoints into `collections/discovered.http`.
pub fn sync_scan_to_workspace(
    ws: &Workspace,
    report: &ScanReport,
    write_discovered: bool,
) -> Result<SyncSummary> {
    let mut updated_existing = 0usize;
    let mut modified_files_set: BTreeSet<String> = BTreeSet::new();
    let mut by_file: std::collections::BTreeMap<String, Vec<RequestSpec>> =
        std::collections::BTreeMap::new();

    for req in &ws.requests {
        let mut next = req.clone();
        if let Some(matched) = find_matching_route(&next, &report.routes) {
            let tag = matched.location.to_handler_tag();
            if next.handler_location.as_deref() != Some(tag.as_str()) {
                next.handler_location = Some(tag);
                updated_existing += 1;
                if let Some(sf) = &next.source_file {
                    modified_files_set.insert(sf.clone());
                }
            }
        }
        if let Some(sf) = &next.source_file {
            by_file.entry(sf.clone()).or_default().push(next);
        }
    }

    for rel_file in &modified_files_set {
        if let Some(reqs) = by_file.get(rel_file) {
            let abs = ws.root.join(rel_file);
            if let Some(parent) = abs.parent() {
                std::fs::create_dir_all(parent).map_err(|e| ScanError::Io {
                    path: parent.display().to_string(),
                    source: e,
                })?;
            }
            std::fs::write(&abs, serialize_http_file(reqs)).map_err(|e| ScanError::Io {
                path: abs.display().to_string(),
                source: e,
            })?;
        }
    }

    let mut added_new = 0usize;
    let mut generated_file: Option<String> = None;

    if write_discovered {
        let discovered_rel = format!("{}/discovered.http", ws.config.collections_dir);
        let mut discovered_reqs: Vec<RequestSpec> =
            by_file.get(&discovered_rel).cloned().unwrap_or_default();

        for route in &report.routes {
            let already_tracked = ws
                .requests
                .iter()
                .any(|r| r.method == route.method && paths_match(&r.url, &route.path))
                || discovered_reqs
                    .iter()
                    .any(|r| r.method == route.method && paths_match(&r.url, &route.path));
            if already_tracked {
                continue;
            }

            let title = route
                .handler_name
                .clone()
                .unwrap_or_else(|| format!("{} {}", route.method.as_str(), route.path));
            let body = if route.method.is_mutating() {
                build_sample_json_body(route, report)
            } else {
                BodySpec::None
            };
            let mut headers = Vec::new();
            if matches!(body, BodySpec::Json(_)) {
                headers.push(KeyValue::new("Content-Type", "application/json"));
            }

            discovered_reqs.push(RequestSpec {
                id: route.id.clone(),
                name: title,
                folder: Some(format!("Code ({})", route.framework)),
                handler_location: Some(route.location.to_handler_tag()),
                source_file: Some(discovered_rel.clone()),
                method: route.method.clone(),
                url: format!("{{{{base_url}}}}{}", route.path),
                headers,
                body,
                assertions: vec![AssertionSpec::StatusInRange { min: 200, max: 299 }],
                ..RequestSpec::default()
            });
            added_new += 1;
        }

        if added_new > 0 {
            let abs = ws.root.join(&discovered_rel);
            if let Some(parent) = abs.parent() {
                std::fs::create_dir_all(parent).map_err(|e| ScanError::Io {
                    path: parent.display().to_string(),
                    source: e,
                })?;
            }
            std::fs::write(&abs, serialize_http_file(&discovered_reqs)).map_err(|e| {
                ScanError::Io {
                    path: abs.display().to_string(),
                    source: e,
                }
            })?;
            modified_files_set.insert(discovered_rel.clone());
            generated_file = Some(discovered_rel);
        }
    }

    Ok(SyncSummary {
        updated_existing,
        added_new,
        generated_file,
        modified_files: modified_files_set.into_iter().collect(),
    })
}

/// Finds the best matching [`DiscoveredRoute`] for a workspace [`RequestSpec`].
#[must_use]
pub fn find_matching_route<'a>(
    req: &RequestSpec,
    routes: &'a [DiscoveredRoute],
) -> Option<&'a DiscoveredRoute> {
    if let Some(tag) = &req.handler_location
        && let Some(exact) = routes.iter().find(|r| r.location.to_handler_tag() == *tag)
    {
        return Some(exact);
    }
    routes
        .iter()
        .find(|r| r.method == req.method && paths_match(&req.url, &r.path))
}

fn build_sample_json_body(route: &DiscoveredRoute, report: &ScanReport) -> BodySpec {
    let Some(dto_name) = &route.request_dto else {
        return BodySpec::None;
    };
    let Some(dto) = report.dtos.iter().find(|d| d.name == *dto_name) else {
        return BodySpec::None;
    };
    let mut map = serde_json::Map::new();
    for f in &dto.fields {
        let val = match f.logical_type.as_str() {
            "integer" => serde_json::json!(1),
            "number" => serde_json::json!(1.0),
            "boolean" => serde_json::json!(false),
            "array" => serde_json::json!([]),
            "object" => serde_json::json!({}),
            _ => serde_json::json!(""),
        };
        map.insert(f.name.clone(), val);
    }
    BodySpec::Json(serde_json::to_string_pretty(&map).unwrap_or_else(|_| "{}".to_string()))
}
