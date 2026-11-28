use crate::odcs::{LogicalType, infer_odcs_from_samples};
use recon_core::{RequestSpec, Workspace};
use recon_flight::RunRecord;
use recon_scan::{ScanReport, SourceLocation, find_matching_route, paths_match};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};

/// Severity ranking for Three-Way Drift Radar findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftSeverity {
    /// Contract-breaking removal or incompatible type change.
    Breaking,
    /// Probable field rename (`student_id` <-> `studentId` or high similarity).
    RenameCandidate,
    /// Non-breaking drift (undocumented route, nullable/additive field).
    Warning,
    /// Informational metadata alignment note.
    Info,
}

/// Pair of truth sources compared by the Three-Way Drift Radar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftDimension {
    /// Backend source code vs `.http` collection files.
    CodeVsCollection,
    /// Backend source DTO structs vs live HTTP wire responses.
    CodeVsLiveWire,
    /// Saved `.http` collection expectations vs live wire runs.
    CollectionVsLiveWire,
    /// Baseline (or reference env) run vs latest live response.
    BaselineVsLatest,
}

/// Endpoint-level discrepancy across code, `.http` collections, and live wire traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteDrift {
    /// Compared surfaces.
    pub dimension: DriftDimension,
    /// Impact severity.
    pub severity: DriftSeverity,
    /// HTTP verb.
    pub method: String,
    /// Route path or URL pattern.
    pub path: String,
    /// Diagnostic explanation.
    pub message: String,
    /// Linked backend handler location if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler_location: Option<SourceLocation>,
}

/// Field-level schema discrepancy (missing required field, type break, or rename candidate).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldDrift {
    /// Compared surfaces.
    pub dimension: DriftDimension,
    /// Impact severity.
    pub severity: DriftSeverity,
    /// Endpoint / request title or path.
    pub endpoint: String,
    /// Dotted JSONPath or field name.
    pub field_path: String,
    /// Diagnostic explanation.
    pub message: String,
    /// Expected/baseline logical type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_type: Option<String>,
    /// Observed logical type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_type: Option<String>,
    /// Previous field name when `severity == RenameCandidate`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rename_from: Option<String>,
    /// Candidate new field name when `severity == RenameCandidate`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rename_to: Option<String>,
    /// Normalized identifier / Levenshtein similarity (`0.0..=1.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub similarity: Option<f64>,
    /// Source handler location if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler_location: Option<SourceLocation>,
}

/// Complete Three-Way Drift Radar report across Source Code, `.http` Collections, and Live Wire.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ThreeWayDriftReport {
    /// Count of breaking route + field drifts.
    pub breaking_count: usize,
    /// Count of rename candidates detected.
    pub rename_count: usize,
    /// Count of non-breaking warnings.
    pub warning_count: usize,
    /// Endpoint-level discrepancies.
    pub route_drifts: Vec<RouteDrift>,
    /// Field-level schema discrepancies.
    pub field_drifts: Vec<FieldDrift>,
}

/// Correlates optional repository scan results, Git `.http` requests, and recent Flight Recorder runs.
#[must_use]
pub fn compute_three_way_drift(
    scan: Option<&ScanReport>,
    ws: &Workspace,
    runs: &[RunRecord],
) -> ThreeWayDriftReport {
    let mut route_drifts = Vec::new();
    let mut field_drifts = Vec::new();

    if let Some(report) = scan {
        detect_code_vs_collection_drifts(report, ws, &mut route_drifts);
        detect_code_vs_live_field_drifts(report, ws, runs, &mut field_drifts);
    }

    detect_run_schema_drifts(scan, ws, runs, &mut field_drifts);

    let breaking_count = route_drifts
        .iter()
        .filter(|r| r.severity == DriftSeverity::Breaking)
        .count()
        + field_drifts
            .iter()
            .filter(|f| f.severity == DriftSeverity::Breaking)
            .count();
    let rename_count = field_drifts
        .iter()
        .filter(|f| f.severity == DriftSeverity::RenameCandidate)
        .count();
    let warning_count = route_drifts
        .iter()
        .filter(|r| r.severity == DriftSeverity::Warning)
        .count()
        + field_drifts
            .iter()
            .filter(|f| f.severity == DriftSeverity::Warning)
            .count();

    ThreeWayDriftReport {
        breaking_count,
        rename_count,
        warning_count,
        route_drifts,
        field_drifts,
    }
}

fn detect_code_vs_collection_drifts(
    report: &ScanReport,
    ws: &Workspace,
    route_drifts: &mut Vec<RouteDrift>,
) {
    for route in &report.routes {
        let covered = ws
            .requests
            .iter()
            .any(|req| req.method == route.method && paths_match(&req.url, &route.path));
        if !covered {
            route_drifts.push(RouteDrift {
                dimension: DriftDimension::CodeVsCollection,
                severity: DriftSeverity::Warning,
                method: route.method.as_str().to_string(),
                path: route.path.clone(),
                message: format!(
                    "Undocumented {} `{}` endpoint exists in code ({}) but has no `.http` request",
                    route.framework,
                    route.path,
                    route.location.to_handler_tag()
                ),
                handler_location: Some(route.location.clone()),
            });
        }
    }

    if report.routes.is_empty() {
        return;
    }

    for req in &ws.requests {
        if !is_workspace_local_url(&req.url) {
            continue;
        }
        let matched = find_matching_route(req, &report.routes);
        if matched.is_none() {
            route_drifts.push(RouteDrift {
                dimension: DriftDimension::CodeVsCollection,
                severity: DriftSeverity::Breaking,
                method: req.method.as_str().to_string(),
                path: req.url.clone(),
                message: format!(
                    "`.http` request `{}` (`{} {}`) has no matching backend route in scanned code",
                    req.name,
                    req.method.as_str(),
                    req.url
                ),
                handler_location: req
                    .handler_location
                    .as_deref()
                    .and_then(SourceLocation::parse_handler_tag),
            });
        }
    }
}

fn is_workspace_local_url(raw: &str) -> bool {
    let t = raw.trim();
    t.starts_with("{{") || t.starts_with('/') || t.contains("127.0.0.1") || t.contains("localhost")
}

fn detect_code_vs_live_field_drifts(
    report: &ScanReport,
    ws: &Workspace,
    runs: &[RunRecord],
    field_drifts: &mut Vec<FieldDrift>,
) {
    if report.dtos.is_empty() {
        return;
    }

    let mut latest_by_req: BTreeMap<&str, &RunRecord> = BTreeMap::new();
    for run in runs {
        if let Some(existing) = latest_by_req.get(run.request_id.as_str()) {
            if run.seq > existing.seq {
                latest_by_req.insert(run.request_id.as_str(), run);
            }
        } else {
            latest_by_req.insert(run.request_id.as_str(), run);
        }
    }

    for (req_id, run) in latest_by_req {
        let Ok(json_val) = serde_json::from_str::<Value>(&run.res_body) else {
            continue;
        };
        let Ok(doc) = infer_odcs_from_samples(&run.request_name, Some(&run.url), &[json_val])
        else {
            continue;
        };
        let Some(schema) = doc.schema.first() else {
            continue;
        };

        let req_spec = ws.requests.iter().find(|r| r.id == req_id);
        let matched_route = req_spec
            .and_then(|spec| find_matching_route(spec, &report.routes))
            .or_else(|| {
                report
                    .routes
                    .iter()
                    .find(|r| r.method.as_str() == run.method && paths_match(&run.url, &r.path))
            });
        let handler_loc = matched_route.map(|r| r.location.clone()).or_else(|| {
            req_spec
                .and_then(|s| s.handler_location.as_deref())
                .and_then(SourceLocation::parse_handler_tag)
        });

        let dto_opt = matched_route
            .and_then(|r| r.response_dto.as_deref())
            .and_then(|dto_name| report.dtos.iter().find(|d| d.name == dto_name))
            .or_else(|| find_best_overlapping_dto(&schema.properties, &report.dtos));

        let Some(dto) = dto_opt else {
            continue;
        };

        let prefix = schema
            .custom_properties
            .iter()
            .find(|cp| cp.property == "reconJsonPath")
            .and_then(|cp| cp.value.as_str())
            .map(|k| format!("$.{k}[]"))
            .unwrap_or_else(|| "$".to_string());

        let expected: BTreeMap<String, (String, bool)> = dto
            .fields
            .iter()
            .map(|f| (f.name.clone(), (f.logical_type.clone(), f.required)))
            .collect();
        let observed: BTreeMap<String, (String, bool)> = schema
            .properties
            .iter()
            .map(|p| (p.name.clone(), (p.logical_type.clone(), p.required)))
            .collect();

        compare_field_maps(
            DriftDimension::CodeVsLiveWire,
            &run.request_name,
            &prefix,
            &expected,
            &observed,
            handler_loc.or_else(|| Some(dto.location.clone())),
            field_drifts,
        );
    }
}

fn find_best_overlapping_dto<'a>(
    props: &[crate::odcs::OdcsProperty],
    dtos: &'a [recon_scan::DiscoveredDto],
) -> Option<&'a recon_scan::DiscoveredDto> {
    let live_names: HashSet<&str> = props.iter().map(|p| p.name.as_str()).collect();
    dtos.iter()
        .filter_map(|dto| {
            let matches = dto
                .fields
                .iter()
                .filter(|f| live_names.contains(f.name.as_str()))
                .count();
            if matches >= 2 {
                Some((matches, dto))
            } else {
                None
            }
        })
        .max_by_key(|(m, _)| *m)
        .map(|(_, dto)| dto)
}

fn detect_run_schema_drifts(
    scan: Option<&ScanReport>,
    ws: &Workspace,
    runs: &[RunRecord],
    field_drifts: &mut Vec<FieldDrift>,
) {
    let mut by_req: BTreeMap<&str, Vec<&RunRecord>> = BTreeMap::new();
    for run in runs {
        by_req.entry(run.request_id.as_str()).or_default().push(run);
    }

    for (req_id, mut group) in by_req {
        if group.len() < 2 {
            continue;
        }
        group.sort_by_key(|r| r.seq);

        let latest = group[group.len() - 1];
        let baseline_opt = group
            .iter()
            .rfind(|r| r.is_baseline && r.id != latest.id)
            .copied()
            .or_else(|| {
                group
                    .iter()
                    .rfind(|r| r.env_name != latest.env_name)
                    .copied()
            })
            .or_else(|| Some(group[group.len() - 2]));

        let Some(base_run) = baseline_opt else {
            continue;
        };
        let (Ok(base_val), Ok(latest_val)) = (
            serde_json::from_str::<Value>(&base_run.res_body),
            serde_json::from_str::<Value>(&latest.res_body),
        ) else {
            continue;
        };
        let (Ok(base_doc), Ok(latest_doc)) = (
            infer_odcs_from_samples(&base_run.request_name, Some(&base_run.url), &[base_val]),
            infer_odcs_from_samples(&latest.request_name, Some(&latest.url), &[latest_val]),
        ) else {
            continue;
        };
        let (Some(base_schema), Some(latest_schema)) =
            (base_doc.schema.first(), latest_doc.schema.first())
        else {
            continue;
        };

        let prefix = base_schema
            .custom_properties
            .iter()
            .find(|cp| cp.property == "reconJsonPath")
            .and_then(|cp| cp.value.as_str())
            .map(|k| format!("$.{k}[]"))
            .unwrap_or_else(|| "$".to_string());

        let expected: BTreeMap<String, (String, bool)> = base_schema
            .properties
            .iter()
            .map(|p| (p.name.clone(), (p.logical_type.clone(), p.required)))
            .collect();
        let observed: BTreeMap<String, (String, bool)> = latest_schema
            .properties
            .iter()
            .map(|p| (p.name.clone(), (p.logical_type.clone(), p.required)))
            .collect();

        let handler_loc = find_handler_location(req_id, scan, ws);
        compare_field_maps(
            DriftDimension::BaselineVsLatest,
            &latest.request_name,
            &prefix,
            &expected,
            &observed,
            handler_loc,
            field_drifts,
        );
    }
}

fn find_handler_location(
    req_id: &str,
    scan: Option<&ScanReport>,
    ws: &Workspace,
) -> Option<SourceLocation> {
    let spec: Option<&RequestSpec> = ws.requests.iter().find(|r| r.id == req_id);
    if let Some(s) = spec
        && let Some(tag) = &s.handler_location
        && let Some(loc) = SourceLocation::parse_handler_tag(tag)
    {
        return Some(loc);
    }
    if let (Some(report), Some(s)) = (scan, spec) {
        return find_matching_route(s, &report.routes).map(|r| r.location.clone());
    }
    None
}

fn compare_field_maps(
    dimension: DriftDimension,
    endpoint: &str,
    prefix: &str,
    expected: &BTreeMap<String, (String, bool)>,
    observed: &BTreeMap<String, (String, bool)>,
    handler_loc: Option<SourceLocation>,
    out: &mut Vec<FieldDrift>,
) {
    let mut missing: Vec<(&String, &(String, bool))> = Vec::new();
    let mut added: Vec<(&String, &(String, bool))> = Vec::new();

    for (name, exp_info) in expected {
        if let Some(obs_info) = observed.get(name) {
            let exp_lt = LogicalType::from_odcs_str(&exp_info.0);
            let obs_lt = LogicalType::from_odcs_str(&obs_info.0);
            if !exp_lt.is_safe_widening_to(obs_lt) {
                out.push(FieldDrift {
                    dimension,
                    severity: DriftSeverity::Breaking,
                    endpoint: endpoint.to_string(),
                    field_path: format!("{prefix}.{name}"),
                    message: format!(
                        "Field `{name}` changed type incompatibly from `{exp_lt}` to `{obs_lt}`"
                    ),
                    baseline_type: Some(exp_lt.to_string()),
                    observed_type: Some(obs_lt.to_string()),
                    rename_from: None,
                    rename_to: None,
                    similarity: None,
                    handler_location: handler_loc.clone(),
                });
            }
        } else {
            missing.push((name, exp_info));
        }
    }

    for (name, obs_info) in observed {
        if !expected.contains_key(name) {
            added.push((name, obs_info));
        }
    }

    let mut matched_added: HashSet<usize> = HashSet::new();
    for (old_name, (old_ty, old_req)) in missing {
        let best = added
            .iter()
            .enumerate()
            .filter(|(idx, _)| !matched_added.contains(idx))
            .map(|(idx, (new_name, _))| (idx, *new_name, identifier_similarity(old_name, new_name)))
            .filter(|(_, _, sim)| *sim >= 0.72)
            .max_by(|a, b| a.2.total_cmp(&b.2));

        if let Some((add_idx, new_name, sim)) = best {
            matched_added.insert(add_idx);
            let new_ty = &added[add_idx].1.0;
            out.push(FieldDrift {
                dimension,
                severity: DriftSeverity::RenameCandidate,
                endpoint: endpoint.to_string(),
                field_path: format!("{prefix}.{old_name}"),
                message: format!(
                    "Probable rename: `{old_name}` -> `{new_name}` ({:.0}% match)",
                    sim * 100.0
                ),
                baseline_type: Some(old_ty.clone()),
                observed_type: Some(new_ty.clone()),
                rename_from: Some(old_name.clone()),
                rename_to: Some(new_name.clone()),
                similarity: Some((sim * 1000.0).round() / 1000.0),
                handler_location: handler_loc.clone(),
            });
        } else if *old_req {
            out.push(FieldDrift {
                dimension,
                severity: DriftSeverity::Breaking,
                endpoint: endpoint.to_string(),
                field_path: format!("{prefix}.{old_name}"),
                message: format!("Required field `{old_name}` missing from observed response"),
                baseline_type: Some(old_ty.clone()),
                observed_type: None,
                rename_from: None,
                rename_to: None,
                similarity: None,
                handler_location: handler_loc.clone(),
            });
        } else {
            out.push(FieldDrift {
                dimension,
                severity: DriftSeverity::Warning,
                endpoint: endpoint.to_string(),
                field_path: format!("{prefix}.{old_name}"),
                message: format!("Optional field `{old_name}` absent in observed response"),
                baseline_type: Some(old_ty.clone()),
                observed_type: None,
                rename_from: None,
                rename_to: None,
                similarity: None,
                handler_location: handler_loc.clone(),
            });
        }
    }

    for (idx, (new_name, (new_ty, _))) in added.into_iter().enumerate() {
        if matched_added.contains(&idx) {
            continue;
        }
        out.push(FieldDrift {
            dimension,
            severity: DriftSeverity::Warning,
            endpoint: endpoint.to_string(),
            field_path: format!("{prefix}.{new_name}"),
            message: format!("Undocumented new field `{new_name}` (`{new_ty}`) observed"),
            baseline_type: None,
            observed_type: Some(new_ty.clone()),
            rename_from: None,
            rename_to: None,
            similarity: None,
            handler_location: handler_loc.clone(),
        });
    }
}

/// Computes identifier similarity prioritizing camelCase/snake_case normalization (`student_id` == `studentId` -> 1.0).
#[must_use]
pub fn identifier_similarity(a: &str, b: &str) -> f64 {
    let ca: String = a
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let cb: String = b
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if ca.is_empty() && cb.is_empty() {
        return 1.0;
    }
    if ca == cb {
        return 1.0;
    }
    let max_len = ca.len().max(cb.len());
    if max_len == 0 {
        return 0.0;
    }
    let dist = levenshtein(&ca, &cb);
    1.0 - (dist as f64 / max_len as f64)
}

fn levenshtein(a: &str, b: &str) -> usize {
    let ab: Vec<char> = a.chars().collect();
    let bb: Vec<char> = b.chars().collect();
    let n = bb.len();
    let mut prev: Vec<usize> = (0..=n).collect();
    let mut cur = vec![0usize; n + 1];

    for (i, &ac) in ab.iter().enumerate() {
        cur[0] = i + 1;
        for (j, &bc) in bb.iter().enumerate() {
            let cost = usize::from(ac != bc);
            cur[j + 1] = (prev[j + 1] + 1).min(cur[j] + 1).min(prev[j] + cost);
        }
        prev.copy_from_slice(&cur);
    }
    prev[n]
}
