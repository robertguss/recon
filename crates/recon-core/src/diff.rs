use crate::jsonpath::path_matches_pattern;
use crate::model::{HeaderEntry, ResponseSnapshot};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

/// Classification of one semantic difference between two HTTP responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffKind {
    /// Key or element appeared in the candidate response.
    Added,
    /// Key or element disappeared compared to baseline.
    Removed,
    /// Same type, changed scalar value.
    Changed,
    /// Breaking JSON type change (e.g. number -> string).
    TypeChanged,
}

/// One structural change inside response headers or body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticChange {
    /// Target location (`$.data.userId`, `header:content-type`, `$`).
    pub path: String,
    /// Wildcard-normalized pattern suitable for 1-click volatile field ignoring (`$.items[*].ts`).
    pub pattern: String,
    /// Nature of difference.
    pub kind: DiffKind,
    /// Optional serialized baseline value.
    pub left: Option<String>,
    /// Optional serialized candidate value.
    pub right: Option<String>,
}

/// Complete comparison between two HTTP response snapshots.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SemanticDiff {
    /// Status code pair `(baseline, candidate)`.
    pub status_left: u16,
    /// Candidate status code.
    pub status_right: u16,
    /// Whether status code changed.
    pub status_changed: bool,
    /// Latency delta in milliseconds (`right - left`).
    pub latency_delta_ms: f64,
    /// Changed response headers (volatile headers omitted unless strict).
    pub header_changes: Vec<SemanticChange>,
    /// Structural JSON or line diffs after stripping volatile ignore patterns.
    pub body_changes: Vec<SemanticChange>,
    /// Number of candidate diffs suppressed by volatile ignore rules.
    pub ignored_count: usize,
    /// True when status, headers, and non-ignored body are equivalent.
    pub identical: bool,
}

const DEFAULT_VOLATILE_HEADERS: &[&str] = &[
    "date",
    "etag",
    "x-request-id",
    "x-correlation-id",
    "x-trace-id",
    "cf-ray",
    "x-amzn-requestid",
    "set-cookie",
    "expires",
    "age",
];

/// Computes a semantic structural diff between `left` (baseline) and `right` (candidate),
/// excluding any JSONPath listed in `volatile_ignores`.
#[must_use]
pub fn compute_semantic_diff(
    left: &ResponseSnapshot,
    right: &ResponseSnapshot,
    volatile_ignores: &[String],
) -> SemanticDiff {
    let status_changed = left.status != right.status;
    let latency_delta_ms = right.total_ms - left.total_ms;
    let header_changes = diff_headers(&left.headers, &right.headers);

    let mut body_changes = Vec::new();
    let mut ignored_count = 0usize;

    match (
        serde_json::from_str::<Value>(&left.body_text),
        serde_json::from_str::<Value>(&right.body_text),
    ) {
        (Ok(lv), Ok(rv)) => {
            diff_json(
                "$",
                "$",
                &lv,
                &rv,
                volatile_ignores,
                &mut body_changes,
                &mut ignored_count,
            );
        }
        _ => {
            if left.body_text != right.body_text {
                body_changes.push(SemanticChange {
                    path: "$".to_string(),
                    pattern: "$".to_string(),
                    kind: DiffKind::Changed,
                    left: Some(truncate_preview(&left.body_text, 400)),
                    right: Some(truncate_preview(&right.body_text, 400)),
                });
            }
        }
    }

    let identical = !status_changed && header_changes.is_empty() && body_changes.is_empty();
    SemanticDiff {
        status_left: left.status,
        status_right: right.status,
        status_changed,
        latency_delta_ms,
        header_changes,
        body_changes,
        ignored_count,
        identical,
    }
}

fn diff_headers(left: &[HeaderEntry], right: &[HeaderEntry]) -> Vec<SemanticChange> {
    let mut all_names: BTreeSet<String> = BTreeSet::new();
    for h in left.iter().chain(right.iter()) {
        let lc = h.name.to_ascii_lowercase();
        if !DEFAULT_VOLATILE_HEADERS.contains(&lc.as_str()) {
            all_names.insert(lc);
        }
    }

    let mut out = Vec::new();
    for name in all_names {
        let lv = find_header(left, &name);
        let rv = find_header(right, &name);
        match (lv, rv) {
            (None, Some(r)) => out.push(SemanticChange {
                path: format!("header:{name}"),
                pattern: format!("header:{name}"),
                kind: DiffKind::Added,
                left: None,
                right: Some(r),
            }),
            (Some(l), None) => out.push(SemanticChange {
                path: format!("header:{name}"),
                pattern: format!("header:{name}"),
                kind: DiffKind::Removed,
                left: Some(l),
                right: None,
            }),
            (Some(l), Some(r)) if l != r => out.push(SemanticChange {
                path: format!("header:{name}"),
                pattern: format!("header:{name}"),
                kind: DiffKind::Changed,
                left: Some(l),
                right: Some(r),
            }),
            _ => {}
        }
    }
    out
}

fn find_header(headers: &[HeaderEntry], key_lc: &str) -> Option<String> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(key_lc))
        .map(|h| h.value.clone())
}

fn is_ignored(path: &str, volatile_ignores: &[String]) -> bool {
    volatile_ignores
        .iter()
        .any(|pat| path_matches_pattern(path, pat))
}

fn diff_json(
    path: &str,
    pattern: &str,
    left: &Value,
    right: &Value,
    volatile_ignores: &[String],
    out: &mut Vec<SemanticChange>,
    ignored_count: &mut usize,
) {
    if is_ignored(path, volatile_ignores) {
        if left != right {
            *ignored_count += 1;
        }
        return;
    }

    match (left, right) {
        (Value::Object(lm), Value::Object(rm)) => {
            let mut keys: BTreeSet<&str> = BTreeSet::new();
            for k in lm.keys().chain(rm.keys()) {
                keys.insert(k.as_str());
            }
            for key in keys {
                let child_path = format!("{path}.{key}");
                let child_pat = format!("{pattern}.{key}");
                if is_ignored(&child_path, volatile_ignores) {
                    if lm.get(key) != rm.get(key) {
                        *ignored_count += 1;
                    }
                    continue;
                }
                match (lm.get(key), rm.get(key)) {
                    (None, Some(rv)) => out.push(SemanticChange {
                        path: child_path,
                        pattern: child_pat,
                        kind: DiffKind::Added,
                        left: None,
                        right: Some(format_compact(rv)),
                    }),
                    (Some(lv), None) => out.push(SemanticChange {
                        path: child_path,
                        pattern: child_pat,
                        kind: DiffKind::Removed,
                        left: Some(format_compact(lv)),
                        right: None,
                    }),
                    (Some(lv), Some(rv)) => diff_json(
                        &child_path,
                        &child_pat,
                        lv,
                        rv,
                        volatile_ignores,
                        out,
                        ignored_count,
                    ),
                    (None, None) => {}
                }
            }
        }
        (Value::Array(la), Value::Array(ra)) => {
            let max_len = la.len().max(ra.len());
            for idx in 0..max_len {
                let child_path = format!("{path}[{idx}]");
                let child_pat = format!("{pattern}[*]");
                match (la.get(idx), ra.get(idx)) {
                    (None, Some(rv)) => out.push(SemanticChange {
                        path: child_path,
                        pattern: child_pat,
                        kind: DiffKind::Added,
                        left: None,
                        right: Some(format_compact(rv)),
                    }),
                    (Some(lv), None) => out.push(SemanticChange {
                        path: child_path,
                        pattern: child_pat,
                        kind: DiffKind::Removed,
                        left: Some(format_compact(lv)),
                        right: None,
                    }),
                    (Some(lv), Some(rv)) => diff_json(
                        &child_path,
                        &child_pat,
                        lv,
                        rv,
                        volatile_ignores,
                        out,
                        ignored_count,
                    ),
                    (None, None) => {}
                }
            }
        }
        (lv, rv) => {
            if lv != rv {
                let kind = if json_type_name(lv) != json_type_name(rv) {
                    DiffKind::TypeChanged
                } else {
                    DiffKind::Changed
                };
                out.push(SemanticChange {
                    path: path.to_string(),
                    pattern: pattern.to_string(),
                    kind,
                    left: Some(format_compact(lv)),
                    right: Some(format_compact(rv)),
                });
            }
        }
    }
}

fn json_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn format_compact(v: &Value) -> String {
    truncate_preview(&v.to_string(), 240)
}

fn truncate_preview(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let prefix: String = s.chars().take(max_chars).collect();
    format!("{prefix}...")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_drift_and_skips_volatile_paths() {
        let a = ResponseSnapshot {
            status: 200,
            headers: vec![HeaderEntry {
                name: "X-Request-Id".to_string(),
                value: "req-1".to_string(),
            }],
            body_text: r#"{"request_id":"aaa","total":42,"items":[{"id":"1"}]}"#.to_string(),
            total_ms: 35.0,
        };
        let b = ResponseSnapshot {
            status: 200,
            headers: vec![HeaderEntry {
                name: "X-Request-Id".to_string(),
                value: "req-2".to_string(),
            }],
            body_text: r#"{"request_id":"bbb","total":"42","items":[{"id":"1"}]}"#.to_string(),
            total_ms: 21.0,
        };

        let diff = compute_semantic_diff(&a, &b, &["$.request_id".to_string()]);
        assert_eq!(diff.ignored_count, 1);
        assert_eq!(diff.body_changes.len(), 1);
        assert_eq!(diff.body_changes[0].path, "$.total");
        assert_eq!(diff.body_changes[0].kind, DiffKind::TypeChanged);
        assert!(!diff.identical);
    }
}
