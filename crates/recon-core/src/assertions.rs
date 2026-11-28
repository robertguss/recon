use crate::jsonpath::query_jsonpath;
use crate::model::{AssertionResult, AssertionSpec, ResponseSnapshot};
use serde_json::Value;

/// Evaluates all [`AssertionSpec`] checks against a completed [`ResponseSnapshot`].
#[must_use]
pub fn evaluate_assertions(
    specs: &[AssertionSpec],
    snapshot: &ResponseSnapshot,
) -> Vec<AssertionResult> {
    let parsed_json: Option<Value> = serde_json::from_str(&snapshot.body_text).ok();
    specs
        .iter()
        .map(|spec| evaluate_one(spec, snapshot, parsed_json.as_ref()))
        .collect()
}

fn evaluate_one(
    spec: &AssertionSpec,
    snap: &ResponseSnapshot,
    json: Option<&Value>,
) -> AssertionResult {
    match spec {
        AssertionSpec::StatusEquals(expected) => AssertionResult {
            assertion: format!("status == {expected}"),
            passed: snap.status == *expected,
            detail: format!("observed status {}", snap.status),
        },
        AssertionSpec::StatusInRange { min, max } => AssertionResult {
            assertion: format!("status in {min}..{max}"),
            passed: snap.status >= *min && snap.status <= *max,
            detail: format!("observed status {}", snap.status),
        },
        AssertionSpec::HeaderPresent(name) => {
            let found = snap
                .headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case(name));
            AssertionResult {
                assertion: format!("header {name} exists"),
                passed: found.is_some(),
                detail: found
                    .map(|h| format!("{}: {}", h.name, h.value))
                    .unwrap_or_else(|| format!("header `{name}` absent")),
            }
        }
        AssertionSpec::HeaderEquals { name, expected } => {
            let found = snap
                .headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case(name));
            let passed = found.is_some_and(|h| h.value == *expected);
            AssertionResult {
                assertion: format!("header {name} == {expected}"),
                passed,
                detail: found
                    .map(|h| format!("observed `{}`", h.value))
                    .unwrap_or_else(|| format!("header `{name}` absent")),
            }
        }
        AssertionSpec::JsonPathExists(path) => {
            let Some(root) = json else {
                return AssertionResult {
                    assertion: format!("jsonpath {path} exists"),
                    passed: false,
                    detail: "response body is not valid JSON".to_string(),
                };
            };
            match query_jsonpath(root, path) {
                Ok(matches) => {
                    let non_null = matches.iter().any(|m| !m.value.is_null());
                    AssertionResult {
                        assertion: format!("jsonpath {path} exists"),
                        passed: non_null,
                        detail: format!("{} match(es)", matches.len()),
                    }
                }
                Err(e) => AssertionResult {
                    assertion: format!("jsonpath {path} exists"),
                    passed: false,
                    detail: e.to_string(),
                },
            }
        }
        AssertionSpec::JsonPathEquals { path, expected } => {
            let Some(root) = json else {
                return AssertionResult {
                    assertion: format!("jsonpath {path} == {expected}"),
                    passed: false,
                    detail: "response body is not valid JSON".to_string(),
                };
            };
            match query_jsonpath(root, path) {
                Ok(matches) if !matches.is_empty() => {
                    let raw_json = matches[0].value.to_string();
                    let actual_raw = match &matches[0].value {
                        Value::String(s) => s.clone(),
                        _ => raw_json.clone(),
                    };
                    let unquoted_expected = expected
                        .strip_prefix('"')
                        .and_then(|s| s.strip_suffix('"'))
                        .unwrap_or(expected);
                    let passed = actual_raw == unquoted_expected || raw_json == *expected;
                    AssertionResult {
                        assertion: format!("jsonpath {path} == {expected}"),
                        passed,
                        detail: format!("observed `{actual_raw}`"),
                    }
                }
                Ok(_) => AssertionResult {
                    assertion: format!("jsonpath {path} == {expected}"),
                    passed: false,
                    detail: "no matching node".to_string(),
                },
                Err(e) => AssertionResult {
                    assertion: format!("jsonpath {path} == {expected}"),
                    passed: false,
                    detail: e.to_string(),
                },
            }
        }
        AssertionSpec::LatencyUnderMs(limit) => AssertionResult {
            assertion: format!("latency < {limit}ms"),
            passed: snap.total_ms < (*limit as f64),
            detail: format!("observed {:.2}ms", snap.total_ms),
        },
        AssertionSpec::BodyContains(substr) => AssertionResult {
            assertion: format!("body contains {substr}"),
            passed: snap.body_text.contains(substr),
            detail: if snap.body_text.contains(substr) {
                "matched substring".to_string()
            } else {
                "substring not found in response body".to_string()
            },
        },
    }
}
