use crate::drift::{DriftDimension, DriftSeverity, ThreeWayDriftReport};
use recon_scan::SourceLocation;
use serde_json::{Map, Value, json};

/// Canonical JSON Schema URI for SARIF 2.1.0 outputs accepted by GitHub Code Scanning.
pub const SARIF_SCHEMA_URL: &str = "https://json.schemastore.org/sarif-2.1.0.json";

/// Converts a [`ThreeWayDriftReport`] into a strict SARIF 2.1.0 JSON document.
///
/// All emitted fields derive exclusively from route metadata, field names, types,
/// and source file locations — strictly Zero-PII and secret-free.
#[must_use]
pub fn render_drift_sarif(report: &ThreeWayDriftReport, tool_version: &str) -> Value {
    let rules = vec![
        rule_def(
            "RECON-DRIFT-ROUTE-MISSING",
            "Missing Backend Route",
            "A saved `.http` request does not match any scanned backend route.",
            "error",
        ),
        rule_def(
            "RECON-DRIFT-ROUTE-UNDOCUMENTED",
            "Undocumented Backend Route",
            "A backend route exists in source code without a corresponding `.http` request.",
            "warning",
        ),
        rule_def(
            "RECON-DRIFT-FIELD-BREAKING",
            "Breaking API Schema Drift",
            "A required response field disappeared or changed to an incompatible type.",
            "error",
        ),
        rule_def(
            "RECON-DRIFT-FIELD-RENAME",
            "Probable Field Rename",
            "A response field appears to have been renamed without updating consumers.",
            "warning",
        ),
        rule_def(
            "RECON-DRIFT-FIELD-WARNING",
            "Non-Breaking API Schema Drift",
            "An undocumented or optional field diverged between baseline/code and live wire.",
            "warning",
        ),
    ];

    let mut results = Vec::with_capacity(report.route_drifts.len() + report.field_drifts.len());

    for rd in &report.route_drifts {
        let rule_id = if rd.severity == DriftSeverity::Breaking {
            "RECON-DRIFT-ROUTE-MISSING"
        } else {
            "RECON-DRIFT-ROUTE-UNDOCUMENTED"
        };
        let location = build_location(
            rd.handler_location.as_ref(),
            &format!("{} {}", rd.method, rd.path),
            None,
            "endpoint",
        );
        results.push(json!({
            "ruleId": rule_id,
            "level": sarif_level(rd.severity),
            "message": {
                "text": format!(
                    "[{}] {} {} — {}",
                    dimension_label(rd.dimension),
                    rd.method,
                    rd.path,
                    rd.message
                )
            },
            "locations": [location],
            "properties": {
                "dimension": rd.dimension,
                "severity": rd.severity,
                "method": rd.method,
                "path": rd.path,
            }
        }));
    }

    for fd in &report.field_drifts {
        let rule_id = match fd.severity {
            DriftSeverity::Breaking => "RECON-DRIFT-FIELD-BREAKING",
            DriftSeverity::RenameCandidate => "RECON-DRIFT-FIELD-RENAME",
            DriftSeverity::Warning | DriftSeverity::Info => "RECON-DRIFT-FIELD-WARNING",
        };
        let location = build_location(
            fd.handler_location.as_ref(),
            &fd.endpoint,
            Some(&format!("{} {}", fd.endpoint, fd.field_path)),
            "member",
        );
        let mut props = Map::new();
        props.insert("dimension".to_string(), json!(fd.dimension));
        props.insert("severity".to_string(), json!(fd.severity));
        props.insert("endpoint".to_string(), json!(fd.endpoint));
        props.insert("field_path".to_string(), json!(fd.field_path));
        if let Some(bt) = &fd.baseline_type {
            props.insert("baseline_type".to_string(), json!(bt));
        }
        if let Some(ot) = &fd.observed_type {
            props.insert("observed_type".to_string(), json!(ot));
        }
        if let Some(rf) = &fd.rename_from {
            props.insert("rename_from".to_string(), json!(rf));
        }
        if let Some(rt) = &fd.rename_to {
            props.insert("rename_to".to_string(), json!(rt));
        }
        if let Some(sim) = fd.similarity {
            props.insert("similarity".to_string(), json!(sim));
        }

        results.push(json!({
            "ruleId": rule_id,
            "level": sarif_level(fd.severity),
            "message": {
                "text": format!(
                    "[{}] {} ({}) — {}",
                    dimension_label(fd.dimension),
                    fd.endpoint,
                    fd.field_path,
                    fd.message
                )
            },
            "locations": [location],
            "properties": Value::Object(props),
        }));
    }

    json!({
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Recon",
                        "version": tool_version,
                        "informationUri": "https://github.com/robertguss/recon",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ]
    })
}

fn rule_def(id: &str, name: &str, short_desc: &str, default_level: &str) -> Value {
    json!({
        "id": id,
        "name": name,
        "shortDescription": { "text": short_desc },
        "defaultConfiguration": { "level": default_level },
    })
}

fn sarif_level(sev: DriftSeverity) -> &'static str {
    match sev {
        DriftSeverity::Breaking => "error",
        DriftSeverity::RenameCandidate | DriftSeverity::Warning => "warning",
        DriftSeverity::Info => "note",
    }
}

fn dimension_label(dim: DriftDimension) -> &'static str {
    match dim {
        DriftDimension::CodeVsCollection => "code_vs_collection",
        DriftDimension::CodeVsLiveWire => "code_vs_live_wire",
        DriftDimension::CollectionVsLiveWire => "collection_vs_live_wire",
        DriftDimension::BaselineVsLatest => "baseline_vs_latest",
    }
}

fn build_location(
    handler: Option<&SourceLocation>,
    logical_name: &str,
    fq_name: Option<&str>,
    kind: &str,
) -> Value {
    if let Some(loc) = handler {
        return json!({
            "physicalLocation": {
                "artifactLocation": {
                    "uri": loc.file.replace('\\', "/"),
                    "uriBaseId": "%SRCROOT%"
                },
                "region": {
                    "startLine": loc.line.max(1)
                }
            }
        });
    }

    let mut logical = Map::new();
    logical.insert("name".to_string(), json!(logical_name));
    logical.insert("kind".to_string(), json!(kind));
    if let Some(fqn) = fq_name {
        logical.insert("fullyQualifiedName".to_string(), json!(fqn));
    }
    json!({
        "logicalLocations": [Value::Object(logical)]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drift::{FieldDrift, RouteDrift};

    #[test]
    fn renders_valid_sarif_2_1_with_physical_and_logical_locations() {
        let report = ThreeWayDriftReport {
            breaking_count: 2,
            rename_count: 1,
            warning_count: 1,
            route_drifts: vec![
                RouteDrift {
                    dimension: DriftDimension::CodeVsCollection,
                    severity: DriftSeverity::Breaking,
                    method: "GET".to_string(),
                    path: "/v1/legacy".to_string(),
                    message: "route missing in backend code".to_string(),
                    handler_location: Some(SourceLocation {
                        file: "src\\routes.rs".to_string(),
                        line: 42,
                        symbol: Some("legacy".to_string()),
                    }),
                },
                RouteDrift {
                    dimension: DriftDimension::CodeVsCollection,
                    severity: DriftSeverity::Warning,
                    method: "POST".to_string(),
                    path: "/v1/new".to_string(),
                    message: "undocumented route".to_string(),
                    handler_location: None,
                },
            ],
            field_drifts: vec![
                FieldDrift {
                    dimension: DriftDimension::CodeVsLiveWire,
                    severity: DriftSeverity::Breaking,
                    endpoint: "Get Student".to_string(),
                    field_path: "$.gpa".to_string(),
                    message: "changed number -> string".to_string(),
                    baseline_type: Some("number".to_string()),
                    observed_type: Some("string".to_string()),
                    rename_from: None,
                    rename_to: None,
                    similarity: None,
                    handler_location: Some(SourceLocation {
                        file: "src/students.rs".to_string(),
                        line: 0,
                        symbol: None,
                    }),
                },
                FieldDrift {
                    dimension: DriftDimension::BaselineVsLatest,
                    severity: DriftSeverity::RenameCandidate,
                    endpoint: "Get Student".to_string(),
                    field_path: "$.student_id".to_string(),
                    message: "Probable rename".to_string(),
                    baseline_type: Some("string".to_string()),
                    observed_type: Some("string".to_string()),
                    rename_from: Some("student_id".to_string()),
                    rename_to: Some("studentId".to_string()),
                    similarity: Some(1.0),
                    handler_location: None,
                },
            ],
        };

        let sarif = render_drift_sarif(&report, "0.1.0");
        assert_eq!(sarif["$schema"], SARIF_SCHEMA_URL);
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "Recon");
        assert_eq!(
            sarif["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            5
        );

        let results = sarif["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 4);
        assert_eq!(results[0]["ruleId"], "RECON-DRIFT-ROUTE-MISSING");
        assert_eq!(results[0]["level"], "error");
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "src/routes.rs"
        );
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["region"]["startLine"],
            42
        );

        assert_eq!(results[1]["ruleId"], "RECON-DRIFT-ROUTE-UNDOCUMENTED");
        assert_eq!(results[1]["level"], "warning");
        assert_eq!(
            results[1]["locations"][0]["logicalLocations"][0]["name"],
            "POST /v1/new"
        );

        assert_eq!(results[2]["ruleId"], "RECON-DRIFT-FIELD-BREAKING");
        assert_eq!(
            results[2]["locations"][0]["physicalLocation"]["region"]["startLine"],
            1
        );

        assert_eq!(results[3]["ruleId"], "RECON-DRIFT-FIELD-RENAME");
        assert_eq!(results[3]["level"], "warning");
        assert_eq!(results[3]["properties"]["rename_to"], "studentId");
    }
}
