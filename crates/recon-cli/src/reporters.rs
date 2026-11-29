use recon_core::AssertionResult;
use serde::Serialize;

/// Single executed HTTP test case (or data-driven row) formatted for CI reporters.
#[derive(Debug, Clone, Serialize)]
pub struct TestCaseReport {
    pub request_name: String,
    pub source_file: Option<String>,
    pub row_index: Option<usize>,
    pub row_label: Option<String>,
    pub method: String,
    pub url: String,
    pub status: u16,
    pub duration_ms: f64,
    pub passed: bool,
    pub error: Option<String>,
    pub assertions: Vec<AssertionResult>,
    pub script_logs: Vec<String>,
    pub airlock_verified: bool,
    pub airlock_fields_masked: usize,
    pub airlock_secrets_scrubbed: usize,
}

impl TestCaseReport {
    /// Human-readable display name including optional dataset row index and label.
    #[must_use]
    pub fn display_name(&self) -> String {
        match (self.row_index, self.row_label.as_deref()) {
            (Some(idx), Some(label)) => format!("{} [row {}: {label}]", self.request_name, idx + 1),
            (Some(idx), None) => format!("{} [row {}]", self.request_name, idx + 1),
            (None, _) => self.request_name.clone(),
        }
    }
}

/// Escapes reserved XML characters in attributes and text nodes.
#[must_use]
pub fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Renders assertion-rich JUnit XML suitable for GitHub Actions, GitLab CI, and Jenkins.
#[must_use]
pub fn render_junit_xml(suite_name: &str, cases: &[TestCaseReport]) -> String {
    let total = cases.len();
    let failures = cases.iter().filter(|c| !c.passed).count();
    let total_secs = cases.iter().map(|c| c.duration_ms).sum::<f64>() / 1_000.0;

    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str(&format!(
        "<testsuites name=\"{}\" tests=\"{total}\" failures=\"{failures}\" time=\"{total_secs:.3}\">\n",
        xml_escape(suite_name)
    ));
    xml.push_str(&format!(
        "  <testsuite name=\"{}\" tests=\"{total}\" failures=\"{failures}\" time=\"{total_secs:.3}\">\n",
        xml_escape(suite_name)
    ));

    for case in cases {
        let name = case.display_name();
        let classname = case.source_file.as_deref().unwrap_or("recon");
        let secs = case.duration_ms / 1_000.0;

        xml.push_str(&format!(
            "    <testcase classname=\"{}\" name=\"{}\" time=\"{secs:.3}\">\n",
            xml_escape(classname),
            xml_escape(&name),
        ));
        xml.push_str("      <properties>\n");
        xml.push_str(&format!(
            "        <property name=\"method\" value=\"{}\" />\n",
            xml_escape(&case.method)
        ));
        xml.push_str(&format!(
            "        <property name=\"url\" value=\"{}\" />\n",
            xml_escape(&case.url)
        ));
        xml.push_str(&format!(
            "        <property name=\"status\" value=\"{}\" />\n",
            case.status
        ));
        if let Some(idx) = case.row_index {
            xml.push_str(&format!(
                "        <property name=\"dataset.row\" value=\"{}\" />\n",
                idx + 1
            ));
        }
        xml.push_str(&format!(
            "        <property name=\"airlock.verified\" value=\"{}\" />\n",
            case.airlock_verified
        ));
        xml.push_str(&format!(
            "        <property name=\"airlock.fields_masked\" value=\"{}\" />\n",
            case.airlock_fields_masked
        ));
        xml.push_str(&format!(
            "        <property name=\"airlock.secrets_scrubbed\" value=\"{}\" />\n",
            case.airlock_secrets_scrubbed
        ));
        xml.push_str("      </properties>\n");

        if !case.passed {
            let mut fail_lines = Vec::new();
            if let Some(err) = &case.error {
                fail_lines.push(err.clone());
            }
            for a in case.assertions.iter().filter(|a| !a.passed) {
                fail_lines.push(format!("{}: {}", a.assertion, a.detail));
            }
            if fail_lines.is_empty() {
                fail_lines.push(format!(
                    "{} {} returned HTTP {}",
                    case.method, case.url, case.status
                ));
            }
            let message = fail_lines[0].clone();
            let detail = fail_lines.join("\n");
            xml.push_str(&format!(
                "      <failure message=\"{}\" type=\"AssertionFailure\">{}</failure>\n",
                xml_escape(&message),
                xml_escape(&detail)
            ));
        }

        if !case.assertions.is_empty() || !case.script_logs.is_empty() {
            let mut lines = Vec::new();
            for a in &case.assertions {
                let tag = if a.passed { "PASS" } else { "FAIL" };
                lines.push(format!("[{tag}] {} ({})", a.assertion, a.detail));
            }
            for log in &case.script_logs {
                lines.push(format!("[script] {log}"));
            }
            xml.push_str(&format!(
                "      <system-out>{}</system-out>\n",
                xml_escape(&lines.join("\n"))
            ));
        }

        xml.push_str("    </testcase>\n");
    }

    xml.push_str("  </testsuite>\n</testsuites>\n");
    xml
}

/// Renders a GitHub Actions Step Summary Markdown report (`GITHUB_STEP_SUMMARY`).
#[must_use]
pub fn render_markdown_summary(
    env_name: &str,
    cases: &[TestCaseReport],
    dataset_label: Option<&str>,
) -> String {
    let total = cases.len();
    let passed = cases.iter().filter(|c| c.passed).count();
    let failed = total.saturating_sub(passed);
    let airlock_ok = cases.iter().filter(|c| c.airlock_verified).count();

    let mut md = String::new();
    md.push_str("## Recon API Test Summary\n\n");
    md.push_str(&format!(
        "**Environment:** `{env_name}` · **Passed:** {passed}/{total} · **Failed:** {failed} · **Airlock Zero-PII Verified:** {airlock_ok}/{total}"
    ));
    if let Some(ds) = dataset_label {
        md.push_str(&format!(" · **Dataset:** `{ds}`"));
    }
    md.push_str("\n\n");

    md.push_str("| Request | Row | HTTP | Latency | Assertions | Airlock | Result |\n");
    md.push_str("| :--- | :--- | :--- | ---: | :--- | :--- | :--- |\n");

    for c in cases {
        let row_cell = match (c.row_index, c.row_label.as_deref()) {
            (Some(i), Some(l)) => format!("#{} ({l})", i + 1),
            (Some(i), None) => format!("#{}", i + 1),
            (None, _) => "—".to_string(),
        };
        let a_pass = c.assertions.iter().filter(|a| a.passed).count();
        let a_total = c.assertions.len();
        let http_cell = if c.status == 0 {
            md_cell(&format!("{} —", c.method))
        } else {
            md_cell(&format!("{} {}", c.method, c.status))
        };
        let airlock_cell = if c.airlock_verified {
            format!(
                "Zero-PII ({}m/{}s)",
                c.airlock_fields_masked, c.airlock_secrets_scrubbed
            )
        } else {
            "Unverified".to_string()
        };
        let status_cell = if c.passed { "PASS" } else { "**FAIL**" };
        md.push_str(&format!(
            "| {} | {} | {} | {:.1}ms | {}/{} | {} | {} |\n",
            md_cell(&c.request_name),
            md_cell(&row_cell),
            http_cell,
            c.duration_ms,
            a_pass,
            a_total,
            airlock_cell,
            status_cell
        ));
    }

    if failed > 0 {
        md.push_str(&format!(
            "\n<details>\n<summary>Failed Checks ({failed})</summary>\n\n"
        ));
        for c in cases.iter().filter(|c| !c.passed) {
            md.push_str(&format!("- **{}** (`{}`)\n", c.display_name(), c.url));
            if let Some(err) = &c.error {
                md.push_str(&format!("  - Error: `{err}`\n"));
            }
            for a in c.assertions.iter().filter(|a| !a.passed) {
                md.push_str(&format!("  - `{}` — {}\n", a.assertion, a.detail));
            }
        }
        md.push_str("\n</details>\n");
    }

    md
}

fn md_cell(raw: &str) -> String {
    raw.replace('|', "\\|").replace('\n', " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn junit_escapes_xml_and_renders_markdown_summary() {
        let cases = vec![
            TestCaseReport {
                request_name: "List <Students> & \"Staff\"".to_string(),
                source_file: Some("collections/campus.http".to_string()),
                row_index: Some(0),
                row_label: Some("case <1>".to_string()),
                method: "GET".to_string(),
                url: "http://127.0.0.1:8080/v1/students?a=1&b=2".to_string(),
                status: 500,
                duration_ms: 12.5,
                passed: false,
                error: None,
                assertions: vec![AssertionResult {
                    assertion: "status == 200".to_string(),
                    passed: false,
                    detail: "got <500> & 'err'".to_string(),
                }],
                script_logs: vec!["log <ok>".to_string()],
                airlock_verified: true,
                airlock_fields_masked: 2,
                airlock_secrets_scrubbed: 1,
            },
            TestCaseReport {
                request_name: "Health".to_string(),
                source_file: None,
                row_index: None,
                row_label: None,
                method: "GET".to_string(),
                url: "http://127.0.0.1:8080/health".to_string(),
                status: 200,
                duration_ms: 4.0,
                passed: true,
                error: None,
                assertions: vec![AssertionResult {
                    assertion: "status == 200".to_string(),
                    passed: true,
                    detail: "200".to_string(),
                }],
                script_logs: Vec::new(),
                airlock_verified: true,
                airlock_fields_masked: 0,
                airlock_secrets_scrubbed: 0,
            },
        ];

        let xml = render_junit_xml("recon", &cases);
        assert!(xml.contains("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(xml.contains("tests=\"2\" failures=\"1\""));
        assert!(xml.contains("&lt;Students&gt; &amp; &quot;Staff&quot;"));
        assert!(xml.contains("got &lt;500&gt; &amp; &apos;err&apos;"));
        assert!(xml.contains("<property name=\"dataset.row\" value=\"1\" />"));
        assert!(xml.contains("<system-out>"));

        let md = render_markdown_summary("staging", &cases, Some("rows.csv"));
        assert!(md.contains("## Recon API Test Summary"));
        assert!(md.contains("**Dataset:** `rows.csv`"));
        assert!(md.contains("**Passed:** 1/2 · **Failed:** 1"));
        assert!(md.contains("Failed Checks (1)"));
    }
}
