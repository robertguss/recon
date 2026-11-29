use crate::error::{CoreError, Result};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

/// Input serialization format for data-driven collection runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DatasetFormat {
    /// Detect JSONL vs RFC 4180 CSV from file extension or leading non-whitespace bytes.
    #[default]
    Auto,
    /// RFC 4180 comma-separated values with a header row.
    Csv,
    /// Newline-delimited JSON objects (`.jsonl` / `.ndjson`).
    Jsonl,
}

/// One row from a data-driven test dataset bound into request `{{template}}` variables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetRow {
    /// Zero-based row index in the dataset.
    pub index: usize,
    /// Optional human/CI display label extracted from `_name`, `case`, or `label`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Ordered mapping of variable name to stringified value.
    pub values: IndexMap<String, String>,
}

/// Parses CSV or JSONL dataset content from disk, choosing format by file extension when clear.
pub fn load_dataset_file(path: &Path) -> Result<Vec<DatasetRow>> {
    let raw = std::fs::read_to_string(path).map_err(|e| CoreError::Io {
        path: path.display().to_string(),
        source: e,
    })?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let fmt = match ext.as_deref() {
        Some("csv") => DatasetFormat::Csv,
        Some("jsonl" | "ndjson") => DatasetFormat::Jsonl,
        _ => DatasetFormat::Auto,
    };
    parse_dataset_str(&raw, fmt)
}

/// Parses in-memory CSV or JSONL dataset text into ordered [`DatasetRow`] records.
pub fn parse_dataset_str(input: &str, format: DatasetFormat) -> Result<Vec<DatasetRow>> {
    let stripped = input.strip_prefix('\u{feff}').unwrap_or(input);
    let resolved = match format {
        DatasetFormat::Auto => detect_format(stripped),
        other => other,
    };
    let rows = match resolved {
        DatasetFormat::Jsonl => parse_jsonl_rows(stripped)?,
        DatasetFormat::Csv | DatasetFormat::Auto => parse_csv_rows(stripped)?,
    };
    if rows.is_empty() {
        return Err(CoreError::Parse {
            context: "dataset".to_string(),
            message: "dataset contained zero data rows".to_string(),
        });
    }
    Ok(rows)
}

fn detect_format(input: &str) -> DatasetFormat {
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('{') {
            return DatasetFormat::Jsonl;
        }
        return DatasetFormat::Csv;
    }
    DatasetFormat::Csv
}

fn extract_label(values: &IndexMap<String, String>) -> Option<String> {
    for key in ["_name", "case", "label"] {
        if let Some(v) = values.get(key) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn parse_jsonl_rows(input: &str) -> Result<Vec<DatasetRow>> {
    let mut rows = Vec::new();
    for (line_no, raw_line) in input.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed).map_err(|e| CoreError::Parse {
            context: format!("dataset jsonl line {}", line_no + 1),
            message: e.to_string(),
        })?;
        let obj = val.as_object().ok_or_else(|| CoreError::Parse {
            context: format!("dataset jsonl line {}", line_no + 1),
            message: "each JSONL line must be a JSON object".to_string(),
        })?;
        let mut values = IndexMap::with_capacity(obj.len());
        for (k, v) in obj {
            values.insert(k.clone(), json_scalar_to_string(v));
        }
        let label = extract_label(&values);
        rows.push(DatasetRow {
            index: rows.len(),
            label,
            values,
        });
    }
    Ok(rows)
}

fn json_scalar_to_string(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(_) | Value::Object(_) => v.to_string(),
    }
}

fn parse_csv_rows(input: &str) -> Result<Vec<DatasetRow>> {
    let records = parse_rfc4180_records(input)?;
    let Some((headers, data_records)) = records.split_first() else {
        return Err(CoreError::Parse {
            context: "dataset csv".to_string(),
            message: "CSV dataset is missing a header row".to_string(),
        });
    };
    if headers.is_empty() || headers.iter().all(|h| h.trim().is_empty()) {
        return Err(CoreError::Parse {
            context: "dataset csv".to_string(),
            message: "CSV header row contains no column names".to_string(),
        });
    }
    let clean_headers: Vec<String> = headers.iter().map(|h| h.trim().to_string()).collect();

    let mut rows = Vec::new();
    for (idx, fields) in data_records.iter().enumerate() {
        if fields.len() == 1 && fields[0].trim().is_empty() {
            continue;
        }
        if fields.len() != clean_headers.len() {
            return Err(CoreError::Parse {
                context: format!("dataset csv row {}", idx + 2),
                message: format!(
                    "expected {} columns matching header, found {}",
                    clean_headers.len(),
                    fields.len()
                ),
            });
        }
        let mut values = IndexMap::with_capacity(clean_headers.len());
        for (col, val) in clean_headers.iter().zip(fields.iter()) {
            values.insert(col.clone(), val.clone());
        }
        let label = extract_label(&values);
        rows.push(DatasetRow {
            index: rows.len(),
            label,
            values,
        });
    }
    Ok(rows)
}

fn parse_rfc4180_records(input: &str) -> Result<Vec<Vec<String>>> {
    let mut records: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut field_started = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    let _ = chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(ch);
            }
            continue;
        }

        match ch {
            '"' if !field_started => {
                in_quotes = true;
                field_started = true;
            }
            ',' => {
                row.push(std::mem::take(&mut field));
                field_started = false;
            }
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                }
                row.push(std::mem::take(&mut field));
                if !(row.len() == 1 && row[0].trim().is_empty()) {
                    records.push(std::mem::take(&mut row));
                } else {
                    row.clear();
                }
                field_started = false;
            }
            '\n' => {
                row.push(std::mem::take(&mut field));
                if !(row.len() == 1 && row[0].trim().is_empty()) {
                    records.push(std::mem::take(&mut row));
                } else {
                    row.clear();
                }
                field_started = false;
            }
            c => {
                field.push(c);
                field_started = true;
            }
        }
    }

    if in_quotes {
        return Err(CoreError::Parse {
            context: "dataset csv".to_string(),
            message: "unterminated quoted CSV field".to_string(),
        });
    }

    if field_started || !row.is_empty() {
        row.push(field);
        if !(row.len() == 1 && row[0].trim().is_empty()) {
            records.push(row);
        }
    }

    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc4180_csv_with_quotes_crlf_and_labels() {
        let csv = "_name,id,note\r\n\"happy path\",42,\"hello, \"\"world\"\"\nline2\"\r\n\r\nedge,99,plain\r\n";
        let rows = parse_dataset_str(csv, DatasetFormat::Auto).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].index, 0);
        assert_eq!(rows[0].label.as_deref(), Some("happy path"));
        assert_eq!(rows[0].values.get("id").map(String::as_str), Some("42"));
        assert_eq!(
            rows[0].values.get("note").map(String::as_str),
            Some("hello, \"world\"\nline2")
        );
        assert_eq!(rows[1].index, 1);
        assert_eq!(rows[1].label.as_deref(), Some("edge"));
        assert_eq!(rows[1].values.get("id").map(String::as_str), Some("99"));
    }

    #[test]
    fn parses_jsonl_scalars_and_detects_auto_format() {
        let jsonl = "\n{\"case\":\"admin\",\"id\":7,\"active\":true,\"ratio\":1.5,\"empty\":null}\n{\"id\":\"u-9\",\"tags\":[\"a\"]}\n";
        let rows = parse_dataset_str(jsonl, DatasetFormat::Auto).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].label.as_deref(), Some("admin"));
        assert_eq!(rows[0].values.get("id").map(String::as_str), Some("7"));
        assert_eq!(
            rows[0].values.get("active").map(String::as_str),
            Some("true")
        );
        assert_eq!(rows[0].values.get("ratio").map(String::as_str), Some("1.5"));
        assert_eq!(rows[0].values.get("empty").map(String::as_str), Some(""));
        assert_eq!(rows[1].label, None);
        assert_eq!(
            rows[1].values.get("tags").map(String::as_str),
            Some("[\"a\"]")
        );
    }

    #[test]
    fn rejects_invalid_csv_column_count_and_non_object_jsonl() {
        let bad_csv = "a,b\n1,2,3\n";
        assert!(parse_dataset_str(bad_csv, DatasetFormat::Csv).is_err());

        let bad_jsonl = "[1, 2, 3]\n";
        assert!(parse_dataset_str(bad_jsonl, DatasetFormat::Auto).is_err());
    }
}
