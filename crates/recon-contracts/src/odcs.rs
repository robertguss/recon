use crate::error::{ContractError, Result};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::fmt;

/// Supported Open Data Contract Standard version matching `datakeel`.
pub const ODCS_API_VERSION: &str = "v3.2.0";

/// Canonical logical data types aligned with ODCS v3.2.0 and `datakeel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogicalType {
    /// UTF-8 string.
    String,
    /// 64-bit signed integer.
    Integer,
    /// IEEE-754 floating-point or decimal number.
    Number,
    /// Boolean true/false.
    Boolean,
    /// Calendar date (`YYYY-MM-DD`).
    Date,
    /// RFC 3339 / ISO 8601 timestamp.
    Timestamp,
    /// Homogeneous or heterogeneous JSON array.
    Array,
    /// Nested JSON object / struct.
    Object,
    /// Top type accepting any JSON value.
    Any,
}

impl LogicalType {
    /// Default PostgreSQL physical type matching `datakeel`.
    #[must_use]
    pub fn default_postgres_type(self) -> &'static str {
        match self {
            Self::String => "text",
            Self::Integer => "bigint",
            Self::Number => "double precision",
            Self::Boolean => "boolean",
            Self::Date => "date",
            Self::Timestamp => "timestamptz",
            Self::Array | Self::Object | Self::Any => "jsonb",
        }
    }

    /// Type-widening compatibility check: can a value of `self` satisfy contract `expected`?
    #[must_use]
    pub fn is_compatible_with(self, expected: Self) -> bool {
        if self == expected || expected == Self::Any {
            return true;
        }
        matches!(
            (self, expected),
            (Self::Integer, Self::Number)
                | (Self::Date, Self::Timestamp)
                | (Self::Date, Self::String)
                | (Self::Timestamp, Self::String)
        )
    }

    /// True if evolving a baseline field from `self` -> `next` is a safe backward-compatible widening.
    #[must_use]
    pub fn is_safe_widening_to(self, next: Self) -> bool {
        if self == next || next == Self::Any {
            return true;
        }
        matches!(
            (self, next),
            (Self::Integer, Self::Number) | (Self::Date, Self::Timestamp)
        )
    }

    /// Unifies two observed types on the widening lattice when profiling multiple JSON samples.
    #[must_use]
    pub fn unify(self, other: Self) -> Self {
        if self == other {
            return self;
        }
        match (self, other) {
            (Self::Integer, Self::Number) | (Self::Number, Self::Integer) => Self::Number,
            (Self::Date, Self::Timestamp) | (Self::Timestamp, Self::Date) => Self::Timestamp,
            (Self::Date | Self::Timestamp, Self::String)
            | (Self::String, Self::Date | Self::Timestamp) => Self::String,
            _ => Self::Any,
        }
    }

    /// Parses an ODCS logicalType string case-insensitively.
    #[must_use]
    pub fn from_odcs_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "string" | "text" | "varchar" | "char" | "uuid" => Self::String,
            "integer" | "int" | "bigint" | "smallint" | "int64" | "int32" => Self::Integer,
            "number" | "float" | "double" | "decimal" | "numeric" | "real" => Self::Number,
            "boolean" | "bool" => Self::Boolean,
            "date" => Self::Date,
            "timestamp" | "datetime" | "timestamptz" => Self::Timestamp,
            "array" | "list" => Self::Array,
            "object" | "struct" | "map" | "json" | "jsonb" => Self::Object,
            _ => Self::Any,
        }
    }

    /// Determines the logical type of a single non-null JSON value.
    #[must_use]
    pub fn of_json(val: &Value) -> Option<Self> {
        match val {
            Value::Null => None,
            Value::Bool(_) => Some(Self::Boolean),
            Value::Number(n) => {
                if n.is_i64() || n.is_u64() {
                    Some(Self::Integer)
                } else {
                    Some(Self::Number)
                }
            }
            Value::String(s) => Some(classify_string_type(s)),
            Value::Array(_) => Some(Self::Array),
            Value::Object(_) => Some(Self::Object),
        }
    }
}

impl fmt::Display for LogicalType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::String => "string",
            Self::Integer => "integer",
            Self::Number => "number",
            Self::Boolean => "boolean",
            Self::Date => "date",
            Self::Timestamp => "timestamp",
            Self::Array => "array",
            Self::Object => "object",
            Self::Any => "any",
        };
        f.write_str(s)
    }
}

fn classify_string_type(s: &str) -> LogicalType {
    let t = s.trim();
    if t.len() == 10 && chrono::NaiveDate::parse_from_str(t, "%Y-%m-%d").is_ok() {
        return LogicalType::Date;
    }
    if t.len() >= 19
        && (chrono::DateTime::parse_from_rfc3339(t).is_ok()
            || chrono::NaiveDateTime::parse_from_str(t, "%Y-%m-%d %H:%M:%S").is_ok())
    {
        return LogicalType::Timestamp;
    }
    LogicalType::String
}

/// Top-level ODCS v3.2.0 YAML document compatible with `datakeel`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OdcsDocument {
    /// ODCS spec version (`"v3.2.0"`).
    pub api_version: String,
    /// Must be `"DataContract"`.
    pub kind: String,
    /// Stable identifier slug.
    pub id: String,
    /// Snake-case contract name.
    pub name: String,
    /// Semver contract version (`"1.0.0"`).
    pub version: String,
    /// Contract lifecycle status (`"active"`).
    #[serde(default = "default_status")]
    pub status: String,
    /// Optional structured contract description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<OdcsDescription>,
    /// Declared dataset schema objects.
    #[serde(default)]
    pub schema: Vec<OdcsSchemaObject>,
    /// Contract-level quality assertions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quality: Vec<OdcsQualityCheck>,
    /// Extension properties.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_properties: Vec<OdcsCustomProperty>,
}

fn default_status() -> String {
    "active".to_string()
}

/// ODCS description supporting either plain string or structured purpose block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OdcsDescription {
    /// Plain description text.
    Text(String),
    /// Structured purpose/usage/limitations block.
    Structured {
        /// Intended purpose of this contract.
        #[serde(skip_serializing_if = "Option::is_none")]
        purpose: Option<String>,
        /// Usage guidance.
        #[serde(skip_serializing_if = "Option::is_none")]
        usage: Option<String>,
        /// Limitations.
        #[serde(skip_serializing_if = "Option::is_none")]
        limitations: Option<String>,
    },
}

/// ODCS schema object representing an HTTP payload table/model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OdcsSchemaObject {
    /// Logical schema name.
    pub name: String,
    /// Physical endpoint or envelope key name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub physical_name: Option<String>,
    /// Optional schema description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Declared fields/properties.
    #[serde(default)]
    pub properties: Vec<OdcsProperty>,
    /// Table-level quality checks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quality: Vec<OdcsQualityCheck>,
    /// Extension properties (e.g. `reconJsonPath`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_properties: Vec<OdcsCustomProperty>,
}

/// Single field contract in ODCS v3.2.0.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OdcsProperty {
    /// Wire field name.
    pub name: String,
    /// Canonical logical type (`string`, `integer`, `number`, ...).
    #[serde(default = "default_logical_type")]
    pub logical_type: String,
    /// Physical SQL/storage type hint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub physical_type: Option<String>,
    /// Non-null requirement.
    #[serde(default, skip_serializing_if = "is_false")]
    pub required: bool,
    /// Uniqueness guarantee.
    #[serde(default, skip_serializing_if = "is_false")]
    pub unique: bool,
    /// Primary key indicator.
    #[serde(default, skip_serializing_if = "is_false")]
    pub primary_key: bool,
    /// Optional field description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional type bounds/pattern/enum constraints.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logical_type_options: Option<OdcsLogicalTypeOptions>,
    /// Extension properties (`maxNullRate`, etc.).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_properties: Vec<OdcsCustomProperty>,
}

fn default_logical_type() -> String {
    "string".to_string()
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Field-level constraints under `logicalTypeOptions`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OdcsLogicalTypeOptions {
    /// Minimum numeric value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum: Option<f64>,
    /// Maximum numeric value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maximum: Option<f64>,
    /// Minimum string length.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_length: Option<usize>,
    /// Maximum string length.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_length: Option<usize>,
    /// Regex pattern.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    /// Allowed enum values (omitted if empty to pass `datakeel lint`).
    #[serde(rename = "enum", skip_serializing_if = "Option::is_none")]
    pub enum_values: Option<Vec<String>>,
}

/// Quality check block under `quality`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OdcsQualityCheck {
    /// Check type (`library`).
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub check_type: Option<String>,
    /// Metric name (`rowCount`, etc.).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metric: Option<String>,
    /// Description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Lower bound.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub must_be_greater_than_or_equal_to: Option<f64>,
    /// Upper bound.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub must_be_less_than_or_equal_to: Option<f64>,
}

/// Key/value custom property matching ODCS v3.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OdcsCustomProperty {
    /// Property key.
    pub property: String,
    /// Arbitrary JSON scalar/value.
    pub value: Value,
}

/// Violation reported when validating a live JSON payload against an [`OdcsDocument`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractViolation {
    /// JSON row index (or `null` for top-level structural errors).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row_index: Option<usize>,
    /// Property/field name.
    pub column: String,
    /// Machine-readable diagnostic code (e.g. `DK_REQUIRED_NULL`, `DK_TYPE_MISMATCH`).
    pub code: String,
    /// Human-readable diagnostic message.
    pub message: String,
}

/// Result of validating a JSON response body against an [`OdcsDocument`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractCheckReport {
    /// True when zero violations were found.
    pub valid: bool,
    /// Evaluated contract name.
    pub contract_name: String,
    /// Number of JSON rows evaluated.
    pub rows_checked: usize,
    /// Detected violations.
    pub violations: Vec<ContractViolation>,
}

struct FieldProfile {
    unified_type: Option<LogicalType>,
    null_count: usize,
    non_null_keys: HashSet<String>,
    min_num: Option<f64>,
    max_num: Option<f64>,
}

impl FieldProfile {
    fn new() -> Self {
        Self {
            unified_type: None,
            null_count: 0,
            non_null_keys: HashSet::new(),
            min_num: None,
            max_num: None,
        }
    }
}

/// Infers a `datakeel`-compatible ODCS v3.2.0 contract from one or more JSON response payloads.
pub fn infer_odcs_from_samples(
    name: &str,
    route_hint: Option<&str>,
    samples: &[Value],
) -> Result<OdcsDocument> {
    if samples.is_empty() {
        return Err(ContractError::InvalidContract(
            "cannot infer ODCS contract from empty sample list".to_string(),
        ));
    }

    let (rows, json_path_hint) = extract_rows_and_path(samples);
    if rows.is_empty() {
        return Err(ContractError::InvalidContract(
            "samples contain no JSON objects to infer schema properties".to_string(),
        ));
    }

    let mut profiles: IndexMap<String, FieldProfile> = IndexMap::new();
    for row in &rows {
        for col in row.keys() {
            profiles
                .entry(col.clone())
                .or_insert_with(FieldProfile::new);
        }
    }

    let total_rows = rows.len();
    for row in &rows {
        for (col, prof) in &mut profiles {
            let val = row.get(col).unwrap_or(&Value::Null);
            if val.is_null() {
                prof.null_count += 1;
                continue;
            }
            if let Some(lt) = LogicalType::of_json(val) {
                prof.unified_type = Some(match prof.unified_type {
                    None => lt,
                    Some(prev) => prev.unify(lt),
                });
            }
            if let Some(n) = val.as_f64() {
                prof.min_num = Some(prof.min_num.map_or(n, |m| m.min(n)));
                prof.max_num = Some(prof.max_num.map_or(n, |m| m.max(n)));
            }
            prof.non_null_keys.insert(val.to_string());
        }
    }

    if profiles.is_empty() {
        return Err(ContractError::InvalidContract(
            "JSON objects define zero fields".to_string(),
        ));
    }

    let clean_name = sanitize_identifier(name);
    let mut properties = Vec::with_capacity(profiles.len());
    let mut assigned_pk = false;

    for (col_name, prof) in profiles {
        let lt = prof.unified_type.unwrap_or(LogicalType::String);
        let required = total_rows > 0 && prof.null_count == 0;
        let unique = required && total_rows >= 2 && prof.non_null_keys.len() == total_rows;
        let looks_like_id = col_name == "id" || col_name.ends_with("_id");
        let primary_key = if !assigned_pk && unique && looks_like_id {
            assigned_pk = true;
            true
        } else {
            false
        };

        let mut custom_properties = Vec::new();
        if !required && prof.null_count > 0 && total_rows > 0 {
            let rate = ((prof.null_count as f64 / total_rows as f64) * 100.0).ceil() / 100.0;
            custom_properties.push(OdcsCustomProperty {
                property: "maxNullRate".to_string(),
                value: Value::from(rate.min(1.0)),
            });
        }

        properties.push(OdcsProperty {
            name: col_name,
            logical_type: lt.to_string(),
            physical_type: Some(lt.default_postgres_type().to_string()),
            required,
            unique,
            primary_key,
            description: None,
            logical_type_options: None,
            custom_properties,
        });
    }

    let mut schema_custom = Vec::new();
    if let Some(jp) = json_path_hint {
        schema_custom.push(OdcsCustomProperty {
            property: "reconJsonPath".to_string(),
            value: Value::String(jp),
        });
    }

    Ok(OdcsDocument {
        api_version: ODCS_API_VERSION.to_string(),
        kind: "DataContract".to_string(),
        id: clean_name.clone(),
        name: clean_name.clone(),
        version: "1.0.0".to_string(),
        status: "active".to_string(),
        description: Some(OdcsDescription::Structured {
            purpose: Some(match route_hint {
                Some(r) => format!("Inferred by Recon from API endpoint `{r}`."),
                None => "Inferred by Recon from live HTTP response traffic.".to_string(),
            }),
            usage: Some(
                "Validate API payloads and detect breaking drift with `recon` or `datakeel`."
                    .to_string(),
            ),
            limitations: None,
        }),
        schema: vec![OdcsSchemaObject {
            name: clean_name.clone(),
            physical_name: Some(
                route_hint
                    .map(sanitize_identifier)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(clean_name),
            ),
            description: None,
            properties,
            quality: Vec::new(),
            custom_properties: schema_custom,
        }],
        quality: Vec::new(),
        custom_properties: Vec::new(),
    })
}

/// Serializes an [`OdcsDocument`] into clean ODCS v3.2.0 YAML accepted by `datakeel lint`.
pub fn serialize_odcs_yaml(doc: &OdcsDocument) -> Result<String> {
    Ok(serde_yaml_ng::to_string(doc)?)
}

/// Parses ODCS v3.2.0 YAML text into an [`OdcsDocument`].
pub fn parse_odcs_yaml(yaml: &str) -> Result<OdcsDocument> {
    let doc: OdcsDocument = serde_yaml_ng::from_str(yaml)?;
    if !doc.kind.eq_ignore_ascii_case("DataContract") {
        return Err(ContractError::InvalidContract(format!(
            "expected kind `DataContract`, found `{}`",
            doc.kind
        )));
    }
    if doc.schema.is_empty() {
        return Err(ContractError::InvalidContract(
            "ODCS document must contain at least one schema object".to_string(),
        ));
    }
    Ok(doc)
}

/// Validates a JSON response payload against an [`OdcsDocument`].
#[must_use]
pub fn validate_json_against_odcs(value: &Value, doc: &OdcsDocument) -> ContractCheckReport {
    let Some(obj) = doc.schema.first() else {
        return ContractCheckReport {
            valid: false,
            contract_name: doc.name.clone(),
            rows_checked: 0,
            violations: vec![ContractViolation {
                row_index: None,
                column: "*".to_string(),
                code: "DK_INVALID_CONTRACT".to_string(),
                message: "ODCS document defines no schema object".to_string(),
            }],
        };
    };

    let custom_jp = obj
        .custom_properties
        .iter()
        .find(|p| p.property == "reconJsonPath")
        .and_then(|p| p.value.as_str());

    let rows = extract_rows_for_validation(value, custom_jp);
    if rows.is_empty() {
        return ContractCheckReport {
            valid: false,
            contract_name: doc.name.clone(),
            rows_checked: 0,
            violations: vec![ContractViolation {
                row_index: None,
                column: "*".to_string(),
                code: "DK_NO_ROWS".to_string(),
                message: "Response JSON contained no object rows matching contract schema"
                    .to_string(),
            }],
        };
    }

    let strict = doc
        .custom_properties
        .iter()
        .chain(obj.custom_properties.iter())
        .any(|cp| cp.property == "strict" && cp.value.as_bool() == Some(true));

    let declared: HashSet<&str> = obj.properties.iter().map(|p| p.name.as_str()).collect();
    let mut violations = Vec::new();
    let mut unique_seen: IndexMap<&str, HashSet<String>> = IndexMap::new();

    for (idx, row) in rows.iter().enumerate() {
        if strict {
            for k in row.keys() {
                if !declared.contains(k.as_str()) {
                    violations.push(ContractViolation {
                        row_index: Some(idx),
                        column: k.clone(),
                        code: "DK_UNEXPECTED_COLUMN".to_string(),
                        message: format!("Unexpected column `{k}` in strict mode"),
                    });
                }
            }
        }

        for prop in &obj.properties {
            let val = row.get(&prop.name).unwrap_or(&Value::Null);
            if val.is_null() {
                if prop.required || prop.primary_key {
                    violations.push(ContractViolation {
                        row_index: Some(idx),
                        column: prop.name.clone(),
                        code: "DK_REQUIRED_NULL".to_string(),
                        message: format!("Required column `{}` is missing or null", prop.name),
                    });
                }
                continue;
            }

            let expected_lt = LogicalType::from_odcs_str(&prop.logical_type);
            if let Some(actual_lt) = LogicalType::of_json(val)
                && !actual_lt.is_compatible_with(expected_lt)
            {
                violations.push(ContractViolation {
                    row_index: Some(idx),
                    column: prop.name.clone(),
                    code: "DK_TYPE_MISMATCH".to_string(),
                    message: format!(
                        "Column `{}` expected `{expected_lt}`, got `{actual_lt}`",
                        prop.name
                    ),
                });
            }

            if (prop.unique || prop.primary_key)
                && !unique_seen
                    .entry(prop.name.as_str())
                    .or_default()
                    .insert(val.to_string())
            {
                violations.push(ContractViolation {
                    row_index: Some(idx),
                    column: prop.name.clone(),
                    code: "DK_DUPLICATE_KEY".to_string(),
                    message: format!("Duplicate value for unique column `{}`", prop.name),
                });
            }

            if let Some(opts) = &prop.logical_type_options {
                if let Some(num) = val.as_f64() {
                    if let Some(min) = opts.minimum
                        && num < min
                    {
                        violations.push(ContractViolation {
                            row_index: Some(idx),
                            column: prop.name.clone(),
                            code: "DK_RANGE_MIN".to_string(),
                            message: format!("Value {num} is below minimum {min}"),
                        });
                    }
                    if let Some(max) = opts.maximum
                        && num > max
                    {
                        violations.push(ContractViolation {
                            row_index: Some(idx),
                            column: prop.name.clone(),
                            code: "DK_RANGE_MAX".to_string(),
                            message: format!("Value {num} exceeds maximum {max}"),
                        });
                    }
                }
                if let Some(s) = val.as_str()
                    && let Some(allowed) = &opts.enum_values
                    && !allowed.iter().any(|a| a == s)
                {
                    violations.push(ContractViolation {
                        row_index: Some(idx),
                        column: prop.name.clone(),
                        code: "DK_ENUM_MISMATCH".to_string(),
                        message: format!("Value `{s}` is not in allowed enum {allowed:?}"),
                    });
                }
            }
        }
    }

    ContractCheckReport {
        valid: violations.is_empty(),
        contract_name: doc.name.clone(),
        rows_checked: rows.len(),
        violations,
    }
}

fn extract_rows_and_path(
    samples: &[Value],
) -> (Vec<serde_json::Map<String, Value>>, Option<String>) {
    let mut rows = Vec::new();
    let mut path_hint = None;

    for sample in samples {
        match sample {
            Value::Array(arr) => {
                for item in arr {
                    if let Some(obj) = item.as_object() {
                        rows.push(obj.clone());
                    }
                }
            }
            Value::Object(map) => {
                // Prefer first envelope array of objects (matches Recon DataTable / sandbox `{ students: [...] }`).
                let array_field = map.iter().find_map(|(k, v)| {
                    let arr = v.as_array()?;
                    if !arr.is_empty() && arr.iter().all(Value::is_object) {
                        Some((k.clone(), arr))
                    } else {
                        None
                    }
                });
                if let Some((key, arr)) = array_field {
                    if path_hint.is_none() {
                        path_hint = Some(key);
                    }
                    for item in arr {
                        if let Some(obj) = item.as_object() {
                            rows.push(obj.clone());
                        }
                    }
                } else {
                    rows.push(map.clone());
                }
            }
            _ => {}
        }
    }

    (rows, path_hint)
}

fn extract_rows_for_validation<'a>(
    val: &'a Value,
    json_path_hint: Option<&str>,
) -> Vec<&'a serde_json::Map<String, Value>> {
    if let Some(arr) = val.as_array() {
        return arr.iter().filter_map(Value::as_object).collect();
    }
    if let Some(map) = val.as_object() {
        if let Some(jp) = json_path_hint
            && let Some(arr) = map.get(jp).and_then(Value::as_array)
        {
            return arr.iter().filter_map(Value::as_object).collect();
        }
        if let Some(arr) = map.values().find_map(|v| {
            let a = v.as_array()?;
            if !a.is_empty() && a.iter().all(Value::is_object) {
                Some(a)
            } else {
                None
            }
        }) {
            return arr.iter().filter_map(Value::as_object).collect();
        }
        return vec![map];
    }
    Vec::new()
}

fn sanitize_identifier(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_underscore = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "api_contract".to_string()
    } else {
        out
    }
}
