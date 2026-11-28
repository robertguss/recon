use crate::error::{CoreError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Single JSONPath step.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Field(String),
    Index(usize),
    Slice(Option<usize>, Option<usize>),
    Wildcard,
    RecursiveField(String),
    Filter(FilterExpr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FilterOp {
    Eq,
    Ne,
    Gt,
    Lt,
    Ge,
    Le,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FilterExpr {
    field: String,
    op: FilterOp,
    rhs: String,
}

/// Result item returned alongside its canonical `$...` path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonPathMatch {
    /// Concrete JSONPath locating this value (e.g. `$.items[2].email`).
    pub path: String,
    /// Matched JSON value.
    pub value: Value,
}

/// Evaluates `expr` against `root` and returns matching concrete paths + values.
pub fn query_jsonpath(root: &Value, expr: &str) -> Result<Vec<JsonPathMatch>> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidJsonPath {
            expr: expr.to_string(),
            message: "expression is empty".to_string(),
        });
    }
    let normalized = if trimmed.starts_with('$') {
        trimmed.to_string()
    } else if trimmed.starts_with('.') || trimmed.starts_with('[') {
        format!("${trimmed}")
    } else {
        format!("$.{trimmed}")
    };

    let segments = parse_segments(&normalized)?;
    let mut current = vec![JsonPathMatch {
        path: "$".to_string(),
        value: root.clone(),
    }];

    for seg in segments {
        let mut next = Vec::new();
        for item in &current {
            apply_segment(&item.path, &item.value, &seg, &mut next);
        }
        current = next;
    }

    Ok(current)
}

/// Checks whether a normalized JSONPath pattern (potentially containing `[*]`) matches a concrete path.
#[must_use]
pub fn path_matches_pattern(concrete_path: &str, pattern: &str) -> bool {
    let p_norm = pattern.trim();
    if p_norm == concrete_path {
        return true;
    }
    if !p_norm.contains("[*]") {
        return false;
    }
    let concrete_parts: Vec<&str> = concrete_path.split('.').collect();
    let pattern_parts: Vec<&str> = p_norm.split('.').collect();
    if concrete_parts.len() != pattern_parts.len() {
        return false;
    }
    concrete_parts
        .iter()
        .zip(pattern_parts.iter())
        .all(|(c, p)| {
            if c == p {
                return true;
            }
            if let (Some((c_base, _)), Some(p_base)) = (c.split_once('['), p.strip_suffix("[*]")) {
                return c_base == p_base && c.ends_with(']');
            }
            false
        })
}

fn apply_segment(base_path: &str, val: &Value, seg: &Segment, out: &mut Vec<JsonPathMatch>) {
    match seg {
        Segment::Field(name) => {
            if let Some(obj) = val.as_object()
                && let Some(child) = obj.get(name)
            {
                out.push(JsonPathMatch {
                    path: format!("{base_path}.{name}"),
                    value: child.clone(),
                });
            }
        }
        Segment::Index(idx) => {
            if let Some(arr) = val.as_array()
                && let Some(child) = arr.get(*idx)
            {
                out.push(JsonPathMatch {
                    path: format!("{base_path}[{idx}]"),
                    value: child.clone(),
                });
            }
        }
        Segment::Slice(start, end) => {
            if let Some(arr) = val.as_array() {
                let s = start.unwrap_or(0).min(arr.len());
                let e = end.unwrap_or(arr.len()).min(arr.len());
                if s < e {
                    for (idx, child) in arr.iter().enumerate().take(e).skip(s) {
                        out.push(JsonPathMatch {
                            path: format!("{base_path}[{idx}]"),
                            value: child.clone(),
                        });
                    }
                }
            }
        }
        Segment::Wildcard => match val {
            Value::Array(arr) => {
                for (idx, child) in arr.iter().enumerate() {
                    out.push(JsonPathMatch {
                        path: format!("{base_path}[{idx}]"),
                        value: child.clone(),
                    });
                }
            }
            Value::Object(map) => {
                for (k, child) in map {
                    out.push(JsonPathMatch {
                        path: format!("{base_path}.{k}"),
                        value: child.clone(),
                    });
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        },
        Segment::RecursiveField(name) => {
            collect_recursive(base_path, val, name, out);
        }
        Segment::Filter(expr) => {
            if let Some(arr) = val.as_array() {
                for (idx, item) in arr.iter().enumerate() {
                    if eval_filter(item, expr) {
                        out.push(JsonPathMatch {
                            path: format!("{base_path}[{idx}]"),
                            value: item.clone(),
                        });
                    }
                }
            }
        }
    }
}

fn collect_recursive(base_path: &str, val: &Value, name: &str, out: &mut Vec<JsonPathMatch>) {
    match val {
        Value::Object(map) => {
            if let Some(found) = map.get(name) {
                out.push(JsonPathMatch {
                    path: format!("{base_path}.{name}"),
                    value: found.clone(),
                });
            }
            for (k, v) in map {
                collect_recursive(&format!("{base_path}.{k}"), v, name, out);
            }
        }
        Value::Array(arr) => {
            for (idx, v) in arr.iter().enumerate() {
                collect_recursive(&format!("{base_path}[{idx}]"), v, name, out);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

fn eval_filter(item: &Value, expr: &FilterExpr) -> bool {
    let mut cur = item;
    for part in expr.field.split('.').filter(|s| !s.is_empty()) {
        match cur.as_object().and_then(|o| o.get(part)) {
            Some(next) => cur = next,
            None => return false,
        }
    }

    let rhs_trim = expr.rhs.trim();
    match expr.op {
        FilterOp::Eq | FilterOp::Ne => {
            let rhs_val = parse_scalar(rhs_trim);
            let equal = cur == &rhs_val;
            if expr.op == FilterOp::Eq {
                equal
            } else {
                !equal
            }
        }
        FilterOp::Gt | FilterOp::Lt | FilterOp::Ge | FilterOp::Le => {
            let Some(lhs_num) = cur.as_f64() else {
                return false;
            };
            let Ok(rhs_num) = rhs_trim.parse::<f64>() else {
                return false;
            };
            match expr.op {
                FilterOp::Gt => lhs_num > rhs_num,
                FilterOp::Lt => lhs_num < rhs_num,
                FilterOp::Ge => lhs_num >= rhs_num,
                FilterOp::Le => lhs_num <= rhs_num,
                FilterOp::Eq | FilterOp::Ne => false,
            }
        }
    }
}

fn parse_scalar(raw: &str) -> Value {
    if raw == "true" {
        return Value::Bool(true);
    }
    if raw == "false" {
        return Value::Bool(false);
    }
    if raw == "null" {
        return Value::Null;
    }
    if ((raw.starts_with('"') && raw.ends_with('"'))
        || (raw.starts_with('\'') && raw.ends_with('\'')))
        && raw.len() >= 2
    {
        return Value::String(raw[1..raw.len() - 1].to_string());
    }
    if let Ok(i) = raw.parse::<i64>() {
        return Value::Number(i.into());
    }
    if let Ok(f) = raw.parse::<f64>()
        && let Some(num) = serde_json::Number::from_f64(f)
    {
        return Value::Number(num);
    }
    Value::String(raw.to_string())
}

fn parse_segments(expr: &str) -> Result<Vec<Segment>> {
    let bytes = expr.as_bytes();
    if bytes.first().copied() != Some(b'$') {
        return Err(CoreError::InvalidJsonPath {
            expr: expr.to_string(),
            message: "must start with `$`".to_string(),
        });
    }
    let mut i = 1;
    let mut segs = Vec::new();
    while i < bytes.len() {
        if bytes[i] == b'.' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'.' {
                i += 2;
                let start = i;
                while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'[' {
                    i += 1;
                }
                let field = &expr[start..i];
                if field.is_empty() {
                    return Err(CoreError::InvalidJsonPath {
                        expr: expr.to_string(),
                        message: "expected field name after `..`".to_string(),
                    });
                }
                segs.push(Segment::RecursiveField(field.to_string()));
            } else {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'[' {
                    i += 1;
                }
                let field = &expr[start..i];
                if field == "*" {
                    segs.push(Segment::Wildcard);
                } else if field.is_empty() {
                    return Err(CoreError::InvalidJsonPath {
                        expr: expr.to_string(),
                        message: "empty field segment after `.`".to_string(),
                    });
                } else {
                    segs.push(Segment::Field(field.to_string()));
                }
            }
        } else if bytes[i] == b'[' {
            i += 1;
            let start = i;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'[' {
                    depth += 1;
                } else if bytes[i] == b']' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                i += 1;
            }
            if depth != 0 {
                return Err(CoreError::InvalidJsonPath {
                    expr: expr.to_string(),
                    message: "unclosed `[`".to_string(),
                });
            }
            let inner = expr[start..i].trim();
            i += 1; // skip `]`
            segs.push(parse_bracket(inner, expr)?);
        } else {
            return Err(CoreError::InvalidJsonPath {
                expr: expr.to_string(),
                message: format!("unexpected character at byte {i}"),
            });
        }
    }
    Ok(segs)
}

fn parse_bracket(inner: &str, full_expr: &str) -> Result<Segment> {
    if inner == "*" {
        return Ok(Segment::Wildcard);
    }
    if ((inner.starts_with('\'') && inner.ends_with('\''))
        || (inner.starts_with('"') && inner.ends_with('"')))
        && inner.len() >= 2
    {
        return Ok(Segment::Field(inner[1..inner.len() - 1].to_string()));
    }
    if let Some(cond_raw) = inner.strip_prefix("?(").and_then(|s| s.strip_suffix(')')) {
        return Ok(Segment::Filter(parse_filter(cond_raw.trim(), full_expr)?));
    }
    if let Some((a, b)) = inner.split_once(':') {
        let start = if a.trim().is_empty() {
            None
        } else {
            Some(
                a.trim()
                    .parse::<usize>()
                    .map_err(|_| CoreError::InvalidJsonPath {
                        expr: full_expr.to_string(),
                        message: format!("invalid slice start `{a}`"),
                    })?,
            )
        };
        let end = if b.trim().is_empty() {
            None
        } else {
            Some(
                b.trim()
                    .parse::<usize>()
                    .map_err(|_| CoreError::InvalidJsonPath {
                        expr: full_expr.to_string(),
                        message: format!("invalid slice end `{b}`"),
                    })?,
            )
        };
        return Ok(Segment::Slice(start, end));
    }
    let idx = inner
        .parse::<usize>()
        .map_err(|_| CoreError::InvalidJsonPath {
            expr: full_expr.to_string(),
            message: format!("invalid array index `{inner}`"),
        })?;
    Ok(Segment::Index(idx))
}

fn parse_filter(cond: &str, full_expr: &str) -> Result<FilterExpr> {
    let ops = [
        ("==", FilterOp::Eq),
        ("!=", FilterOp::Ne),
        (">=", FilterOp::Ge),
        ("<=", FilterOp::Le),
        (">", FilterOp::Gt),
        ("<", FilterOp::Lt),
    ];
    for (tok, op) in ops {
        if let Some((lhs, rhs)) = cond.split_once(tok) {
            let field = lhs
                .trim()
                .trim_start_matches("@.")
                .trim_start_matches('@')
                .trim()
                .to_string();
            return Ok(FilterExpr {
                field,
                op,
                rhs: rhs.trim().to_string(),
            });
        }
    }
    Err(CoreError::InvalidJsonPath {
        expr: full_expr.to_string(),
        message: format!("unsupported filter predicate `{cond}`"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn queries_filters_and_wildcard_patterns() {
        let data = json!({
            "items": [
                { "id": 1, "price": 20, "email": "a@example.com" },
                { "id": 2, "price": 75, "email": "b@example.com" },
                { "id": 3, "price": 120, "email": "c@example.com" }
            ]
        });
        let hits = query_jsonpath(&data, "$.items[?(@.price > 50)].email").unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].value, json!("b@example.com"));
        assert_eq!(hits[1].path, "$.items[2].email");
        assert!(path_matches_pattern("$.items[2].email", "$.items[*].email"));
    }
}
