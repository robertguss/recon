use crate::error::{CoreError, Result};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Supported target languages for 1-click response schema/type generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TypeGenLang {
    /// TypeScript `interface` definitions.
    Ts,
    /// Zod validation schemas (`z.object(...)`).
    Zod,
    /// Rust Serde `#[derive(Debug, Clone, Serialize, Deserialize)] struct`.
    Rust,
    /// Go `struct` with `json:"..."` tags.
    Go,
    /// Python Pydantic v2 `BaseModel`.
    Pydantic,
    /// Mo `struct ... end` record definitions.
    Mo,
}

impl TypeGenLang {
    /// Parses a CLI/API language identifier.
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ts" | "typescript" => Ok(Self::Ts),
            "zod" => Ok(Self::Zod),
            "rs" | "rust" => Ok(Self::Rust),
            "go" | "golang" => Ok(Self::Go),
            "py" | "python" | "pydantic" => Ok(Self::Pydantic),
            "mo" => Ok(Self::Mo),
            other => Err(CoreError::Parse {
                context: "typegen".to_string(),
                message: format!(
                    "unsupported typegen target `{other}`; expected ts|zod|rust|go|pydantic|mo"
                ),
            }),
        }
    }
}

/// Generates idiomatic typed models from `json` with root type `root_name`.
#[must_use]
pub fn generate_types(json: &Value, root_name: &str, lang: TypeGenLang) -> String {
    let mut defs: IndexMap<String, Vec<(String, FieldType)>> = IndexMap::new();
    let root_pascal = to_pascal_case(root_name);
    let root_ty = infer_type(json, &root_pascal, &mut defs);

    if !matches!(root_ty, FieldType::Struct(_)) {
        defs.entry(root_pascal.clone())
            .or_insert_with(|| vec![("value".to_string(), root_ty)]);
    }

    match lang {
        TypeGenLang::Ts => render_ts(&defs),
        TypeGenLang::Zod => render_zod(&defs),
        TypeGenLang::Rust => render_rust(&defs),
        TypeGenLang::Go => render_go(&defs),
        TypeGenLang::Pydantic => render_pydantic(&defs),
        TypeGenLang::Mo => render_mo(&defs),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FieldType {
    String,
    Int,
    Float,
    Bool,
    Null,
    Any,
    Optional(Box<FieldType>),
    List(Box<FieldType>),
    Struct(String),
}

fn infer_type(
    val: &Value,
    hint_name: &str,
    defs: &mut IndexMap<String, Vec<(String, FieldType)>>,
) -> FieldType {
    match val {
        Value::Null => FieldType::Null,
        Value::Bool(_) => FieldType::Bool,
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                FieldType::Int
            } else {
                FieldType::Float
            }
        }
        Value::String(_) => FieldType::String,
        Value::Array(arr) => {
            if arr.is_empty() {
                return FieldType::List(Box::new(FieldType::Any));
            }
            if arr.iter().all(|v| v.is_object()) {
                let item_name = format!("{hint_name}Item");
                merge_object_array(arr, &item_name, defs);
                FieldType::List(Box::new(FieldType::Struct(item_name)))
            } else {
                let elem_ty = infer_type(&arr[0], &format!("{hint_name}Item"), defs);
                FieldType::List(Box::new(elem_ty))
            }
        }
        Value::Object(map) => {
            let mut fields = Vec::with_capacity(map.len());
            for (k, v) in map {
                let sub_hint = format!("{hint_name}{}", to_pascal_case(k));
                let ty = infer_type(v, &sub_hint, defs);
                fields.push((k.clone(), ty));
            }
            defs.insert(hint_name.to_string(), fields);
            FieldType::Struct(hint_name.to_string())
        }
    }
}

fn merge_object_array(
    arr: &[Value],
    item_name: &str,
    defs: &mut IndexMap<String, Vec<(String, FieldType)>>,
) {
    let mut keys: IndexMap<String, (FieldType, usize)> = IndexMap::new();
    for item in arr {
        if let Some(obj) = item.as_object() {
            for (k, v) in obj {
                let sub_hint = format!("{item_name}{}", to_pascal_case(k));
                let ty = infer_type(v, &sub_hint, defs);
                keys.entry(k.clone())
                    .and_modify(|(existing, count)| {
                        *count += 1;
                        *existing = unify_types(existing.clone(), ty.clone());
                    })
                    .or_insert((ty, 1));
            }
        }
    }
    let total = arr.len();
    let fields: Vec<(String, FieldType)> = keys
        .into_iter()
        .map(|(k, (ty, count))| {
            let final_ty = if count < total && !matches!(ty, FieldType::Optional(_)) {
                FieldType::Optional(Box::new(ty))
            } else {
                ty
            };
            (k, final_ty)
        })
        .collect();
    defs.insert(item_name.to_string(), fields);
}

fn unify_types(a: FieldType, b: FieldType) -> FieldType {
    if a == b {
        return a;
    }
    match (a, b) {
        (FieldType::Null, other) | (other, FieldType::Null) => {
            if matches!(other, FieldType::Optional(_)) {
                other
            } else {
                FieldType::Optional(Box::new(other))
            }
        }
        (FieldType::Int, FieldType::Float) | (FieldType::Float, FieldType::Int) => FieldType::Float,
        (FieldType::Optional(inner), other) | (other, FieldType::Optional(inner)) => {
            let unified = unify_types(*inner, other);
            if matches!(unified, FieldType::Optional(_)) {
                unified
            } else {
                FieldType::Optional(Box::new(unified))
            }
        }
        _ => FieldType::Any,
    }
}

fn render_ts(defs: &IndexMap<String, Vec<(String, FieldType)>>) -> String {
    let mut out = String::new();
    for (name, fields) in defs.iter().rev() {
        out.push_str(&format!("export interface {name} {{\n"));
        for (k, ty) in fields {
            let opt = matches!(ty, FieldType::Optional(_));
            let base = unwrap_opt(ty);
            let ts_key = if is_ident(k) {
                k.clone()
            } else {
                format!("{k:?}")
            };
            out.push_str(&format!(
                "  {ts_key}{}: {};\n",
                if opt { "?" } else { "" },
                ts_type(base)
            ));
        }
        out.push_str("}\n\n");
    }
    out.trim_end().to_string()
}

fn ts_type(ty: &FieldType) -> String {
    match ty {
        FieldType::String => "string".to_string(),
        FieldType::Int | FieldType::Float => "number".to_string(),
        FieldType::Bool => "boolean".to_string(),
        FieldType::Null => "null".to_string(),
        FieldType::Any => "unknown".to_string(),
        FieldType::Optional(inner) => format!("{} | null", ts_type(inner)),
        FieldType::List(inner) => format!("{}[]", ts_type(inner)),
        FieldType::Struct(s) => s.clone(),
    }
}

fn render_zod(defs: &IndexMap<String, Vec<(String, FieldType)>>) -> String {
    let mut out = String::from("import { z } from \"zod\";\n\n");
    for (name, fields) in defs.iter().rev() {
        out.push_str(&format!("export const {name}Schema = z.object({{\n"));
        for (k, ty) in fields {
            let key = if is_ident(k) {
                k.clone()
            } else {
                format!("{k:?}")
            };
            out.push_str(&format!("  {key}: {},\n", zod_type(ty)));
        }
        out.push_str("});\n\n");
    }
    out.trim_end().to_string()
}

fn zod_type(ty: &FieldType) -> String {
    match ty {
        FieldType::String => "z.string()".to_string(),
        FieldType::Int => "z.number().int()".to_string(),
        FieldType::Float => "z.number()".to_string(),
        FieldType::Bool => "z.boolean()".to_string(),
        FieldType::Null => "z.null()".to_string(),
        FieldType::Any => "z.unknown()".to_string(),
        FieldType::Optional(inner) => format!("{}.nullable().optional()", zod_type(inner)),
        FieldType::List(inner) => format!("z.array({})", zod_type(inner)),
        FieldType::Struct(s) => format!("{s}Schema"),
    }
}

fn render_rust(defs: &IndexMap<String, Vec<(String, FieldType)>>) -> String {
    let mut out = String::from("use serde::{Deserialize, Serialize};\n\n");
    for (name, fields) in defs.iter().rev() {
        out.push_str("#[derive(Debug, Clone, Serialize, Deserialize)]\n");
        out.push_str(&format!("pub struct {name} {{\n"));
        for (k, ty) in fields {
            let snake = to_snake_case(k);
            if snake != *k {
                out.push_str(&format!("    #[serde(rename = \"{k}\")]\n"));
            }
            out.push_str(&format!("    pub {snake}: {},\n", rust_type(ty)));
        }
        out.push_str("}\n\n");
    }
    out.trim_end().to_string()
}

fn rust_type(ty: &FieldType) -> String {
    match ty {
        FieldType::String => "String".to_string(),
        FieldType::Int => "i64".to_string(),
        FieldType::Float => "f64".to_string(),
        FieldType::Bool => "bool".to_string(),
        FieldType::Null | FieldType::Any => "serde_json::Value".to_string(),
        FieldType::Optional(inner) => format!("Option<{}>", rust_type(inner)),
        FieldType::List(inner) => format!("Vec<{}>", rust_type(inner)),
        FieldType::Struct(s) => s.clone(),
    }
}

fn render_go(defs: &IndexMap<String, Vec<(String, FieldType)>>) -> String {
    let mut out = String::new();
    for (name, fields) in defs.iter().rev() {
        out.push_str(&format!("type {name} struct {{\n"));
        for (k, ty) in fields {
            let go_name = to_pascal_case(k);
            out.push_str(&format!("\t{go_name} {} `json:\"{k}\"`\n", go_type(ty)));
        }
        out.push_str("}\n\n");
    }
    out.trim_end().to_string()
}

fn go_type(ty: &FieldType) -> String {
    match ty {
        FieldType::String => "string".to_string(),
        FieldType::Int => "int64".to_string(),
        FieldType::Float => "float64".to_string(),
        FieldType::Bool => "bool".to_string(),
        FieldType::Null | FieldType::Any => "any".to_string(),
        FieldType::Optional(inner) => format!("*{}", go_type(inner)),
        FieldType::List(inner) => format!("[]{}", go_type(inner)),
        FieldType::Struct(s) => s.clone(),
    }
}

fn render_pydantic(defs: &IndexMap<String, Vec<(String, FieldType)>>) -> String {
    let mut out = String::from("from typing import Any\nfrom pydantic import BaseModel\n\n");
    for (name, fields) in defs.iter().rev() {
        out.push_str(&format!("class {name}(BaseModel):\n"));
        if fields.is_empty() {
            out.push_str("    pass\n\n");
            continue;
        }
        for (k, ty) in fields {
            out.push_str(&format!("    {k}: {}\n", py_type(ty)));
        }
        out.push('\n');
    }
    out.trim_end().to_string()
}

fn py_type(ty: &FieldType) -> String {
    match ty {
        FieldType::String => "str".to_string(),
        FieldType::Int => "int".to_string(),
        FieldType::Float => "float".to_string(),
        FieldType::Bool => "bool".to_string(),
        FieldType::Null => "None".to_string(),
        FieldType::Any => "Any".to_string(),
        FieldType::Optional(inner) => format!("{} | None = None", py_type(inner)),
        FieldType::List(inner) => format!("list[{}]", py_type(inner)),
        FieldType::Struct(s) => s.clone(),
    }
}

fn render_mo(defs: &IndexMap<String, Vec<(String, FieldType)>>) -> String {
    let mut out = String::new();
    for (name, fields) in defs.iter().rev() {
        out.push_str(&format!("struct {name}\n"));
        for (k, ty) in fields {
            out.push_str(&format!("  {}: {}\n", to_snake_case(k), mo_type(ty)));
        }
        out.push_str("end\n\n");
    }
    out.trim_end().to_string()
}

fn mo_type(ty: &FieldType) -> String {
    match ty {
        FieldType::String => "Text".to_string(),
        FieldType::Int => "Int".to_string(),
        FieldType::Float => "Float".to_string(),
        FieldType::Bool => "Bool".to_string(),
        FieldType::Null | FieldType::Any => "Json.Value".to_string(),
        FieldType::Optional(inner) => format!("Option({})", mo_type(inner)),
        FieldType::List(inner) => format!("List({})", mo_type(inner)),
        FieldType::Struct(s) => s.clone(),
    }
}

fn unwrap_opt(ty: &FieldType) -> &FieldType {
    match ty {
        FieldType::Optional(inner) => inner.as_ref(),
        other => other,
    }
}

fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_' || first == '$')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn to_pascal_case(s: &str) -> String {
    let mut out = String::new();
    let mut cap = true;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            if cap {
                out.push(ch.to_ascii_uppercase());
                cap = false;
            } else {
                out.push(ch);
            }
        } else {
            cap = true;
        }
    }
    if out.is_empty() {
        "Response".to_string()
    } else {
        out
    }
}

fn to_snake_case(s: &str) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if i > 0 && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else if ch.is_ascii_alphanumeric() {
            out.push(ch);
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    if out.is_empty() {
        "field".to_string()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn generates_types_in_all_six_languages() {
        let sample = json!({
            "studentId": "001001",
            "gpa": 3.85,
            "enrolled": true,
            "courses": [{"code": "CS101", "credits": 3}]
        });
        let ts = generate_types(&sample, "StudentProfile", TypeGenLang::Ts);
        let zod = generate_types(&sample, "StudentProfile", TypeGenLang::Zod);
        let rs = generate_types(&sample, "StudentProfile", TypeGenLang::Rust);
        let go = generate_types(&sample, "StudentProfile", TypeGenLang::Go);
        let py = generate_types(&sample, "StudentProfile", TypeGenLang::Pydantic);
        let mo = generate_types(&sample, "StudentProfile", TypeGenLang::Mo);

        assert!(ts.contains("export interface StudentProfile"));
        assert!(zod.contains("z.object("));
        assert!(rs.contains("pub struct StudentProfile"));
        assert!(go.contains("type StudentProfile struct"));
        assert!(py.contains("class StudentProfile(BaseModel):"));
        assert!(mo.contains("struct StudentProfile") && mo.contains("end"));
    }
}
