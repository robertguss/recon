use crate::error::{ProtoError, Result};
use recon_airlock::{
    ComplianceReceipt, MaskConfig, MaskEngine, inspect_outbound, scrub_response_for_ai,
};
use recon_core::{
    AuthConfig, BodySpec, EnvironmentSpec, HeaderEntry, HttpMethod, KeyValue, RequestSpec,
};
use recon_wire::WireClient;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const INTROSPECTION_QUERY: &str = r#"query ReconIntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      kind
      name
      description
      fields(includeDeprecated: true) {
        name
        description
        args {
          name
          type {
            kind
            name
            ofType {
              kind
              name
              ofType {
                kind
                name
                ofType {
                  kind
                  name
                }
              }
            }
          }
        }
        type {
          kind
          name
          ofType {
            kind
            name
            ofType {
              kind
              name
              ofType {
                kind
                name
              }
            }
          }
        }
      }
    }
  }
}"#;

/// Input payload for executing a GraphQL query or mutation via [`execute_graphql`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphQlRequest {
    /// GraphQL HTTP endpoint URL (`{{base_url}}/graphql` supported).
    pub url: String,
    /// GraphQL query or mutation document string.
    pub query: String,
    /// Optional JSON variables object.
    #[serde(default)]
    pub variables: Option<Value>,
    /// Optional GraphQL operation name.
    #[serde(default)]
    pub operation_name: Option<String>,
    /// Extra HTTP headers.
    #[serde(default)]
    pub headers: Vec<KeyValue>,
    /// Optional auth configuration.
    #[serde(default)]
    pub auth: AuthConfig,
    /// Request timeout in milliseconds.
    #[serde(default = "default_gql_timeout_ms")]
    pub timeout_ms: u64,
    /// Scrub GraphQL `data`, `errors`, `extensions`, and headers through `maskkeel` PII Airlock.
    #[serde(default)]
    pub airlock: bool,
}

fn default_gql_timeout_ms() -> u64 {
    15_000
}

/// Structured GraphQL execution outcome distinguishing transport HTTP errors from `errors[]` payloads.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphQlResponse {
    /// Upstream HTTP status code.
    pub status: u16,
    /// Total request latency in milliseconds.
    pub total_ms: f64,
    /// Returned GraphQL `data` field (`Value::Null` when absent).
    pub data: Value,
    /// Partial or fatal GraphQL `errors` array.
    pub errors: Vec<Value>,
    /// Optional GraphQL `extensions` object.
    pub extensions: Option<Value>,
    /// True if `errors` is non-empty or HTTP status >= 400.
    pub has_errors: bool,
    /// Airlock-filtered response headers.
    pub headers: Vec<HeaderEntry>,
    /// True when PII Airlock scrubbing was applied.
    pub airlocked: bool,
    /// Verifiable Airlock receipt.
    pub compliance_receipt: ComplianceReceipt,
}

/// Parameter descriptor on a discovered GraphQL query/mutation field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphQlArgInfo {
    /// Argument identifier.
    pub name: String,
    /// Formatted GraphQL type reference (e.g. `Int!`, `[String]`).
    pub arg_type: String,
}

/// Query or mutation operation metadata inferred from `__schema` introspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphQlFieldInfo {
    /// Field / operation identifier.
    pub name: String,
    /// Optional schema documentation comment.
    pub description: Option<String>,
    /// Formatted return GraphQL type.
    pub return_type: String,
    /// Field arguments.
    pub args: Vec<GraphQlArgInfo>,
}

/// Summary of a user-defined GraphQL type (`OBJECT`, `INPUT_OBJECT`, `ENUM`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphQlTypeInfo {
    /// Type name.
    pub name: String,
    /// Schema kind (`OBJECT`, `INPUT_OBJECT`, `ENUM`, ...).
    pub kind: String,
    /// Field names belonging to the type.
    pub fields: Vec<String>,
}

/// Parsed schema catalog produced by [`introspect_graphql`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphQlSchemaSummary {
    /// Root query type name (typically `Query`).
    pub query_type: Option<String>,
    /// Root mutation type name (`None` if read-only schema).
    pub mutation_type: Option<String>,
    /// Root subscription type name if present.
    pub subscription_type: Option<String>,
    /// Discovered root Query operations.
    pub queries: Vec<GraphQlFieldInfo>,
    /// Discovered root Mutation operations.
    pub mutations: Vec<GraphQlFieldInfo>,
    /// Non-builtin GraphQL object/input types discovered in the schema.
    pub types: Vec<GraphQlTypeInfo>,
    /// Resolved GraphQL endpoint URL queried.
    pub source: String,
}

/// Returns true if the leading non-comment operation keyword in `query` is `mutation`.
#[must_use]
pub fn query_is_mutation(query: &str) -> bool {
    let mut cleaned = String::with_capacity(query.len());
    for line in query.lines() {
        let trimmed = line.trim_start();
        if !trimmed.starts_with('#') {
            cleaned.push_str(trimmed);
            cleaned.push(' ');
        }
    }
    let first_word = cleaned
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .find(|s| !s.is_empty());
    first_word.is_some_and(|w| w.eq_ignore_ascii_case("mutation"))
}

/// Executes a GraphQL query/mutation over [`WireClient`], enforcing Outbound Secret Firewall clearance
/// and optional `maskkeel` Airlock scrubbing across partial `data` + `errors`.
pub async fn execute_graphql(
    workspace_root: Option<&std::path::Path>,
    gql: &GraphQlRequest,
    env: Option<&EnvironmentSpec>,
    wire: &WireClient,
    mask_engine: &MaskEngine,
    mask_config: &MaskConfig,
) -> Result<GraphQlResponse> {
    let payload = json!({
        "query": gql.query,
        "variables": gql.variables,
        "operationName": gql.operation_name,
    });
    let mut headers = gql.headers.clone();
    if !headers
        .iter()
        .any(|h| h.enabled && h.key.eq_ignore_ascii_case("content-type"))
    {
        headers.push(KeyValue::new("Content-Type", "application/json"));
    }

    let req_spec = RequestSpec {
        id: "graphql".to_string(),
        name: gql
            .operation_name
            .clone()
            .unwrap_or_else(|| "GraphQL Request".to_string()),
        method: HttpMethod::Post,
        url: gql.url.clone(),
        headers,
        auth: gql.auth.clone(),
        body: BodySpec::Json(payload.to_string()),
        timeout_ms: gql.timeout_ms.max(500),
        follow_redirects: true,
        ..RequestSpec::default()
    };

    let (resolved, taints) =
        crate::prepare_proto_request(workspace_root, &req_spec, env, Some(wire)).await?;
    let cleared = inspect_outbound(resolved, taints.clone())?;
    let resp = Box::pin(wire.send(cleared, &[])).await?;

    let airlocked = scrub_response_for_ai(
        &resp.headers,
        &resp.body_text,
        mask_engine,
        mask_config,
        &taints,
        "graphql",
        None,
    );

    let effective_body = if gql.airlock {
        airlocked.body.as_str()
    } else {
        resp.body_text.as_str()
    };
    let effective_headers = if gql.airlock {
        airlocked.headers.clone()
    } else {
        resp.headers.clone()
    };

    let parsed: Value = serde_json::from_str(effective_body).map_err(|e| {
        ProtoError::GraphQl(format!(
            "GraphQL HTTP {} returned non-JSON body: {e}",
            resp.status
        ))
    })?;

    let data = parsed.get("data").cloned().unwrap_or(Value::Null);
    let errors = parsed
        .get("errors")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let extensions = parsed.get("extensions").cloned();
    let has_errors = resp.status >= 400 || !errors.is_empty();

    Ok(GraphQlResponse {
        status: resp.status,
        total_ms: resp.waterfall.total_ms,
        data,
        errors,
        extensions,
        has_errors,
        headers: effective_headers,
        airlocked: gql.airlock,
        compliance_receipt: airlocked.receipt,
    })
}

/// Runs standard GraphQL `__schema` introspection against `url` and parses queries, mutations, and types.
pub async fn introspect_graphql(
    workspace_root: Option<&std::path::Path>,
    url: &str,
    headers: &[KeyValue],
    auth: &AuthConfig,
    env: Option<&EnvironmentSpec>,
    wire: &WireClient,
) -> Result<GraphQlSchemaSummary> {
    let gql = GraphQlRequest {
        url: url.to_string(),
        query: INTROSPECTION_QUERY.to_string(),
        variables: None,
        operation_name: Some("ReconIntrospectionQuery".to_string()),
        headers: headers.to_vec(),
        auth: auth.clone(),
        timeout_ms: default_gql_timeout_ms(),
        airlock: false,
    };

    let noop_engine = MaskEngine::new("introspect", None, 0);
    let resp = Box::pin(execute_graphql(
        workspace_root,
        &gql,
        env,
        wire,
        &noop_engine,
        &MaskConfig::default(),
    ))
    .await?;

    if resp.has_errors && resp.data.is_null() {
        return Err(ProtoError::GraphQl(format!(
            "introspection failed (HTTP {}): {:?}",
            resp.status, resp.errors
        )));
    }

    let schema = resp.data.get("__schema").ok_or_else(|| {
        ProtoError::GraphQl("introspection response missing `__schema`".to_string())
    })?;

    let query_type = schema
        .pointer("/queryType/name")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let mutation_type = schema
        .pointer("/mutationType/name")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let subscription_type = schema
        .pointer("/subscriptionType/name")
        .and_then(Value::as_str)
        .map(ToString::to_string);

    let mut type_map: BTreeMap<String, &Value> = BTreeMap::new();
    let mut custom_types = Vec::new();
    if let Some(arr) = schema.get("types").and_then(Value::as_array) {
        for ty in arr {
            let Some(name) = ty.get("name").and_then(Value::as_str) else {
                continue;
            };
            type_map.insert(name.to_string(), ty);
            if !name.starts_with("__") {
                let kind = ty
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or("OBJECT")
                    .to_string();
                let fields = ty
                    .get("fields")
                    .and_then(Value::as_array)
                    .map(|fs| {
                        fs.iter()
                            .filter_map(|f| f.get("name").and_then(Value::as_str))
                            .map(ToString::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                if query_type.as_deref() != Some(name) && mutation_type.as_deref() != Some(name) {
                    custom_types.push(GraphQlTypeInfo {
                        name: name.to_string(),
                        kind,
                        fields,
                    });
                }
            }
        }
    }

    let queries = query_type
        .as_deref()
        .and_then(|n| type_map.get(n))
        .map(|ty| parse_field_list(ty))
        .unwrap_or_default();
    let mutations = mutation_type
        .as_deref()
        .and_then(|n| type_map.get(n))
        .map(|ty| parse_field_list(ty))
        .unwrap_or_default();

    Ok(GraphQlSchemaSummary {
        query_type,
        mutation_type,
        subscription_type,
        queries,
        mutations,
        types: custom_types,
        source: url.to_string(),
    })
}

fn parse_field_list(type_obj: &Value) -> Vec<GraphQlFieldInfo> {
    let Some(fields) = type_obj.get("fields").and_then(Value::as_array) else {
        return Vec::new();
    };
    fields
        .iter()
        .filter_map(|f| {
            let name = f.get("name").and_then(Value::as_str)?.to_string();
            let description = f
                .get("description")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let return_type = f
                .get("type")
                .map(format_gql_type_ref)
                .unwrap_or_else(|| "Any".to_string());
            let args = f
                .get("args")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|a| {
                            Some(GraphQlArgInfo {
                                name: a.get("name").and_then(Value::as_str)?.to_string(),
                                arg_type: a
                                    .get("type")
                                    .map(format_gql_type_ref)
                                    .unwrap_or_else(|| "Any".to_string()),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            Some(GraphQlFieldInfo {
                name,
                description,
                return_type,
                args,
            })
        })
        .collect()
}

fn format_gql_type_ref(ty: &Value) -> String {
    let kind = ty.get("kind").and_then(Value::as_str).unwrap_or("");
    let name = ty.get("name").and_then(Value::as_str);
    let inner = ty.get("ofType");
    match kind {
        "NON_NULL" => format!("{}!", inner.map(format_gql_type_ref).unwrap_or_default()),
        "LIST" => format!("[{}]", inner.map(format_gql_type_ref).unwrap_or_default()),
        _ => name.unwrap_or("Unknown").to_string(),
    }
}
