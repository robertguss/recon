use crate::error::{ContractError, Result};
use crate::odcs::{OdcsDocument, parse_odcs_yaml};
use crate::openapi::parse_openapi_doc;
use recon_core::Workspace;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

/// Classification of an API or schema change between Git branches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BranchChangeSeverity {
    /// Removing an endpoint/operation, changing signature, removing required property, or narrowing types.
    Breaking,
    /// Removing an environment key or contract file without direct operation match.
    Warning,
    /// Adding an endpoint, optional property, or new env key.
    NonBreaking,
}

/// Collection `.http` endpoint change compared to `base_ref`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointBranchChange {
    /// `removed`, `added`, or `modified`.
    pub kind: String,
    /// HTTP method.
    pub method: String,
    /// Request URL pattern.
    pub url: String,
    /// Request display title.
    pub name: String,
    /// Severity classification.
    pub severity: BranchChangeSeverity,
    /// Human explanation.
    pub detail: String,
}

/// ODCS / OpenAPI contract change compared to `base_ref`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractBranchChange {
    /// Contract file path relative to workspace root.
    pub file: String,
    /// Schema/object/path target identifier.
    pub target: String,
    /// Severity classification.
    pub severity: BranchChangeSeverity,
    /// Explanation.
    pub detail: String,
}

/// Environment key presence delta (keys only; secret values are never read or exposed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvVarBranchChange {
    /// Environment name (`local`, `staging`, `prod`).
    pub env: String,
    /// Variable key name.
    pub key: String,
    /// `added` or `removed`.
    pub status: String,
    /// Severity classification.
    pub severity: BranchChangeSeverity,
}

/// Current Git repository status summary for `workspace_root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitRepoStatus {
    /// True if `workspace_root` resides inside a valid Git working tree.
    pub is_git_repo: bool,
    /// Current branch name (`HEAD` when detached or empty if not a git repo).
    pub branch: String,
    /// Short HEAD SHA when commits exist.
    pub head_short: Option<String>,
    /// Modified/untracked files relative to workspace (filtered by `git status --porcelain`).
    pub dirty_files: Vec<String>,
}

/// Complete Git branch comparison report (`base_ref` -> current working tree).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchDiffReport {
    /// Git base ref compared against (e.g. `origin/main` or `HEAD~1`).
    pub base_ref: String,
    /// Current Git branch label.
    pub current_branch: String,
    /// Current short commit SHA if available.
    pub head_short: Option<String>,
    /// Count of `Breaking` findings.
    pub breaking_count: usize,
    /// Count of `Warning` findings.
    pub warning_count: usize,
    /// Count of `NonBreaking` findings.
    pub non_breaking_count: usize,
    /// Changes across `.http` request collections.
    pub endpoint_changes: Vec<EndpointBranchChange>,
    /// Changes across ODCS / OpenAPI contracts.
    pub contract_changes: Vec<ContractBranchChange>,
    /// Key-only changes across `environments/*.toml`.
    pub env_changes: Vec<EnvVarBranchChange>,
}

fn run_git_bytes(cwd: &Path, args: &[&str]) -> std::result::Result<Vec<u8>, String> {
    let out = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .output()
        .map_err(|e| format!("failed launching `git`: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() {
            format!("git {} exited with {}", args.join(" "), out.status)
        } else {
            err
        });
    }
    Ok(out.stdout)
}

fn run_git_text(cwd: &Path, args: &[&str]) -> std::result::Result<String, String> {
    let bytes = run_git_bytes(cwd, args)?;
    Ok(String::from_utf8_lossy(&bytes).to_string())
}

/// Inspects current Git branch, HEAD SHA, and dirty working tree paths without mutating anything.
#[must_use]
pub fn read_git_status(workspace_root: &Path) -> GitRepoStatus {
    let Ok(in_tree) = run_git_text(workspace_root, &["rev-parse", "--is-inside-work-tree"]) else {
        return GitRepoStatus {
            is_git_repo: false,
            branch: String::new(),
            head_short: None,
            dirty_files: Vec::new(),
        };
    };
    if in_tree.trim() != "true" {
        return GitRepoStatus {
            is_git_repo: false,
            branch: String::new(),
            head_short: None,
            dirty_files: Vec::new(),
        };
    }

    let branch = run_git_text(workspace_root, &["rev-parse", "--abbrev-ref", "HEAD"])
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "HEAD".to_string());
    let head_short = run_git_text(workspace_root, &["rev-parse", "--short", "HEAD"])
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let dirty_files = run_git_text(workspace_root, &["status", "--porcelain", "."])
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim_end();
            trimmed.get(3..).map(|p| p.trim().to_string())
        })
        .collect();

    GitRepoStatus {
        is_git_repo: true,
        branch,
        head_short,
        dirty_files,
    }
}

fn is_relevant_workspace_file(rel: &str) -> bool {
    let lc = rel.to_ascii_lowercase();
    lc == ".recon.toml"
        || lc.ends_with(".http")
        || lc.ends_with(".odcs.yaml")
        || lc.ends_with(".odcs.yml")
        || (lc.starts_with("environments/") && lc.ends_with(".toml"))
        || ((lc.contains("openapi") || lc.starts_with("contracts/"))
            && (lc.ends_with(".yaml") || lc.ends_with(".yml") || lc.ends_with(".json")))
}

/// Computes a read-only API/collection/contract/env diff from `<base_ref>` to the current workspace.
pub fn compute_branch_diff(workspace_root: &Path, base_ref: &str) -> Result<BranchDiffReport> {
    let base_trimmed = base_ref.trim();
    if base_trimmed.is_empty() {
        return Err(ContractError::InvalidContract(
            "base_ref cannot be empty".to_string(),
        ));
    }

    let git_status = read_git_status(workspace_root);
    if !git_status.is_git_repo {
        return Err(ContractError::InvalidContract(format!(
            "`{}` is not inside a Git repository",
            workspace_root.display()
        )));
    }

    run_git_text(
        workspace_root,
        &[
            "rev-parse",
            "--verify",
            &format!("{base_trimmed}^{{commit}}"),
        ],
    )
    .map_err(|e| {
        ContractError::InvalidContract(format!("invalid git base ref `{base_trimmed}`: {e}"))
    })?;

    let prefix_raw =
        run_git_text(workspace_root, &["rev-parse", "--show-prefix"]).unwrap_or_default();
    let prefix = prefix_raw.trim();

    let tree_out = run_git_text(
        workspace_root,
        &["ls-tree", "-r", "--name-only", base_trimmed],
    )
    .map_err(ContractError::InvalidContract)?;

    let temp_base = tempfile::tempdir().map_err(|e| ContractError::Io {
        path: "tempdir".to_string(),
        source: e,
    })?;
    let mut base_contracts: BTreeMap<String, String> = BTreeMap::new();

    for repo_path in tree_out.lines().map(str::trim).filter(|s| !s.is_empty()) {
        let ws_rel = if prefix.is_empty() {
            repo_path
        } else if let Some(stripped) = repo_path.strip_prefix(prefix) {
            stripped
        } else {
            continue;
        };
        if !is_relevant_workspace_file(ws_rel) {
            continue;
        }
        let Ok(content_bytes) = run_git_bytes(
            workspace_root,
            &["show", &format!("{base_trimmed}:{repo_path}")],
        ) else {
            continue;
        };
        let dst = temp_base.path().join(ws_rel);
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent).map_err(|e| ContractError::Io {
                path: parent.display().to_string(),
                source: e,
            })?;
        }
        std::fs::write(&dst, &content_bytes).map_err(|e| ContractError::Io {
            path: dst.display().to_string(),
            source: e,
        })?;
        if is_contract_path(ws_rel)
            && let Ok(txt) = String::from_utf8(content_bytes)
        {
            base_contracts.insert(ws_rel.to_string(), txt);
        }
    }

    let base_ws = if temp_base.path().join(".recon.toml").exists() {
        Workspace::load(temp_base.path()).ok()
    } else {
        None
    };
    let cur_ws = Workspace::load(workspace_root)
        .map_err(|e| ContractError::InvalidContract(format!("failed loading workspace: {e}")))?;

    let mut endpoint_changes = Vec::new();
    let mut contract_changes = Vec::new();
    let mut env_changes = Vec::new();

    compare_endpoints(base_ws.as_ref(), &cur_ws, &mut endpoint_changes);
    compare_env_keys(base_ws.as_ref(), &cur_ws, &mut env_changes);
    let cur_contracts = collect_current_contracts(workspace_root);
    compare_contracts(&base_contracts, &cur_contracts, &mut contract_changes);

    let mut breaking_count = 0usize;
    let mut warning_count = 0usize;
    let mut non_breaking_count = 0usize;
    for sev in endpoint_changes
        .iter()
        .map(|c| c.severity)
        .chain(contract_changes.iter().map(|c| c.severity))
        .chain(env_changes.iter().map(|c| c.severity))
    {
        match sev {
            BranchChangeSeverity::Breaking => breaking_count += 1,
            BranchChangeSeverity::Warning => warning_count += 1,
            BranchChangeSeverity::NonBreaking => non_breaking_count += 1,
        }
    }

    Ok(BranchDiffReport {
        base_ref: base_trimmed.to_string(),
        current_branch: git_status.branch,
        head_short: git_status.head_short,
        breaking_count,
        warning_count,
        non_breaking_count,
        endpoint_changes,
        contract_changes,
        env_changes,
    })
}

fn compare_endpoints(
    base_ws: Option<&Workspace>,
    cur_ws: &Workspace,
    out: &mut Vec<EndpointBranchChange>,
) {
    let base_reqs = base_ws.map(|w| w.requests.as_slice()).unwrap_or(&[]);
    let mut base_by_name: BTreeMap<String, &recon_core::RequestSpec> = BTreeMap::new();
    for r in base_reqs {
        base_by_name.insert(r.name.clone(), r);
    }
    let mut cur_by_name: BTreeMap<String, &recon_core::RequestSpec> = BTreeMap::new();
    for r in &cur_ws.requests {
        cur_by_name.insert(r.name.clone(), r);
    }

    for (name, old_r) in &base_by_name {
        match cur_by_name.get(name) {
            None => out.push(EndpointBranchChange {
                kind: "removed".to_string(),
                method: old_r.method.as_str().to_string(),
                url: old_r.url.clone(),
                name: name.clone(),
                severity: BranchChangeSeverity::Breaking,
                detail: format!(
                    "Endpoint `{name}` ({} {}) existed on base ref and was removed.",
                    old_r.method.as_str(),
                    old_r.url
                ),
            }),
            Some(new_r) => {
                if old_r.method != new_r.method || old_r.url != new_r.url {
                    out.push(EndpointBranchChange {
                        kind: "modified".to_string(),
                        method: new_r.method.as_str().to_string(),
                        url: new_r.url.clone(),
                        name: name.clone(),
                        severity: BranchChangeSeverity::Breaking,
                        detail: format!(
                            "Endpoint `{name}` signature changed: `{} {}` -> `{} {}`.",
                            old_r.method.as_str(),
                            old_r.url,
                            new_r.method.as_str(),
                            new_r.url
                        ),
                    });
                }
            }
        }
    }

    for (name, new_r) in &cur_by_name {
        if !base_by_name.contains_key(name) {
            out.push(EndpointBranchChange {
                kind: "added".to_string(),
                method: new_r.method.as_str().to_string(),
                url: new_r.url.clone(),
                name: name.clone(),
                severity: BranchChangeSeverity::NonBreaking,
                detail: format!(
                    "New endpoint `{name}` (`{} {}`) added.",
                    new_r.method.as_str(),
                    new_r.url
                ),
            });
        }
    }
}

fn compare_env_keys(
    base_ws: Option<&Workspace>,
    cur_ws: &Workspace,
    out: &mut Vec<EnvVarBranchChange>,
) {
    let mut all_envs: BTreeSet<String> = BTreeSet::new();
    if let Some(bw) = base_ws {
        all_envs.extend(bw.environments.keys().cloned());
    }
    all_envs.extend(cur_ws.environments.keys().cloned());

    for env in all_envs {
        let base_keys: BTreeSet<&str> = base_ws
            .and_then(|w| w.environments.get(&env))
            .map(|e| e.variables.keys().map(String::as_str).collect())
            .unwrap_or_default();
        let cur_keys: BTreeSet<&str> = cur_ws
            .environments
            .get(&env)
            .map(|e| e.variables.keys().map(String::as_str).collect())
            .unwrap_or_default();

        for k in base_keys.difference(&cur_keys) {
            out.push(EnvVarBranchChange {
                env: env.clone(),
                key: (*k).to_string(),
                status: "removed".to_string(),
                severity: BranchChangeSeverity::Warning,
            });
        }
        for k in cur_keys.difference(&base_keys) {
            out.push(EnvVarBranchChange {
                env: env.clone(),
                key: (*k).to_string(),
                status: "added".to_string(),
                severity: BranchChangeSeverity::NonBreaking,
            });
        }
    }
}

fn is_contract_path(rel: &str) -> bool {
    let lc = rel.to_ascii_lowercase();
    lc.ends_with(".odcs.yaml")
        || lc.ends_with(".odcs.yml")
        || ((lc.contains("openapi") || lc.starts_with("contracts/"))
            && (lc.ends_with(".yaml") || lc.ends_with(".yml") || lc.ends_with(".json")))
}

fn collect_current_contracts(workspace_root: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Ok(walk) = std::fs::read_dir(workspace_root) else {
        return out;
    };
    let mut stack: Vec<std::path::PathBuf> = walk.flatten().map(|e| e.path()).collect();
    while let Some(path) = stack.pop() {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if matches!(name, ".git" | "target" | "node_modules" | ".recon") {
            continue;
        }
        if path.is_dir() {
            if let Ok(entries) = std::fs::read_dir(&path) {
                for e in entries.flatten() {
                    stack.push(e.path());
                }
            }
            continue;
        }
        if let Ok(rel) = path.strip_prefix(workspace_root) {
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if is_contract_path(&rel_str)
                && let Ok(txt) = std::fs::read_to_string(&path)
            {
                out.insert(rel_str, txt);
            }
        }
    }
    out
}

fn compare_contracts(
    base_files: &BTreeMap<String, String>,
    cur_files: &BTreeMap<String, String>,
    out: &mut Vec<ContractBranchChange>,
) {
    let all_files: BTreeSet<&str> = base_files
        .keys()
        .chain(cur_files.keys())
        .map(String::as_str)
        .collect();

    for file in all_files {
        match (base_files.get(file), cur_files.get(file)) {
            (Some(_), None) => out.push(ContractBranchChange {
                file: file.to_string(),
                target: file.to_string(),
                severity: BranchChangeSeverity::Breaking,
                detail: format!("Contract file `{file}` existed on base ref and was removed."),
            }),
            (None, Some(_)) => out.push(ContractBranchChange {
                file: file.to_string(),
                target: file.to_string(),
                severity: BranchChangeSeverity::NonBreaking,
                detail: format!("New contract file `{file}` added."),
            }),
            (Some(old_raw), Some(new_raw)) if old_raw != new_raw => {
                if let (Ok(old_odcs), Ok(new_odcs)) =
                    (parse_odcs_yaml(old_raw), parse_odcs_yaml(new_raw))
                {
                    compare_odcs_docs(file, &old_odcs, &new_odcs, out);
                } else if let (Ok(old_oa), Ok(new_oa)) =
                    (parse_openapi_doc(old_raw), parse_openapi_doc(new_raw))
                {
                    compare_openapi_docs(file, &old_oa, &new_oa, out);
                }
            }
            _ => {}
        }
    }
}

fn compare_odcs_docs(
    file: &str,
    old_doc: &OdcsDocument,
    new_doc: &OdcsDocument,
    out: &mut Vec<ContractBranchChange>,
) {
    for old_obj in &old_doc.schema {
        let Some(new_obj) = new_doc.schema.iter().find(|o| o.name == old_obj.name) else {
            out.push(ContractBranchChange {
                file: file.to_string(),
                target: old_obj.name.clone(),
                severity: BranchChangeSeverity::Breaking,
                detail: format!("ODCS object `{}` was removed.", old_obj.name),
            });
            continue;
        };
        for old_p in &old_obj.properties {
            let target = format!("{}.{}", old_obj.name, old_p.name);
            let Some(new_p) = new_obj.properties.iter().find(|p| p.name == old_p.name) else {
                out.push(ContractBranchChange {
                    file: file.to_string(),
                    target,
                    severity: BranchChangeSeverity::Breaking,
                    detail: format!("ODCS field `{}` removed.", old_p.name),
                });
                continue;
            };
            if old_p.logical_type != new_p.logical_type {
                out.push(ContractBranchChange {
                    file: file.to_string(),
                    target: target.clone(),
                    severity: BranchChangeSeverity::Breaking,
                    detail: format!(
                        "ODCS field `{}` logicalType changed: `{:?}` -> `{:?}`.",
                        old_p.name, old_p.logical_type, new_p.logical_type
                    ),
                });
            }
            if !old_p.required && new_p.required {
                out.push(ContractBranchChange {
                    file: file.to_string(),
                    target,
                    severity: BranchChangeSeverity::Breaking,
                    detail: format!("ODCS field `{}` became required.", old_p.name),
                });
            }
        }
        for new_p in &new_obj.properties {
            if !old_obj.properties.iter().any(|p| p.name == new_p.name) {
                let target = format!("{}.{}", new_obj.name, new_p.name);
                out.push(ContractBranchChange {
                    file: file.to_string(),
                    target,
                    severity: if new_p.required {
                        BranchChangeSeverity::Breaking
                    } else {
                        BranchChangeSeverity::NonBreaking
                    },
                    detail: format!(
                        "ODCS {} field `{}` added.",
                        if new_p.required {
                            "required"
                        } else {
                            "optional"
                        },
                        new_p.name
                    ),
                });
            }
        }
    }
}

fn compare_openapi_docs(
    file: &str,
    old_doc: &Value,
    new_doc: &Value,
    out: &mut Vec<ContractBranchChange>,
) {
    let old_paths = old_doc.get("paths").and_then(Value::as_object);
    let new_paths = new_doc.get("paths").and_then(Value::as_object);
    if let Some(op_map) = old_paths {
        for (path, old_methods_val) in op_map {
            let Some(new_methods_val) = new_paths.and_then(|m| m.get(path)) else {
                out.push(ContractBranchChange {
                    file: file.to_string(),
                    target: path.clone(),
                    severity: BranchChangeSeverity::Breaking,
                    detail: format!("OpenAPI path `{path}` removed."),
                });
                continue;
            };
            if let Some(old_m_obj) = old_methods_val.as_object() {
                let new_m_obj = new_methods_val.as_object();
                for m in old_m_obj.keys() {
                    if !new_m_obj.is_some_and(|nm| nm.contains_key(m)) {
                        out.push(ContractBranchChange {
                            file: file.to_string(),
                            target: format!("{} {}", m.to_ascii_uppercase(), path),
                            severity: BranchChangeSeverity::Breaking,
                            detail: format!(
                                "OpenAPI operation `{} {path}` removed.",
                                m.to_ascii_uppercase()
                            ),
                        });
                    }
                }
            }
        }
    }
    if let Some(np_map) = new_paths {
        for path in np_map.keys() {
            if !old_paths.is_some_and(|m| m.contains_key(path)) {
                out.push(ContractBranchChange {
                    file: file.to_string(),
                    target: path.clone(),
                    severity: BranchChangeSeverity::NonBreaking,
                    detail: format!("OpenAPI path `{path}` added."),
                });
            }
        }
    }
}

/// Renders a clean GitHub PR Markdown summary for [`BranchDiffReport`].
#[must_use]
pub fn render_branch_diff_markdown(report: &BranchDiffReport) -> String {
    let mut md = String::new();
    let head = report.head_short.as_deref().unwrap_or("working-tree");
    let _ = writeln!(
        md,
        "### Recon Branch API Diff (`{}` -> `{}` @ `{head}`)\n",
        report.base_ref, report.current_branch
    );
    let _ = writeln!(
        md,
        "- **Breaking:** {} | **Warnings:** {} | **Non-Breaking Additions:** {}\n",
        report.breaking_count, report.warning_count, report.non_breaking_count
    );

    if report.endpoint_changes.is_empty()
        && report.contract_changes.is_empty()
        && report.env_changes.is_empty()
    {
        md.push_str(
            "No `.http` endpoint, ODCS/OpenAPI contract, or environment key changes detected.\n",
        );
        return md;
    }

    if !report.endpoint_changes.is_empty() {
        md.push_str("#### `.http` Collection Changes\n| Severity | Type | Endpoint | Detail |\n| --- | --- | --- | --- |\n");
        for c in &report.endpoint_changes {
            let sev = severity_badge(c.severity);
            let _ = writeln!(
                md,
                "| {sev} | `{}` | `{} {}` ({}) | {} |",
                c.kind, c.method, c.url, c.name, c.detail
            );
        }
        md.push('\n');
    }

    if !report.contract_changes.is_empty() {
        md.push_str("#### ODCS / OpenAPI Contract Changes\n| Severity | File | Target | Detail |\n| --- | --- | --- | --- |\n");
        for c in &report.contract_changes {
            let sev = severity_badge(c.severity);
            let _ = writeln!(
                md,
                "| {sev} | `{}` | `{}` | {} |",
                c.file, c.target, c.detail
            );
        }
        md.push('\n');
    }

    if !report.env_changes.is_empty() {
        md.push_str("#### Environment Variable Key Deltas (Values Redacted)\n| Severity | Env | Key | Status |\n| --- | --- | --- | --- |\n");
        for c in &report.env_changes {
            let sev = severity_badge(c.severity);
            let _ = writeln!(md, "| {sev} | `{}` | `{}` | `{}` |", c.env, c.key, c.status);
        }
    }

    md
}

const fn severity_badge(sev: BranchChangeSeverity) -> &'static str {
    match sev {
        BranchChangeSeverity::Breaking => "BREAKING",
        BranchChangeSeverity::Warning => "WARNING",
        BranchChangeSeverity::NonBreaking => "ADDED",
    }
}
