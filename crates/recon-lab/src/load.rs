use crate::error::{LabError, Result};
use hdrhistogram::Histogram;
use recon_airlock::{inspect_outbound, scrub_text_secrets};
use recon_core::{EnvironmentSpec, RequestSpec, template};
use recon_wire::WireClient;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// Parameters controlling bounded concurrency micro-load SLA benchmarking.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoadConfig {
    /// Maximum simultaneous in-flight HTTP requests.
    pub concurrency: usize,
    /// Fixed number of requests to fire (defaults to `50` when neither `total_requests` nor `duration_secs` is set).
    #[serde(default)]
    pub total_requests: Option<usize>,
    /// Optional fixed test duration in seconds (used when `total_requests` is `None`).
    #[serde(default)]
    pub duration_secs: Option<u64>,
    /// Optional pacing rate limit across all workers (requests/second).
    #[serde(default)]
    pub target_rps: Option<f64>,
    /// Optional p99 latency SLA ceiling in milliseconds.
    #[serde(default)]
    pub p99_budget_ms: Option<f64>,
    /// Optional error rate SLA ceiling in `[0.0, 1.0]`.
    #[serde(default)]
    pub max_error_rate: Option<f64>,
}

impl Default for LoadConfig {
    fn default() -> Self {
        Self {
            concurrency: 10,
            total_requests: Some(50),
            duration_secs: None,
            target_rps: None,
            p99_budget_ms: None,
            max_error_rate: None,
        }
    }
}

/// Complete `HdrHistogram` percentile report & SLA verdict returned by [`run_load_test`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoadReport {
    /// Request display title.
    pub request_name: String,
    /// Target environment label.
    pub env_name: String,
    /// HTTP verb.
    pub method: String,
    /// Secret-scrubbed target URL.
    pub url: String,
    /// Total requests completed.
    pub total_requests: u64,
    /// Requests with HTTP `< 400` and passing assertions.
    pub succeeded: u64,
    /// Transport errors, HTTP `>= 400` responses, or failed assertions.
    pub failed: u64,
    /// Fraction `failed / total_requests` in `[0.0, 1.0]`.
    pub error_rate: f64,
    /// Total wall duration in seconds.
    pub elapsed_secs: f64,
    /// Achieved requests per second (`total_requests / elapsed_secs`).
    pub achieved_rps: f64,
    /// Minimum observed latency (milliseconds).
    pub min_ms: f64,
    /// Arithmetic mean latency (milliseconds).
    pub mean_ms: f64,
    /// 50th percentile latency (milliseconds).
    pub p50_ms: f64,
    /// 90th percentile latency (milliseconds).
    pub p90_ms: f64,
    /// 95th percentile latency (milliseconds).
    pub p95_ms: f64,
    /// 99th percentile latency (milliseconds).
    pub p99_ms: f64,
    /// 99.9th percentile latency (milliseconds).
    pub p999_ms: f64,
    /// Maximum observed latency (milliseconds).
    pub max_ms: f64,
    /// Histogram of HTTP status codes (`0` represents socket/timeout error).
    pub status_counts: BTreeMap<u16, u64>,
    /// True if all configured SLA gates passed.
    pub sla_passed: bool,
    /// Exact SLA breach explanations when `sla_passed == false`.
    pub sla_failures: Vec<String>,
    /// Always `true` on returned report because Outbound Secret Firewall runs pre-flight at request 0.
    pub firewall_cleared: bool,
}

struct SampleOutcome {
    latency_us: u64,
    status: u16,
    ok: bool,
}

/// Runs a pre-flight Outbound Secret Firewall clearance ONCE before spawning bounded workers,
/// records microsecond request latencies into an `HdrHistogram`, and evaluates SLA gates.
pub async fn run_load_test(
    req: &RequestSpec,
    env: Option<&EnvironmentSpec>,
    config: &LoadConfig,
    wire: &WireClient,
) -> Result<LoadReport> {
    if config.concurrency == 0 {
        return Err(LabError::Parse("load concurrency must be >= 1".to_string()));
    }

    let (resolved, taints) = template::resolve_request(req, env, None)?;
    // Pre-flight firewall check BEFORE dispatching a single TCP packet!
    let cleared_template = inspect_outbound(resolved.clone(), taints.clone())?;
    let safe_url = scrub_text_secrets(&resolved.url, &taints).0;

    let mut hist = Histogram::<u64>::new_with_bounds(1, 3_600_000_000, 3)
        .map_err(|e| LabError::Parse(format!("failed creating latency histogram: {e}")))?;

    let mut status_counts: BTreeMap<u16, u64> = BTreeMap::new();
    let mut total_requests = 0u64;
    let mut succeeded = 0u64;
    let mut failed = 0u64;

    let bench_start = Instant::now();
    let assertions = Arc::new(req.assertions.clone());
    let target_rps = config.target_rps.filter(|r| *r > 0.0 && r.is_finite());

    match (config.total_requests, config.duration_secs) {
        (Some(count), _) if count > 0 => {
            let sem = Arc::new(Semaphore::new(config.concurrency));
            let mut join_set: JoinSet<SampleOutcome> = JoinSet::new();

            for idx in 0..count {
                if let Some(rps) = target_rps {
                    let scheduled = bench_start + Duration::from_secs_f64((idx as f64) / rps);
                    let now = Instant::now();
                    if scheduled > now {
                        tokio::time::sleep(scheduled - now).await;
                    }
                }
                let permit = Arc::clone(&sem)
                    .acquire_owned()
                    .await
                    .map_err(|e| LabError::Parse(format!("semaphore closed: {e}")))?;
                let cleared = cleared_template.clone();
                let wire_c = wire.clone();
                let asserts_c = Arc::clone(&assertions);
                join_set.spawn(async move {
                    let _guard = permit;
                    execute_sample(&wire_c, cleared, &asserts_c).await
                });
            }

            while let Some(res) = join_set.join_next().await {
                if let Ok(sample) = res {
                    record_sample(
                        &sample,
                        &mut hist,
                        &mut status_counts,
                        &mut total_requests,
                        &mut succeeded,
                        &mut failed,
                    );
                }
            }
        }
        (_, Some(secs)) if secs > 0 => {
            let stop_flag = Arc::new(AtomicBool::new(false));
            let pace_seq = Arc::new(AtomicU64::new(0));
            let deadline = bench_start + Duration::from_secs(secs);
            let mut join_set: JoinSet<Vec<SampleOutcome>> = JoinSet::new();

            for _ in 0..config.concurrency {
                let stop_c = Arc::clone(&stop_flag);
                let seq_c = Arc::clone(&pace_seq);
                let cleared_c = cleared_template.clone();
                let wire_c = wire.clone();
                let asserts_c = Arc::clone(&assertions);

                join_set.spawn(async move {
                    let mut local_samples = Vec::new();
                    while !stop_c.load(Ordering::Relaxed) && Instant::now() < deadline {
                        if let Some(rps) = target_rps {
                            let idx = seq_c.fetch_add(1, Ordering::Relaxed);
                            let scheduled =
                                bench_start + Duration::from_secs_f64((idx as f64) / rps);
                            if scheduled >= deadline {
                                break;
                            }
                            let now = Instant::now();
                            if scheduled > now {
                                tokio::time::sleep(scheduled - now).await;
                            }
                        }
                        if Instant::now() >= deadline {
                            break;
                        }
                        let sample = execute_sample(&wire_c, cleared_c.clone(), &asserts_c).await;
                        local_samples.push(sample);
                    }
                    stop_c.store(true, Ordering::Relaxed);
                    local_samples
                });
            }

            while let Some(res) = join_set.join_next().await {
                if let Ok(samples) = res {
                    for sample in samples {
                        record_sample(
                            &sample,
                            &mut hist,
                            &mut status_counts,
                            &mut total_requests,
                            &mut succeeded,
                            &mut failed,
                        );
                    }
                }
            }
        }
        _ => {
            let default_count = 50usize;
            let sem = Arc::new(Semaphore::new(config.concurrency));
            let mut join_set: JoinSet<SampleOutcome> = JoinSet::new();
            for idx in 0..default_count {
                if let Some(rps) = target_rps {
                    let scheduled = bench_start + Duration::from_secs_f64((idx as f64) / rps);
                    let now = Instant::now();
                    if scheduled > now {
                        tokio::time::sleep(scheduled - now).await;
                    }
                }
                let permit = Arc::clone(&sem)
                    .acquire_owned()
                    .await
                    .map_err(|e| LabError::Parse(format!("semaphore closed: {e}")))?;
                let cleared = cleared_template.clone();
                let wire_c = wire.clone();
                let asserts_c = Arc::clone(&assertions);
                join_set.spawn(async move {
                    let _guard = permit;
                    execute_sample(&wire_c, cleared, &asserts_c).await
                });
            }
            while let Some(res) = join_set.join_next().await {
                if let Ok(sample) = res {
                    record_sample(
                        &sample,
                        &mut hist,
                        &mut status_counts,
                        &mut total_requests,
                        &mut succeeded,
                        &mut failed,
                    );
                }
            }
        }
    }

    let elapsed_secs = bench_start.elapsed().as_secs_f64().max(1e-6);
    let achieved_rps = (total_requests as f64) / elapsed_secs;
    let error_rate = if total_requests == 0 {
        0.0
    } else {
        (failed as f64) / (total_requests as f64)
    };

    let (min_ms, mean_ms, p50_ms, p90_ms, p95_ms, p99_ms, p999_ms, max_ms) = if hist.is_empty() {
        (0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
    } else {
        (
            (hist.min() as f64) / 1_000.0,
            hist.mean() / 1_000.0,
            (hist.value_at_percentile(50.0) as f64) / 1_000.0,
            (hist.value_at_percentile(90.0) as f64) / 1_000.0,
            (hist.value_at_percentile(95.0) as f64) / 1_000.0,
            (hist.value_at_percentile(99.0) as f64) / 1_000.0,
            (hist.value_at_percentile(99.9) as f64) / 1_000.0,
            (hist.max() as f64) / 1_000.0,
        )
    };

    let mut sla_failures = Vec::new();
    if let Some(budget_ms) = config.p99_budget_ms
        && p99_ms > budget_ms
    {
        sla_failures.push(format!(
            "p99 latency {p99_ms:.2}ms exceeded budget {budget_ms:.2}ms"
        ));
    }
    if let Some(max_err) = config.max_error_rate
        && error_rate > max_err
    {
        sla_failures.push(format!(
            "error rate {:.2}% exceeded threshold {:.2}%",
            error_rate * 100.0,
            max_err * 100.0
        ));
    }

    Ok(LoadReport {
        request_name: req.name.clone(),
        env_name: resolved.env_name,
        method: resolved.method.as_str().to_string(),
        url: safe_url,
        total_requests,
        succeeded,
        failed,
        error_rate,
        elapsed_secs,
        achieved_rps,
        min_ms,
        mean_ms,
        p50_ms,
        p90_ms,
        p95_ms,
        p99_ms,
        p999_ms,
        max_ms,
        status_counts,
        sla_passed: sla_failures.is_empty(),
        sla_failures,
        firewall_cleared: true,
    })
}

async fn execute_sample(
    wire: &WireClient,
    cleared: recon_airlock::FirewallClearedRequest,
    assertions: &[recon_core::AssertionSpec],
) -> SampleOutcome {
    let t0 = Instant::now();
    match Box::pin(wire.send(cleared, assertions)).await {
        Ok(resp) => {
            let latency_us = t0.elapsed().as_micros().clamp(1, 3_600_000_000) as u64;
            let asserts_ok = resp.assertions.iter().all(|a| a.passed);
            let ok = resp.status < 400 && asserts_ok;
            SampleOutcome {
                latency_us,
                status: resp.status,
                ok,
            }
        }
        Err(_) => {
            let latency_us = t0.elapsed().as_micros().clamp(1, 3_600_000_000) as u64;
            SampleOutcome {
                latency_us,
                status: 0,
                ok: false,
            }
        }
    }
}

fn record_sample(
    sample: &SampleOutcome,
    hist: &mut Histogram<u64>,
    status_counts: &mut BTreeMap<u16, u64>,
    total_requests: &mut u64,
    succeeded: &mut u64,
    failed: &mut u64,
) {
    let _ = hist.record(sample.latency_us);
    *status_counts.entry(sample.status).or_insert(0) += 1;
    *total_requests += 1;
    if sample.ok {
        *succeeded += 1;
    } else {
        *failed += 1;
    }
}
