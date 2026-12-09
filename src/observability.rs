use super::*;
use axum::http::header;
use std::collections::BTreeSet;

pub async fn metrics(State(m): State<Arc<Manager>>) -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        format!("{}{}", m.console.metrics(), m.auth.metrics.render()),
    )
}
pub async fn results(
    State(m): State<Arc<Manager>>,
    Query(q): Query<ResultQuery>,
) -> Result<Json<Value>, ApiError> {
    let mut page = m.console.results(q)?;
    // /results stays a public aggregate, but private worker ids are masked so the
    // public listing never reveals someone else's fleet topology (plan W3).
    let registry = m.auth.workers.clone();
    for item in &mut page.items {
        if registry
            .get(&item.worker_id)
            .is_some_and(|r| !r.is_public())
        {
            item.worker_id.clear();
        }
    }
    let stamps = stamps_for(
        &m,
        page.items.iter().map(|item| item.job_id.clone()).collect(),
    )
    .await?;
    // The projection may carry a runtime stamp already (target wire) or omit it
    // (pinned projection); the manager recomputes the authoritative stamp from
    // the durable record and writes it as an additive field, leaving every
    // existing field untouched.
    let mut page = serde_json::to_value(&page).map_err(ApiError::bad)?;
    for item in page["items"].as_array_mut().into_iter().flatten() {
        let stamp = item["job_id"].as_str().and_then(|id| stamps.get(id));
        item["runtime"] = stamp_value(stamp);
    }
    Ok(Json(page))
}
/// One lookup per distinct job id, taken from the durable record so the version
/// observed by the evaluator survives the console projection.
async fn stamps_for(
    m: &Arc<Manager>,
    ids: Vec<String>,
) -> Result<BTreeMap<String, runtimes::Stamp>, ApiError> {
    m.store
        .tx(move |s| {
            Ok(ids
                .iter()
                .filter_map(|id| s.jobs.get(id).map(|job| (id.clone(), runtimes::stamp(job))))
                .collect())
        })
        .await
}
fn stamp_value(stamp: Option<&runtimes::Stamp>) -> Value {
    json!({
        "id": stamp.map(|s| s.id.clone()).unwrap_or_else(|| runtimes::UNATTRIBUTED.to_string()),
        "version": stamp.and_then(|s| s.version.clone()),
    })
}
/// `group_by` is not part of the protocol's LeaderboardQuery yet, so it is read
/// as a separate query part instead of forking the wire type.
#[derive(Deserialize, Default)]
pub struct GroupBy {
    pub group_by: Option<String>,
}
pub async fn leaderboard(
    State(m): State<Arc<Manager>>,
    Query(q): Query<LeaderboardQuery>,
    Query(group): Query<GroupBy>,
) -> Result<Json<Value>, ApiError> {
    // `backend` is the historical grouping and keeps its shape; the runtime
    // identity/version/status columns are added on top of both groupings.
    let runtime_grouped = match group.group_by.as_deref().unwrap_or("backend") {
        "backend" => false,
        "runtime" => true,
        other => return Err(ApiError::bad(format!("unsupported group_by: {other}"))),
    };
    let metric = q.metric.clone().unwrap_or_default();
    if runtime_grouped && metric != LeaderboardQueryMetric::Latency {
        // Re-grouping by runtime re-sorts by median latency, which would silently
        // discard the requested ordering. Refuse instead of returning a board that
        // looks sorted by IPC but is not.
        return Err(ApiError::bad(
            "group_by=runtime cannot be combined with metric",
        ));
    }
    let page = m.console.leaderboard(q)?;
    // The durable record is the only place the observed runtime version
    // (evaluation.runtime_version) and the evaluation status live, so every
    // board path resolves the identities from it.
    let ids = page
        .groups
        .iter()
        .flat_map(|group| group.entries.iter().map(|entry| entry.job.job_id.clone()))
        .collect();
    let records = records_for(&m, ids).await?;
    if metric != LeaderboardQueryMetric::Latency {
        return Ok(Json(metric_board(page, &metric, &records)?));
    }
    if !runtime_grouped {
        return Ok(Json(version_board(page, &records)?));
    }
    Ok(Json(runtime_board(page, &records)?))
}
/// One hardware value per job, read from the durable record so the ranking sees
/// exactly what the worker measured. `None` means "not rankable": missing
/// hardware, or a run whose CV exceeded the instability threshold.
fn metric_value(job: &JobRecord, metric: &LeaderboardQueryMetric) -> Option<f64> {
    let hardware = job.evaluation.as_ref()?.hardware.as_ref()?;
    if hardware.unstable {
        return None;
    }
    let derived = &hardware.derived;
    match metric {
        LeaderboardQueryMetric::Ipc => derived.ipc,
        LeaderboardQueryMetric::StallRatio => derived.stall_ratio,
        LeaderboardQueryMetric::L1dMissRate => derived.l1d_miss_rate,
        LeaderboardQueryMetric::Latency => None,
    }
}

/// 按硬件指标排榜时必须锁死的测量口径。
///
/// 硬件指标只在**同一口径**内可比。实测依据：K3 上全进程计数与 ROI 门控的
/// A100 IPC 相差 6–7 倍（0.707 vs 0.105），X100 stall_ratio 相差 5 倍以上；
/// 权限不同能读到的计数器集合也不同。把它们混进一个桶，排出来的名次是假的。
///
/// `None` 的字段同样进 key：口径缺失的作业自成一桶，不会和"采到了"的数据同榜。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct HwContext {
    cluster: Option<String>,
    hw_spec: Option<String>,
    hw_privilege: Option<String>,
    hw_roi_gated: Option<bool>,
}

/// 从权威记录读口径。`hw_spec` / `hw_privilege` / `hw_roi_gated` 走 details 侧信道
/// （wire 1.5.0 的 `HardwareMetrics` 带不了这三项）。
fn hw_context(job: &JobRecord) -> HwContext {
    let details = job
        .evaluation
        .as_ref()
        .map(|phase| &phase.details.additional_properties);
    let hardware = job
        .evaluation
        .as_ref()
        .and_then(|phase| phase.hardware.as_ref());
    let text = |key: &str| -> Option<String> {
        details
            .and_then(|d| d.get(key))
            .and_then(Value::as_str)
            .map(str::to_string)
    };
    HwContext {
        cluster: hardware.and_then(|hw| hw.scope.cluster.clone()),
        hw_spec: text("hw_spec"),
        hw_privilege: text("hw_privilege"),
        hw_roi_gated: details
            .and_then(|d| d.get("hw_roi_gated"))
            .and_then(Value::as_bool),
    }
}

/// 三态稳定性：`stable` / `warning` / `unstable`。
///
/// `unstable` 不入榜；`warning` 入榜但带标记（调用方要能看见这条数据有波动）。
fn hw_stability(job: &JobRecord) -> Option<&'static str> {
    let hardware = job.evaluation.as_ref()?.hardware.as_ref()?;
    if hardware.unstable {
        return Some("unstable");
    }
    Some(match hardware.scope.cv_max {
        Some(cv) if cv > 0.10 => "unstable",
        Some(cv) if cv >= 0.05 => "warning",
        _ => "stable",
    })
}
/// Records for the ids on this page, so a metric never has to be re-derived
/// from a projection.
async fn records_for(
    m: &Arc<Manager>,
    ids: Vec<String>,
) -> Result<BTreeMap<String, JobRecord>, ApiError> {
    m.store
        .tx(move |s| {
            Ok(ids
                .iter()
                .filter_map(|id| s.jobs.get(id).map(|job| (id.clone(), job.clone())))
                .collect())
        })
        .await
}
/// Group identity after adding the observed runtime version. The wire group id
/// is a digest that already includes the request-side runtime stamp; appending
/// the observed identity keeps the historical hash visible while never letting
/// two implementations share one bucket.
fn version_group_id(workload: &str, id: &str, version: Option<&str>) -> String {
    format!("{workload}|{id}|{}", version.unwrap_or("*"))
}
/// One bucket of ranked rows for an observed runtime version.
struct RuntimeBucket {
    stamp: runtimes::Stamp,
    entries: Vec<(f64, Value)>,
    /// 硬件口径（仅 metric board 用；延迟榜不锁口径）。
    context: Option<HwContext>,
}
/// Emit one split bucket. `rewrite_group` is false when the wire group was not
/// actually subdivided, so untouched legacy boards keep their historical
/// `group_id` byte-for-byte; splitting always records the version suffix.
fn rank_and_emit(
    template: &Value,
    workload: &str,
    mut bucket: RuntimeBucket,
    ascending: bool,
    rewrite_group: bool,
) -> Value {
    bucket.entries.sort_by(|a, b| {
        let order = if ascending {
            a.0.total_cmp(&b.0)
        } else {
            b.0.total_cmp(&a.0)
        };
        order.then(
            a.1["job"]["job_id"]
                .as_str()
                .cmp(&b.1["job"]["job_id"].as_str()),
        )
    });
    for (rank, (_, row)) in bucket.entries.iter_mut().enumerate() {
        row["rank"] = json!(rank + 1);
    }
    let mut group = template.clone();
    if rewrite_group {
        let base_id = version_group_id(workload, &bucket.stamp.id, bucket.stamp.version.as_deref());
        let group_id = match &bucket.context {
            Some(ctx) => format!(
                "{base_id}::hw:{}:{}:{}:{}",
                ctx.cluster.as_deref().unwrap_or("-"),
                ctx.hw_spec.as_deref().unwrap_or("-"),
                ctx.hw_privilege.as_deref().unwrap_or("-"),
                ctx.hw_roi_gated
                    .map(|b| b.to_string())
                    .unwrap_or_else(|| "-".into()),
            ),
            None => base_id,
        };
        group["group_id"] = json!(group_id);
    }
    group["runtime"] = stamp_value(Some(&bucket.stamp));
    if let Some(context) = &bucket.context {
        // 口径原样带出：读榜的人要能看见这一桶是"哪一套测量条件下的排名"，
        // 而不是一个混了全进程计数与 ROI 门控的假名次。
        group["hw_context"] = json!({
            "cluster": context.cluster,
            "hw_spec": context.hw_spec,
            "hw_privilege": context.hw_privilege,
            "hw_roi_gated": context.hw_roi_gated,
        });
    }
    group["entries"] = json!(
        bucket
            .entries
            .into_iter()
            .map(|(_, row)| row)
            .collect::<Vec<_>>()
    );
    group
}
/// Re-rank every group by one hardware metric, split by observed runtime
/// version, and keep only formal runs. Entries without a value are dropped
/// rather than ranked last: a zero would read as "measured, and worst".
fn metric_board(
    page: LeaderboardPage,
    metric: &LeaderboardQueryMetric,
    jobs: &BTreeMap<String, JobRecord>,
) -> Result<Value, ApiError> {
    let descending = matches!(metric, LeaderboardQueryMetric::Ipc);
    let mut groups = Vec::new();
    let mut excluded = page.excluded;
    for group in page.groups {
        let workload = group.group_id.clone();
        let template = serde_json::to_value(&group).map_err(ApiError::bad)?;
        // 桶键 = (runtime id, runtime version, 硬件口径)。口径进键，
        // 所以全进程计数与 ROI 门控永远不会出现在同一张排名里。
        let mut buckets = BTreeMap::<(String, Option<String>, HwContext), RuntimeBucket>::new();
        for entry in group.entries {
            let Some(job) = jobs.get(&entry.job.job_id) else {
                excluded += 1;
                continue;
            };
            if !runtimes::job_status(job).is_formal() {
                excluded += 1;
                continue;
            }
            // `unstable` 不入榜；`warning` 入榜但带标记。
            let stability = hw_stability(job).unwrap_or("stable");
            if stability == "unstable" {
                excluded += 1;
                continue;
            }
            let Some(value) = metric_value(job, metric) else {
                excluded += 1;
                continue;
            };
            let stamp = runtimes::stamp(job);
            let context = hw_context(job);
            let mut row = serde_json::to_value(&entry).map_err(ApiError::bad)?;
            row["metric"] = json!({"id": metric.as_str(), "value": value});
            row["job"]["runtime"] = stamp_value(Some(&stamp));
            row["stability"] = json!(stability);
            if stability == "warning" {
                row["stability_warning"] = json!(true);
            }
            buckets
                .entry((stamp.id.clone(), stamp.version.clone(), context.clone()))
                .or_insert_with(|| RuntimeBucket {
                    stamp,
                    entries: Vec::new(),
                    context: Some(context),
                })
                .entries
                .push((value, row));
        }
        let rewrite = buckets.len() > 1;
        for (_, bucket) in buckets {
            // `rank_and_emit` 的参数是 ascending；IPC 越大越好，所以传 `!descending`。
            // 传反了会让 policy 写 ipc-descending 而实际升序——"IPC 0.105 排第一"
            // 这种假名次比不排还误导。
            groups.push(rank_and_emit(
                &template,
                &workload,
                bucket,
                !descending,
                rewrite,
            ));
        }
    }
    Ok(json!({
        "generated_at": page.generated_at,
        "excluded": excluded,
        "policy": format!(
            "same-board-and-environment; verified-in-run; latest-per-runtime; exact-runtime-version; stable-and-legacy-only; locked-hw-context(cluster,hw_spec,hw_privilege,hw_roi_gated); {}-{}; unstable-and-unmeasured-excluded",
            metric.as_str(),
            if descending { "descending" } else { "ascending" }
        ),
        "metric": metric.as_str(),
        "groups": groups,
    }))
}
/// Default (`group_by=backend`) latency board: keep the wire grouping, then
/// split each group by the observed runtime version so two implementations
/// never share a ranking, and drop non-formal runs (dev / not-ready / qemu).
fn version_board(
    page: LeaderboardPage,
    jobs: &BTreeMap<String, JobRecord>,
) -> Result<Value, ApiError> {
    let mut groups = Vec::new();
    let mut excluded = page.excluded;
    for group in page.groups {
        let workload = group.group_id.clone();
        let template = serde_json::to_value(&group).map_err(ApiError::bad)?;
        let mut buckets = BTreeMap::<(String, Option<String>), RuntimeBucket>::new();
        for entry in group.entries {
            let Some(job) = jobs.get(&entry.job.job_id) else {
                excluded += 1;
                continue;
            };
            if !runtimes::job_status(job).is_formal() {
                excluded += 1;
                continue;
            }
            let stamp = runtimes::stamp(job);
            // The wire ranking only contains entries with a median, but never
            // panic on a hand-built/old page: unranked rows sort last.
            let median = entry.job.median_ms.unwrap_or(f64::INFINITY);
            let mut row = serde_json::to_value(&entry).map_err(ApiError::bad)?;
            row["job"]["runtime"] = stamp_value(Some(&stamp));
            buckets
                .entry((stamp.id.clone(), stamp.version.clone()))
                .or_insert_with(|| RuntimeBucket {
                    stamp,
                    entries: Vec::new(),
                    // 延迟榜不锁硬件口径：median 是 wall-clock，与计数器口径无关。
                    context: None,
                })
                .entries
                .push((median, row));
        }
        let rewrite = buckets.len() > 1;
        for (_, bucket) in buckets {
            groups.push(rank_and_emit(&template, &workload, bucket, true, rewrite));
        }
    }
    Ok(json!({
        "generated_at": page.generated_at,
        "excluded": excluded,
        "policy": "same-board-and-environment; verified-in-run; latest-per-runtime; exact-runtime-version; stable-and-legacy-only; median-ascending",
        "groups": groups,
    }))
}
/// `GET /jobs/{id}/hw-metrics`: the stored snapshot plus a flat projection for
/// CLI and reports. Old jobs answer 200 with `hardware: null`, never 404.
#[derive(Deserialize, Default)]
pub struct HwQuery {
    format: Option<String>,
}
pub async fn hw_metrics(
    State(m): State<Arc<Manager>>,
    Path(id): Path<String>,
    Query(q): Query<HwQuery>,
    principal: Option<Extension<Principal>>,
) -> Result<Json<Value>, ApiError> {
    crate::guard_owner(&m, &id, principal.as_ref()).await?;
    let format = q.format.as_deref().unwrap_or("full");
    if !["full", "flat"].contains(&format) {
        return Err(ApiError::bad("format must be full or flat"));
    }
    let record = m
        .store
        .tx(move |s| s.jobs.get(&id).cloned().ok_or_else(ApiError::missing))
        .await?;
    let hardware = record
        .evaluation
        .as_ref()
        .and_then(|phase| phase.hardware.clone());
    let reason = record
        .evaluation
        .as_ref()
        .and_then(|phase| phase.details.additional_properties.get("hardware_reason"))
        .cloned();
    if format == "flat" {
        return Ok(Json(json!({
            "job_id": record.job_id,
            "hardware": hardware,
            "reason": reason,
            "flat": hardware.as_ref().map(flatten).unwrap_or_default(),
        })));
    }
    Ok(Json(json!({
        "job_id": record.job_id,
        "hardware": hardware,
        "reason": reason,
    })))
}
/// `{name, value, unit}` rows, in the order counters were collected, then the
/// derived block. Unsupported units are skipped: a flat report lists values.
fn flatten(hardware: &HardwareMetrics) -> Vec<Value> {
    const DERIVED: &[(&str, &str)] = &[
        ("ipc", "insn/cycle"),
        ("l1d_miss_rate", "ratio"),
        ("stall_ratio", "ratio"),
        ("branch_miss_rate", "ratio"),
        ("core_busy", "ratio"),
    ];
    let mut rows = Vec::new();
    for counter in &hardware.counters {
        if !counter.supported {
            continue;
        }
        let Some(value) = counter.value else { continue };
        rows.push(json!({
            "name": counter.name,
            "value": value,
            "unit": counter.unit,
            "cluster": counter.cluster,
        }));
    }
    for (name, unit) in DERIVED {
        let value = match *name {
            "ipc" => hardware.derived.ipc,
            "l1d_miss_rate" => hardware.derived.l1d_miss_rate,
            "stall_ratio" => hardware.derived.stall_ratio,
            "branch_miss_rate" => hardware.derived.branch_miss_rate,
            _ => hardware.derived.core_busy,
        };
        if let Some(value) = value {
            rows.push(json!({"name": name, "value": value, "unit": unit, "cluster": Value::Null}));
        }
    }
    rows
}
/// Subdivide every workload group by runtime id + exact observed version +
/// status. A ranking is only meaningful for the same op/shape/dtype/seed on the
/// same board, so the workload key is kept and the runtime identity is added on
/// top. Rows with no attributable identity land in the `unattributed` bucket
/// instead of being dropped; dev/not-ready runs never enter the formal board.
fn runtime_board(
    page: LeaderboardPage,
    jobs: &BTreeMap<String, JobRecord>,
) -> Result<Value, ApiError> {
    let mut buckets = BTreeMap::<
        (String, String, Option<String>, runtimes::Status),
        (Value, RuntimeBucket),
    >::new();
    let mut excluded = page.excluded;
    for group in page.groups {
        let workload = group.group_id.clone();
        let template = serde_json::to_value(&group).map_err(ApiError::bad)?;
        for entry in group.entries {
            let Some(job) = jobs.get(&entry.job.job_id) else {
                excluded += 1;
                continue;
            };
            let status = runtimes::job_status(job);
            if !status.is_formal() {
                excluded += 1;
                continue;
            }
            let stamp = runtimes::stamp(job);
            let median = entry.job.median_ms.unwrap_or(f64::INFINITY);
            let mut row = serde_json::to_value(&entry).map_err(ApiError::bad)?;
            row["job"]["runtime"] = stamp_value(Some(&stamp));
            buckets
                .entry((
                    workload.clone(),
                    stamp.id.clone(),
                    stamp.version.clone(),
                    status,
                ))
                .or_insert_with(|| {
                    (
                        template.clone(),
                        RuntimeBucket {
                            stamp,
                            entries: Vec::new(),
                            context: None,
                        },
                    )
                })
                .1
                .entries
                .push((median, row));
        }
    }
    let mut groups = Vec::new();
    for ((workload, id, version, status), (template, mut bucket)) in buckets {
        bucket.entries.sort_by(|a, b| {
            a.0.total_cmp(&b.0).then(
                a.1["job"]["job_id"]
                    .as_str()
                    .cmp(&b.1["job"]["job_id"].as_str()),
            )
        });
        for (rank, (_, row)) in bucket.entries.iter_mut().enumerate() {
            row["rank"] = json!(rank + 1);
        }
        let mut group = template;
        group["group_id"] = json!(version_group_id(&workload, &id, version.as_deref()));
        group["runtime"] = stamp_value(Some(&bucket.stamp));
        // Status is a display/bucket marker here: non-formal statuses were
        // dropped above, so this is `stable` or the legacy `unknown`.
        group["status"] = json!(status.as_str());
        group["entries"] = json!(
            bucket
                .entries
                .into_iter()
                .map(|(_, row)| row)
                .collect::<Vec<_>>()
        );
        groups.push(group);
    }
    Ok(json!({
        "generated_at": page.generated_at,
        "excluded": excluded,
        "group_by": "runtime",
        "policy": "same-workload; same-runtime-version; verified-in-run; latest-per-runtime; stable-and-legacy-only; median-ascending",
        "groups": groups,
    }))
}
pub async fn summary(State(m): State<Arc<Manager>>) -> Json<ObservationSummary> {
    let mut h = m.collection.read().unwrap().clone();
    let (_, errors) = discovery(&m);
    if !errors.is_empty() {
        h.errors.extend(errors);
        if h.status == CollectionHealthStatus::Ok {
            h.status = CollectionHealthStatus::Degraded;
        }
    }
    Json(m.console.summary(h))
}
fn target(url: &str, labels: Value) -> Option<DiscoveryTarget> {
    let u = reqwest::Url::parse(url).ok()?;
    if !["http", "https"].contains(&u.scheme())
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return None;
    }
    let host = u.host()?;
    let address = format!("{}:{}", host, u.port_or_known_default()?);
    let mut l = labels;
    l["__scheme__"] = json!(u.scheme());
    l["__metrics_path__"] = json!(u.path());
    serde_json::from_value(json!({"targets":[address],"labels":l})).ok()
}
fn discovery(m: &Manager) -> (Vec<DiscoveryTarget>, Vec<String>) {
    let view = m.console.snapshot();
    let mut result = vec![];
    let mut errors = vec![];
    let mut hosts = BTreeMap::<String, (String, BTreeSet<String>)>::new();
    for n in &view.workers {
        let w = &n.worker;
        let Some(o) = &w.observability else {
            continue;
        };
        let url = format!("{}{}", w.url.trim_end_matches('/'), o.metrics_path);
        if let Some(t) = target(
            &url,
            json!({"job":"rvbench_workers","board_id":w.board_id,"worker_id":w.worker_id,"backend":w.backend}),
        ) {
            result.push(t);
        } else {
            errors.push(format!("Invalid metrics URL for {}", w.worker_id));
        }
        if let Some(url) = &o.host_metrics_url {
            let e = hosts
                .entry(w.board_id.clone())
                .or_insert((w.backend.to_string(), BTreeSet::new()));
            e.1.insert(url.clone());
        }
    }
    for (board, (backend, urls)) in hosts {
        if urls.len() != 1 {
            errors.push(format!(
                "Conflicting host exporter declarations for {board}"
            ));
            continue;
        }
        if let Some(t) = target(
            urls.first().unwrap(),
            json!({"job":"rvbench_nodes","board_id":board,"backend":backend}),
        ) {
            result.push(t);
        } else {
            errors.push(format!("Invalid host exporter URL for {board}"));
        }
    }
    (result, errors)
}
pub async fn targets(State(m): State<Arc<Manager>>) -> Json<Vec<DiscoveryTarget>> {
    Json(discovery(&m).0)
}
impl Manager {
    pub async fn update_collection(&self) {
        if self.config.victoriametrics.is_none() {
            *self.collection.write().unwrap() = serde_json::from_value(
                json!({"status":"unavailable","errors":["VictoriaMetrics is not configured"]}),
            )
            .unwrap();
            return;
        }
        let mut result = self
            .vm_json("/api/v1/targets", &[])
            .await
            .and_then(collection_health);
        if let Ok(h) = &mut result {
            let ts = h.targets.get_or_insert_with(Vec::new);
            for expected in discovery(self).0 {
                let labels = &expected.labels.additional_properties;
                let scheme = labels
                    .get("__scheme__")
                    .map(String::as_str)
                    .unwrap_or("http");
                let path = labels
                    .get("__metrics_path__")
                    .map(String::as_str)
                    .unwrap_or("/metrics");
                for address in &expected.targets {
                    let url = format!("{scheme}://{address}{path}");
                    if !ts.iter().any(|t| t.url == url) {
                        h.errors
                            .push(format!("Waiting for discovered target {url}"));
                        ts.push(serde_json::from_value(json!({"url":url,"job":labels.get("job"),"board_id":labels.get("board_id"),"worker_id":labels.get("worker_id"),"up":false,"error":"Waiting for service discovery"})).unwrap());
                    }
                }
            }
            h.targets_total = Some(ts.len() as i64);
            if !h.errors.is_empty() {
                h.status = CollectionHealthStatus::Degraded;
            }
        }
        let mut h = self.collection.write().unwrap();
        match result {
            Ok(next) => *h = next,
            Err(e) => {
                h.status = CollectionHealthStatus::Unavailable;
                h.errors = vec![format!("VictoriaMetrics: {e}")];
            }
        }
    }
    async fn vm_json(&self, path: &str, params: &[(&str, String)]) -> anyhow::Result<Value> {
        let base = self
            .config
            .victoriametrics
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("VictoriaMetrics is not configured"))?;
        let mut response = self
            .client
            .get(format!("{}{path}", base.trim_end_matches('/')))
            .query(params)
            .send()
            .await?
            .error_for_status()?;
        let mut data = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            anyhow::ensure!(
                data.len() + chunk.len() <= 2 * 1024 * 1024,
                "metric response exceeds 2 MiB"
            );
            data.extend_from_slice(&chunk);
        }
        let v: Value = serde_json::from_slice(&data)?;
        anyhow::ensure!(v["status"] == "success", "VictoriaMetrics query failed");
        Ok(v)
    }
}
fn collection_health(v: Value) -> anyhow::Result<CollectionHealth> {
    let rows = v["data"]["activeTargets"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("Invalid target status response"))?;
    let mut targets = vec![];
    let mut errors = vec![];
    let mut up = 0;
    for row in rows {
        let healthy = row["health"] == "up";
        if healthy {
            up += 1;
        }
        let reason = row["lastError"].as_str().unwrap_or("");
        let error = if !healthy && reason.is_empty() {
            "Waiting for first scrape"
        } else {
            reason
        };
        if !healthy {
            errors.push(format!(
                "{}: {}",
                row["scrapeUrl"].as_str().unwrap_or("unknown target"),
                error.chars().take(200).collect::<String>()
            ));
        }
        let mut t = json!({"url":row["scrapeUrl"],"job":row["labels"]["job"],"board_id":row["labels"]["board_id"],"worker_id":row["labels"]["worker_id"],"up":healthy,"error":error});
        if let Some(time) = row["lastScrape"].as_str().and_then(console::timestamp) {
            t["last_scrape_at"] = json!(time);
        }
        targets.push(serde_json::from_value::<CollectionTarget>(t)?);
    }
    if rows.is_empty() {
        errors.push("Waiting for scrape targets".into());
    }
    Ok(serde_json::from_value(
        json!({"status":if errors.is_empty(){"ok"}else{"degraded"},"errors":errors,"targets":targets,"targets_total":rows.len(),"targets_up":up,"last_success_at":seconds()}),
    )?)
}
fn grid_points(values: &Value, start: f64, end: f64, step: i64) -> Vec<Value> {
    let mut samples = BTreeMap::new();
    if let Some(vs) = values.as_array() {
        for p in vs {
            if let Some(t) = p[0].as_f64() {
                let value = p[1]
                    .as_str()
                    .and_then(|s| s.parse::<f64>().ok())
                    .filter(|x| x.is_finite());
                samples.insert((t * 1000.).round() as i64, value);
            }
        }
    }
    let mut points = vec![];
    let mut t = start;
    while t <= end {
        let mut p = json!({"timestamp":t});
        if let Some(Some(v)) = samples.get(&((t * 1000.).round() as i64)) {
            p["value"] = json!(v);
        }
        points.push(p);
        t += step as f64;
    }
    points
}
pub fn check_range(q: &RangeQuery) -> Result<(), ApiError> {
    validate("RangeQuery", &json!(q)).map_err(ApiError::bad)?;
    if !q.start.is_finite()
        || !q.end.is_finite()
        || q.start <= 0.
        || q.end < q.start
        || q.end - q.start > 86400.
        || (q.end - q.start) / q.step_seconds as f64 + 1. > 1800.
        || q.end > seconds() + 60.
    {
        return Err(ApiError::bad(
            "range must be finite, ordered, <=24h, <=1800 points and not in the future",
        ));
    }
    Ok(())
}
fn expression(q: &RangeQuery) -> (String, String, String) {
    let mut filter = String::new();
    for (key, v) in [("board_id", &q.board_id), ("worker_id", &q.worker_id)] {
        if let Some(v) = v {
            filter.push_str(&format!(",{key}=\"{}\"", console::escape(v)));
        }
    }
    let node = format!("job=\"rvbench_nodes\"{filter}");
    let worker = format!("job=\"rvbench_workers\"{filter}");
    let (expr, base, unit) = match q.metric_id.as_str() {
        "cpu_percent" => (
            format!(
                "100*(1-avg by(board_id)(rate(node_cpu_seconds_total{{{node},mode=\"idle\"}}[2m])))"
            ),
            format!("node_cpu_seconds_total{{{node},mode=\"idle\"}}"),
            "%",
        ),
        "x100_cpu_percent" | "a100_cpu_percent" => {
            let cpu = if q.metric_id.as_str() == "x100_cpu_percent" {
                "[0-7]"
            } else {
                "8|9|1[0-5]"
            };
            (
                // The board identity is open (PLAN §14 / Track B): never pin
                // `backend="k3"`. Match any non-empty backend label instead;
                // dashboards that need one board substitute their own variable
                // when issuing the query.
                format!(
                    "100*(1-avg by(board_id)(rate(node_cpu_seconds_total{{{node},backend=~\".+\",mode=\"idle\",cpu=~\"{cpu}\"}}[2m])))"
                ),
                format!("node_cpu_seconds_total{{{node},mode=\"idle\"}}"),
                "%",
            )
        }
        "memory_percent" => (
            format!(
                "100*(1-node_memory_MemAvailable_bytes{{{node}}}/node_memory_MemTotal_bytes{{{node}}})"
            ),
            format!("node_memory_MemAvailable_bytes{{{node}}}"),
            "%",
        ),
        "disk_percent" => (
            format!(
                "100*(1-node_filesystem_avail_bytes{{{node},mountpoint=\"/\"}}/node_filesystem_size_bytes{{{node},mountpoint=\"/\"}})"
            ),
            format!("node_filesystem_avail_bytes{{{node},mountpoint=\"/\"}}"),
            "%",
        ),
        "temperature_c" => (
            format!("max by(board_id)(node_hwmon_temp_celsius{{{node}}})"),
            format!("node_hwmon_temp_celsius{{{node}}}"),
            "°C",
        ),
        "load1" => (
            format!("node_load1{{{node}}}"),
            format!("node_load1{{{node}}}"),
            "load",
        ),
        "queue_depth" | "running" => {
            let state = if q.metric_id.as_str() == "running" {
                "running"
            } else {
                "queued"
            };
            (
                format!(
                    "sum by(board_id,worker_id)(rvbench_worker_jobs{{{worker},state=\"{state}\"}})"
                ),
                format!("rvbench_worker_jobs{{{worker}}}"),
                "jobs",
            )
        }
        "outbox" => (
            format!("rvbench_worker_outbox_pending{{{worker}}}"),
            format!("rvbench_worker_outbox_pending{{{worker}}}"),
            "events",
        ),
        "throughput" => (
            format!(
                "sum by(board_id,worker_id)(rate(rvbench_worker_jobs_completed_total{{{worker},state=\"done\"}}[15m]))*60"
            ),
            format!("rvbench_worker_jobs_completed_total{{{worker}}}"),
            "jobs/min",
        ),
        "submissions" => (
            format!(
                "sum by(board_id,worker_id)(increase(rvbench_worker_jobs_submitted_total{{{worker}}}[1h]))"
            ),
            format!("rvbench_worker_jobs_submitted_total{{{worker}}}"),
            "jobs/hour",
        ),
        "completed" => (
            format!(
                "sum by(board_id,worker_id,state)(increase(rvbench_worker_jobs_completed_total{{{worker}}}[1h]))"
            ),
            format!("rvbench_worker_jobs_completed_total{{{worker}}}"),
            "jobs/hour",
        ),
        _ => (
            format!("up{{job=~\"rvbench_.*\"{filter}}}"),
            format!("up{{job=~\"rvbench_.*\"{filter}}}"),
            "up",
        ),
    };
    (expr, base, unit.into())
}
pub async fn range(
    State(m): State<Arc<Manager>>,
    Query(q): Query<RangeQuery>,
) -> Result<Json<MetricRange>, ApiError> {
    check_range(&q)?;
    let _permit = m.query_limit.try_acquire().map_err(|_| {
        ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "too many metric queries".into(),
        )
    })?;
    let (expr, base, unit) = expression(&q);
    let mut series = vec![];
    let mut errors = vec![];
    let query = m
        .vm_json(
            "/api/v1/query_range",
            &[
                ("query", expr),
                ("start", q.start.to_string()),
                ("end", q.end.to_string()),
                ("step", q.step_seconds.to_string()),
                ("max_lookback", "60s".into()),
            ],
        )
        .await;
    match query {
        Err(e) => errors.push(e.to_string()),
        Ok(v) => {
            let times = m
                .vm_json(
                    "/api/v1/query",
                    &[(
                        "query",
                        format!("max by(board_id,worker_id)(timestamp({base}))"),
                    )],
                )
                .await;
            if let Err(e) = &times {
                errors.push(e.to_string());
            }
            if let Some(rows) = v["data"]["result"].as_array() {
                for row in rows {
                    let labels = &row["metric"];
                    let last = times
                        .as_ref()
                        .ok()
                        .and_then(|v| v["data"]["result"].as_array())
                        .and_then(|a| {
                            a.iter().find(|r| {
                                r["metric"]["board_id"] == labels["board_id"]
                                    && r["metric"]["worker_id"] == labels["worker_id"]
                            })
                        })
                        .and_then(|r| r["value"][1].as_str()?.parse::<f64>().ok())
                        .filter(|x| x.is_finite());
                    let points = grid_points(&row["values"], q.start, q.end, q.step_seconds);
                    let mut s = json!({"labels":labels,"points":points,"stale":last.is_none_or(|t|seconds()-t>90.)});
                    if let Some(t) = last {
                        s["last_sample_at"] = json!(t);
                    }
                    series.push(s);
                }
            }
        }
    }
    Ok(Json(decode(
        "MetricRange",
        json!({"metric_id":q.metric_id,"unit":unit,"generated_at":seconds(),"step_seconds":q.step_seconds,"series":series,"partial":!errors.is_empty(),"errors":errors}),
    )?))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn healthy_database_does_not_hide_failed_exporter() {
        let h=collection_health(json!({"data":{"activeTargets":[{"health":"up","scrapeUrl":"http://a/metrics","labels":{"job":"worker"},"lastScrape":"2026-10-17T01:00:00Z","lastError":""},{"health":"down","scrapeUrl":"http://b/metrics","labels":{"job":"node"},"lastError":"connection refused"}]}})).unwrap();
        assert_eq!(h.status, CollectionHealthStatus::Degraded);
        assert_eq!(h.targets_up, Some(1));
        validate("CollectionHealth", &json!(h)).unwrap();
    }
    #[test]
    fn board_metrics_never_pin_one_backend_identity() {
        let query = |metric_id: &str| RangeQuery {
            board_id: None,
            end: 120.,
            metric_id: serde_json::from_value(json!(metric_id)).unwrap(),
            start: 60.,
            step_seconds: 30,
            worker_id: None,
        };
        // x100/a100 CPU series are board metrics, not k3-only: the backend
        // label is dynamic data, never a fixed identity (PLAN §14 / Track B).
        for metric_id in ["x100_cpu_percent", "a100_cpu_percent"] {
            let (expr, _, _) = expression(&query(metric_id));
            assert!(
                !expr.contains("backend=\"k3\""),
                "{metric_id} must not pin a backend: {expr}"
            );
            assert!(
                expr.contains("backend=~\".+\""),
                "{metric_id} must match the dynamic backend label: {expr}"
            );
        }
        // Metrics outside the cluster split keep their existing shape.
        let (expr, _, _) = expression(&query("cpu_percent"));
        assert!(!expr.contains("backend="), "cpu_percent: {expr}");
    }

    #[test]
    fn missing_and_nonfinite_points_stay_gaps() {
        let p = grid_points(&json!([[30, "1"], [90, "NaN"], [120, "0"]]), 30., 120., 30);
        assert_eq!(p.len(), 4);
        assert_eq!(p[0]["value"], 1.);
        assert!(p[1].get("value").is_none());
        assert!(p[2].get("value").is_none());
        assert_eq!(p[3]["value"], 0.);
        let hourly = grid_points(&json!([[61, "5"], [3661, "6"]]), 61., 3661., 3600);
        assert_eq!(hourly[0]["timestamp"], 61.);
        assert_eq!(hourly[0]["value"], 5.);
        assert_eq!(hourly[1]["value"], 6.);
    }
    fn ranked(job_id: &str, median: f64) -> Value {
        json!({
            "job": {
                "job_id": job_id,
                "submitted_at": "2026-01-01T00:00:00Z",
                "backend": "k3",
                "kind": "performance",
                "state": "done",
                "op": "add",
                "shape": [64, 64],
                "dtype": "float32",
                "worker_id": "w",
                "board_id": "A",
                "source_sha256": "a".repeat(64),
                "compilation_status": "passed",
                "evaluation_status": "passed",
                "median_ms": median,
            },
            "rank": 1,
        })
    }
    fn ranking(group_id: &str, entry: Value) -> Value {
        json!({
            "backend": "k3",
            "board_id": "A",
            "clock": "test",
            "dtype": "float32",
            "entries": [entry],
            "environment_sha256": "e".repeat(64),
            "group_id": group_id,
            "op": "add",
            "repetitions": 2,
            "seed": 1,
            "shape": [64, 64],
            "warmup": 1,
        })
    }
    #[test]
    fn metric_board_drops_unstable_and_unmeasured_instead_of_ranking_them_last() {
        let hardware = |ipc: f64, unstable: bool| {
            serde_json::from_value::<HardwareMetrics>(json!({
                "platform": "spacemit-k3",
                "perf_version": "6.18.3",
                "kernel": null,
                "scope": {"mode":"process","cluster":"X100","duration_ms":1.0,"samples":3,"cv_max":0.01},
                "topology": {"cpus_total": 16, "clusters": []},
                "counters": [],
                "derived": {"ipc":ipc,"l1d_miss_rate":0.03,"stall_ratio":0.6,"branch_miss_rate":0.01,"core_busy":0.9},
                "per_cluster": [],
                "unstable": unstable,
                "reason": null
            }))
            .unwrap()
        };
        let job = |id: &str, hardware: Option<HardwareMetrics>| {
            let mut r =
                record(serde_json::from_str::<JobRequest>(rvbench_protocol::EXAMPLE_JOB).unwrap());
            r.job_id = id.into();
            r.state = JobState::Done;
            r.evaluation = Some(PhaseResult {
                status: PhaseStatus::Passed,
                details: serde_json::from_value(json!({"correct":true})).unwrap(),
                artifacts: Vec::new(),
                hardware,
            });
            r
        };
        let mut jobs = BTreeMap::new();
        for id in ["a", "b", "c"] {
            jobs.insert(
                id.to_string(),
                job(
                    id,
                    match id {
                        "a" => Some(hardware(0.70, false)),
                        "b" => Some(hardware(0.95, true)),
                        _ => None,
                    },
                ),
            );
        }
        let page: LeaderboardPage = serde_json::from_value(json!({
            "generated_at": 1.0,
            "excluded": 0,
            "policy": "x",
            "groups": [{
                "group_id": "w1",
                "board_id": "A",
                "backend": "k3",
                "op": "add",
                "shape": [64, 64],
                "dtype": "float32",
                "seed": 1,
                "warmup": 1,
                "repetitions": 2,
                "environment_sha256": "e".repeat(64),
                "clock": "test",
                "entries": [ranked("a", 2.0), ranked("b", 1.0), ranked("c", 3.0)],
            }],
        }))
        .unwrap();
        let board = metric_board(page, &LeaderboardQueryMetric::Ipc, &jobs).unwrap();
        let entries = &board["groups"][0]["entries"];
        assert_eq!(entries.as_array().unwrap().len(), 1);
        assert_eq!(entries[0]["job"]["job_id"], "a");
        assert_eq!(entries[0]["rank"], 1);
        assert_eq!(entries[0]["metric"]["value"], 0.7);
        assert_eq!(entries[0]["metric"]["id"], "ipc");
        assert_eq!(board["excluded"], 2, "unstable 与未采集的都不进榜");
        assert_eq!(board["metric"], "ipc");
        assert!(board["policy"].as_str().unwrap().contains("ipc-descending"));
        // 停顿占比是升序：越小越好。
        let board = metric_board(
            serde_json::from_value(json!({
                "generated_at": 1.0, "excluded": 0, "policy": "x",
                "groups": [{
                    "group_id": "w1", "board_id": "A", "backend": "k3", "op": "add",
                    "shape": [64, 64], "dtype": "float32", "seed": 1, "warmup": 1,
                    "repetitions": 2, "environment_sha256": "e".repeat(64), "clock": "test",
                    "entries": [ranked("x", 1.0), ranked("y", 2.0)],
                }],
            }))
            .unwrap(),
            &LeaderboardQueryMetric::StallRatio,
            &BTreeMap::from([
                ("x".to_string(), job("x", Some(hardware(0.5, false)))),
                ("y".to_string(), job("y", Some(hardware(0.9, false)))),
            ]),
        )
        .unwrap();
        // stall_ratio 两边相同（0.6），按 job_id 兜底排序即 x → y。
        assert_eq!(board["groups"][0]["entries"][0]["job"]["job_id"], "x");
        assert!(
            board["policy"]
                .as_str()
                .unwrap()
                .contains("stall_ratio-ascending")
        );
    }
    /// 硬件指标榜必须按 `(cluster, hw_spec, hw_privilege, hw_roi_gated)` 分桶。
    ///
    /// 实测依据：K3 上全进程计数与 ROI 门控的 A100 IPC 相差 6–7 倍（0.707 vs 0.105）。
    /// 混进一个桶，"IPC 0.105" 会被排到"0.707"后面，看起来像算法更差，
    /// 实际只是口径不同。
    #[test]
    fn metric_board_never_mixes_measurement_contexts_in_one_ranking() {
        let hardware = |ipc: f64, cluster: &str, cv_max: Option<f64>| {
            serde_json::from_value::<HardwareMetrics>(json!({
                "platform": "spacemit-k3",
                "perf_version": "7.0.0",
                "kernel": null,
                "scope": {"mode":"process","cluster":cluster,"duration_ms":1.0,"samples":3,"cv_max":cv_max},
                "topology": {"cpus_total": 16, "clusters": []},
                "counters": [],
                "derived": {"ipc":ipc,"l1d_miss_rate":0.03,"stall_ratio":0.6,"branch_miss_rate":0.01,"core_busy":0.9},
                "per_cluster": [],
                "unstable": false,
                "reason": null
            }))
            .unwrap()
        };
        let job = |id: &str, hardware: HardwareMetrics, context: Value| {
            let mut r =
                record(serde_json::from_str::<JobRequest>(rvbench_protocol::EXAMPLE_JOB).unwrap());
            r.job_id = id.into();
            r.state = JobState::Done;
            let mut details = json!({"correct": true});
            for (key, value) in context.as_object().unwrap() {
                details[key] = value.clone();
            }
            r.evaluation = Some(PhaseResult {
                status: PhaseStatus::Passed,
                details: serde_json::from_value(details).unwrap(),
                artifacts: Vec::new(),
                hardware: Some(hardware),
            });
            r
        };
        // a：全进程计数（未门控）；b：ROI 门控；c：同 a 口径但权限不同；d：同 a 口径。
        let jobs = BTreeMap::from([
            (
                "a".to_string(),
                job(
                    "a",
                    hardware(0.707, "A100", Some(0.01)),
                    json!({"hw_spec":"hw/1.5","hw_privilege":"user","hw_roi_gated":false}),
                ),
            ),
            (
                "b".to_string(),
                job(
                    "b",
                    hardware(0.105, "A100", Some(0.01)),
                    json!({"hw_spec":"hw/1.5","hw_privilege":"user","hw_roi_gated":true}),
                ),
            ),
            (
                "c".to_string(),
                job(
                    "c",
                    hardware(0.500, "A100", Some(0.01)),
                    json!({"hw_spec":"hw/1.5","hw_privilege":"root","hw_roi_gated":false}),
                ),
            ),
            (
                "d".to_string(),
                job(
                    "d",
                    hardware(0.650, "A100", Some(0.01)),
                    json!({"hw_spec":"hw/1.5","hw_privilege":"user","hw_roi_gated":false}),
                ),
            ),
        ]);
        let page: LeaderboardPage = serde_json::from_value(json!({
            "generated_at": 1.0, "excluded": 0, "policy": "x",
            "groups": [{
                "group_id": "w1", "board_id": "A", "backend": "k3", "op": "add",
                "shape": [64, 64], "dtype": "float32", "seed": 1, "warmup": 1,
                "repetitions": 2, "environment_sha256": "e".repeat(64), "clock": "test",
                "entries": [ranked("a", 1.0), ranked("b", 2.0), ranked("c", 3.0), ranked("d", 4.0)],
            }],
        }))
        .unwrap();
        let board = metric_board(page, &LeaderboardQueryMetric::Ipc, &jobs).unwrap();
        let groups = board["groups"].as_array().unwrap();
        assert_eq!(
            groups.len(),
            3,
            "未门控 / 门控 / root 权限必须是三个独立的桶：{groups:#?}"
        );
        // 每个桶都带出自己的口径，读榜的人才知道这一桶比的是什么。
        for group in groups {
            let context = &group["hw_context"];
            assert!(context["cluster"] == json!("A100"), "{context}");
            assert!(context["hw_spec"] == json!("hw/1.5"), "{context}");
        }
        // a 与 d 口径相同、同在一桶，按 IPC 降序：a(0.707) → d(0.650)。
        let ungated = groups
            .iter()
            .find(|g| {
                g["hw_context"]["hw_roi_gated"] == json!(false)
                    && g["hw_context"]["hw_privilege"] == json!("user")
            })
            .expect("未门控 + user 权限的桶");
        let ids: Vec<&str> = ungated["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["job"]["job_id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["a", "d"], "同口径内按 IPC 降序");
        // ROI 门控那条单独成桶，绝不和 0.707 同榜。
        let gated = groups
            .iter()
            .find(|g| g["hw_context"]["hw_roi_gated"] == json!(true))
            .expect("ROI 门控的桶");
        assert_eq!(gated["entries"].as_array().unwrap().len(), 1);
        assert_eq!(gated["entries"][0]["job"]["job_id"], "b");
        assert_eq!(gated["entries"][0]["metric"]["value"], 0.105);
        assert!(
            board["policy"]
                .as_str()
                .unwrap()
                .contains("locked-hw-context"),
            "policy 必须写明锁了口径"
        );
    }

    /// `warning` 入榜但必须带标记；`unstable` 不入榜。
    #[test]
    fn warning_rows_are_kept_and_flagged_while_unstable_rows_are_dropped() {
        let hardware = |ipc: f64, cv_max: Option<f64>| {
            serde_json::from_value::<HardwareMetrics>(json!({
                "platform": "spacemit-k3", "perf_version": "7.0.0", "kernel": null,
                "scope": {"mode":"process","cluster":"A100","duration_ms":1.0,"samples":3,"cv_max":cv_max},
                "topology": {"cpus_total": 16, "clusters": []},
                "counters": [],
                "derived": {"ipc":ipc,"l1d_miss_rate":0.03,"stall_ratio":0.6,"branch_miss_rate":0.01,"core_busy":0.9},
                "per_cluster": [], "unstable": false, "reason": null
            }))
            .unwrap()
        };
        let job = |id: &str, hardware: HardwareMetrics| {
            let mut r =
                record(serde_json::from_str::<JobRequest>(rvbench_protocol::EXAMPLE_JOB).unwrap());
            r.job_id = id.into();
            r.state = JobState::Done;
            r.evaluation = Some(PhaseResult {
                status: PhaseStatus::Passed,
                details: serde_json::from_value(json!({
                    "correct": true,
                    "hw_spec": "hw/1.5", "hw_privilege": "user", "hw_roi_gated": false
                }))
                .unwrap(),
                artifacts: Vec::new(),
                hardware: Some(hardware),
            });
            r
        };
        let jobs = BTreeMap::from([
            (
                "stable".to_string(),
                job("stable", hardware(0.7, Some(0.01))),
            ),
            ("warn".to_string(), job("warn", hardware(0.8, Some(0.07)))),
            ("bad".to_string(), job("bad", hardware(0.9, Some(0.20)))),
        ]);
        let page: LeaderboardPage = serde_json::from_value(json!({
            "generated_at": 1.0, "excluded": 0, "policy": "x",
            "groups": [{
                "group_id": "w1", "board_id": "A", "backend": "k3", "op": "add",
                "shape": [64, 64], "dtype": "float32", "seed": 1, "warmup": 1,
                "repetitions": 2, "environment_sha256": "e".repeat(64), "clock": "test",
                "entries": [ranked("stable", 1.0), ranked("warn", 2.0), ranked("bad", 3.0)],
            }],
        }))
        .unwrap();
        let board = metric_board(page, &LeaderboardQueryMetric::Ipc, &jobs).unwrap();
        let entries = board["groups"][0]["entries"].as_array().unwrap();
        let ids: Vec<&str> = entries
            .iter()
            .map(|e| e["job"]["job_id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["warn", "stable"], "warning 入榜，unstable 出榜");
        assert_eq!(entries[0]["stability"], json!("warning"));
        assert_eq!(
            entries[0]["stability_warning"],
            json!(true),
            "warning 必须带显式标记"
        );
        assert_eq!(entries[1]["stability"], json!("stable"));
        assert_eq!(entries[1]["stability_warning"], Value::Null);
        assert_eq!(board["excluded"], 1, "unstable 计入 excluded");
    }

    #[test]
    fn flat_projection_lists_values_and_skips_unsupported_units() {
        let hardware: HardwareMetrics = serde_json::from_value(json!({
            "platform": "spacemit-k3",
            "perf_version": null,
            "kernel": null,
            "scope": {"mode":"process","cluster":null,"duration_ms":null,"samples":1,"cv_max":null},
            "topology": {"cpus_total": 16, "clusters": []},
            "counters": [
                {"name":"cycles","event":"cycles","selector":null,"cluster":"X100","value":100.0,"unit":"count","supported":true,"reason":null},
                {"name":"l2_cache_misses","event":null,"selector":null,"cluster":null,"value":null,"unit":"count","supported":false,"reason":"no_counter_on_k3"}
            ],
            "derived": {"ipc":0.7,"l1d_miss_rate":null,"stall_ratio":0.5,"branch_miss_rate":null,"core_busy":0.9},
            "per_cluster": [],
            "unstable": false,
            "reason": null
        }))
        .unwrap();
        let rows = flatten(&hardware);
        let names: Vec<&str> = rows.iter().filter_map(|r| r["name"].as_str()).collect();
        assert_eq!(names, ["cycles", "ipc", "stall_ratio", "core_busy"]);
        assert!(rows.iter().all(|r| r["value"].as_f64().is_some()));
        assert_eq!(rows[1]["unit"], "insn/cycle");
    }
    #[test]
    fn an_invalid_hardware_block_is_dropped_not_rejected() {
        let mut event = json!({
            "assignment": null,
            "event_id": "x:terminal",
            "event_seq": 1,
            "record": {
                "job_id": "j", "worker_id": "w",
                "evaluation": {
                    "status": "passed",
                    "details": {},
                    "artifacts": [],
                    // `supported` 缺失：这是契约要拦的字段漂移，但不能把终态事件挡在门外。
                    "hardware": {"platform":"spacemit-k3","counters":[{"name":"cycles","value":1.0}],"unstable":false}
                }
            }
        });
        assert!(
            validate(
                "HardwareMetrics",
                &event["record"]["evaluation"]["hardware"]
            )
            .is_err()
        );
        event = drop_invalid_hardware(event);
        assert!(event["record"]["evaluation"]["hardware"].is_null());
        assert_eq!(
            event["record"]["evaluation"]["status"], "passed",
            "证据本身必须留下"
        );
    }
    /// A stored result carrying the observed runtime identity/status the
    /// evaluation wrote (FINAL §5.7): `runtime`, `runtime_version`, `status`.
    fn observed_job(id: &str, version: Option<&str>, status: Option<&str>) -> JobRecord {
        let mut job =
            record(serde_json::from_str::<JobRequest>(rvbench_protocol::EXAMPLE_JOB).unwrap());
        job.job_id = id.into();
        job.state = JobState::Done;
        let mut details = json!({"correct": true});
        details["runtime"] = json!("triton");
        if let Some(version) = version {
            details["runtime_version"] = json!(version);
        }
        if let Some(status) = status {
            details["status"] = json!(status);
        }
        job.evaluation = Some(
            serde_json::from_value(json!({
                "status": "passed",
                "details": details,
                "artifacts": [],
            }))
            .unwrap(),
        );
        job
    }
    fn board_page(groups: Value) -> LeaderboardPage {
        serde_json::from_value(json!({
            "generated_at": 1.0,
            "excluded": 0,
            "policy": "x",
            "groups": groups,
        }))
        .unwrap()
    }
    #[test]
    fn runtime_grouping_keeps_the_workload_key_and_buckets_exact_version() {
        let mut same_workload = ranking("w1", ranked("a", 2.0));
        same_workload["entries"] = json!([ranked("a", 2.0), ranked("b", 3.0)]);
        let other = ranking("w2", ranked("d", 4.0));
        let page = board_page(json!([same_workload, other]));
        let jobs = BTreeMap::from([
            (
                "a".to_string(),
                observed_job("a", Some("0.3.1"), Some("stable")),
            ),
            (
                "b".to_string(),
                observed_job("b", Some("0.3.7"), Some("stable")),
            ),
            // Legacy row: no observed version -> explicit unattributed bucket.
            (
                "d".to_string(),
                record(serde_json::from_str::<JobRequest>(rvbench_protocol::EXAMPLE_JOB).unwrap()),
            ),
        ]);
        let board = runtime_board(page, &jobs).unwrap();
        assert_eq!(board["group_by"], "runtime");
        let groups = board["groups"].as_array().unwrap();
        assert_eq!(
            groups.len(),
            3,
            "different workloads and versions never merge"
        );
        assert_eq!(groups[0]["group_id"], "w1|triton|0.3.1");
        assert_eq!(groups[0]["runtime"]["version"], "0.3.1");
        assert_eq!(groups[0]["status"], "stable");
        assert_eq!(groups[0]["op"], "add");
        assert_eq!(groups[0]["shape"], json!([64, 64]));
        assert_eq!(groups[0]["entries"].as_array().unwrap().len(), 1);
        assert_eq!(groups[1]["group_id"], "w1|triton|0.3.7");
        assert_eq!(groups[1]["runtime"]["version"], "0.3.7");
        assert_eq!(groups[2]["group_id"], "w2|triton|*");
        assert!(groups[2]["runtime"]["version"].is_null());
        assert_eq!(groups[2]["status"], "unknown");
        assert_eq!(groups[2]["entries"][0]["job"]["job_id"], "d");
        for group in groups {
            assert_eq!(group["entries"][0]["rank"], 1);
            assert_eq!(
                group["entries"][0]["job"]["runtime"]["version"],
                group["runtime"]["version"]
            );
        }
    }
    #[test]
    fn formal_board_excludes_dev_not_ready_and_qemu() {
        let mut group = ranking("w1", ranked("a", 2.0));
        group["entries"] = json!([
            ranked("a", 2.0),
            ranked("b", 3.0),
            ranked("c", 4.0),
            ranked("d", 5.0),
        ]);
        let page = board_page(json!([group]));
        let mut qemu = observed_job("d", Some("0.3.1"), Some("stable"));
        qemu.request.backend = "generic-qemu".into();
        let jobs = BTreeMap::from([
            (
                "a".to_string(),
                observed_job("a", Some("0.3.1"), Some("stable")),
            ),
            (
                "b".to_string(),
                observed_job("b", Some("0.3.1"), Some("dev")),
            ),
            ("c".to_string(), observed_job("c", Some("0.3.1"), None)),
            ("d".to_string(), qemu),
        ]);
        let board = runtime_board(page.clone(), &jobs).unwrap();
        let groups = board["groups"].as_array().unwrap();
        assert_eq!(
            groups.len(),
            2,
            "stable + legacy unknown stay; dev/qemu never do"
        );
        let ids: Vec<&str> = groups
            .iter()
            .map(|g| g["entries"][0]["job"]["job_id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["a", "c"]);
        assert_eq!(board["excluded"], 2, "b (dev) and d (qemu -> dev) excluded");
        assert!(groups.iter().all(|g| g["status"] != "dev"));
        // The default backend board applies the same formal rule and splits
        // versions, so a dev entry can never share a ranking either.
        let board = version_board(page, &jobs).unwrap();
        let groups = board["groups"].as_array().unwrap();
        assert_eq!(
            groups.len(),
            1,
            "stable + legacy stay in the same version bucket"
        );
        assert_eq!(groups[0]["entries"].as_array().unwrap().len(), 2);
        assert_eq!(groups[0]["entries"][0]["job"]["job_id"], "a");
        assert_eq!(groups[0]["entries"][1]["job"]["job_id"], "c");
        assert_eq!(board["excluded"], 2);
        assert!(
            board["policy"]
                .as_str()
                .unwrap()
                .contains("stable-and-legacy-only")
        );
    }
    #[test]
    fn backend_board_splits_exact_versions_and_marks_legacy_rows() {
        let mut group = ranking("w1", ranked("a", 2.0));
        group["entries"] = json!([
            ranked("a", 2.0),
            ranked("b", 3.0),
            ranked("c", 4.0),
            ranked("e", 1.0),
        ]);
        let page = board_page(json!([group]));
        let jobs = BTreeMap::from([
            (
                "a".to_string(),
                observed_job("a", Some("0.2.0"), Some("stable")),
            ),
            (
                "b".to_string(),
                observed_job("b", Some("0.2.1"), Some("stable")),
            ),
            (
                "c".to_string(),
                record(serde_json::from_str::<JobRequest>(rvbench_protocol::EXAMPLE_JOB).unwrap()),
            ),
            (
                "e".to_string(),
                observed_job("e", Some("0.2.2"), Some("stable")),
            ),
        ]);
        let board = version_board(page, &jobs).unwrap();
        let groups = board["groups"].as_array().unwrap();
        assert_eq!(groups.len(), 4, "three versions + one legacy row");
        let ids: Vec<&str> = groups
            .iter()
            .map(|g| g["group_id"].as_str().unwrap())
            .collect();
        // BTreeMap order: the version-less (None) bucket sorts first.
        assert_eq!(
            ids,
            [
                "w1|triton|*",
                "w1|triton|0.2.0",
                "w1|triton|0.2.1",
                "w1|triton|0.2.2"
            ]
        );
        assert!(groups[0]["runtime"]["version"].is_null());
        // Every row keeps the observed stamp even though the wire projection
        // only knew the request-side stamp.
        assert_eq!(
            groups[1]["entries"][0]["job"]["runtime"]["version"],
            "0.2.0"
        );
        assert_eq!(
            groups[2]["entries"][0]["job"]["runtime"]["version"],
            "0.2.1"
        );
        assert_eq!(
            groups[3]["entries"][0]["job"]["runtime"]["version"],
            "0.2.2"
        );
        assert_eq!(groups[1]["entries"][0]["rank"], 1);
        assert_eq!(board["excluded"], 0);
    }
    #[test]
    fn speedup_and_reference_median_survive_both_projection_paths() {
        let mut entry = ranked("a", 4.0);
        entry["job"]["reference_median_ms"] = json!(12.0);
        entry["speedup"] = json!(3.0);
        let mut group = ranking("w1", entry);
        group["entries"] = json!([{
            "job": {
                "job_id": "a", "submitted_at": "2026-01-01T00:00:00Z",
                "backend": "k3", "kind": "performance", "state": "done",
                "op": "add", "shape": [64, 64], "dtype": "float32",
                "worker_id": "w", "board_id": "A",
                "source_sha256": "a".repeat(64),
                "compilation_status": "passed", "evaluation_status": "passed",
                "median_ms": 4.0, "reference_median_ms": 12.0,
            },
            "rank": 1,
            "speedup": 3.0,
        }]);
        let page = board_page(json!([group]));
        let jobs = BTreeMap::from([(
            "a".to_string(),
            observed_job("a", Some("0.2.0"), Some("stable")),
        )]);
        // The wire projection computes the median from samples_ms and the
        // speedup from reference_samples_ms; the manager boards only carry the
        // values through, never re-derive them from an average.
        let runtime = runtime_board(page.clone(), &jobs).unwrap();
        assert_eq!(runtime["groups"][0]["entries"][0]["speedup"], 3.0);
        assert_eq!(
            runtime["groups"][0]["entries"][0]["job"]["reference_median_ms"],
            12.0
        );
        let backend = version_board(page, &jobs).unwrap();
        assert_eq!(backend["groups"][0]["entries"][0]["speedup"], 3.0);
        assert_eq!(
            backend["groups"][0]["entries"][0]["job"]["reference_median_ms"],
            12.0
        );
    }
    #[test]
    fn metric_board_ranks_only_formal_runs() {
        let hardware = |ipc: f64| {
            serde_json::from_value::<HardwareMetrics>(json!({
                "platform": "spacemit-k3",
                "perf_version": null,
                "kernel": null,
                "scope": {"mode":"process","cluster":"X100","duration_ms":1.0,"samples":3,"cv_max":0.01},
                "topology": {"cpus_total": 16, "clusters": []},
                "counters": [],
                "derived": {"ipc":ipc,"l1d_miss_rate":0.03,"stall_ratio":0.6,"branch_miss_rate":0.01,"core_busy":0.9},
                "per_cluster": [],
                "unstable": false,
                "reason": null
            }))
            .unwrap()
        };
        let job = |id: &str, status: &str, ipc: f64| {
            let mut job = observed_job(id, Some("0.2.0"), Some(status));
            job.evaluation.as_mut().unwrap().hardware = Some(hardware(ipc));
            job
        };
        let mut same_workload = ranking("w1", ranked("a", 2.0));
        same_workload["entries"] = json!([ranked("a", 2.0), ranked("b", 3.0)]);
        let page = board_page(json!([same_workload]));
        let jobs = BTreeMap::from([
            ("a".to_string(), job("a", "stable", 0.7)),
            ("b".to_string(), job("b", "dev", 0.95)),
        ]);
        let board = metric_board(page, &LeaderboardQueryMetric::Ipc, &jobs).unwrap();
        let entries = board["groups"][0]["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1, "dev must never be ranked: {board}");
        assert_eq!(entries[0]["job"]["job_id"], "a");
        assert_eq!(board["excluded"], 1);
        assert!(
            board["policy"]
                .as_str()
                .unwrap()
                .contains("stable-and-legacy-only")
        );
    }
}
