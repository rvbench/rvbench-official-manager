//! 四级反馈的 Manager HTTP 端点与 Derived 层（M5-2）。
//!
//! 边界：
//! - **L1 `/result`**：不可变存证，支持 `?attempt_id=` 查历史；
//! - **L2 `/report`**：隐藏用例（`redacted=true`）自动清零 `worst_samples` /
//!   `shape` / `seed` 与原始日志，保留能判断失败的事实；
//! - **L3 `/logs`**：按 `stage` / `stream` 分页（`offset` / `limit`）；
//! - **`/attempts`**：某逻辑作业的全部 attempt 摘要（历史不被覆盖）；
//! - **`/replay`**：`exact` / `latest_runtime` / `cross_board` 三种回放语义，
//!   `exact` 找不到原环境时返回 **409 environment_drifted**；
//! - **`/compare`**：Derived 层——先做口径一致性校验，再给 delta；
//!   `comparable: false` 时仍返回差异列表，不假装可比。
//!
//! 刻意**没有** `/trace`：L4 只留 worker 本地，Manager 不拉取、不存储、不代理。

use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, Query, State},
};
use rvbench_protocol::{ApiError, JobRequest};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{Manager, feedback_store, feedback_store::FeedbackStore};

#[derive(Deserialize, Default)]
pub struct ResultQuery {
    /// 查指定 attempt；省略取最新。
    pub attempt_id: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct ReportQuery {
    /// 额外要求脱敏。**永远不能用来关闭脱敏**：隐藏用例的判据只看
    /// `attributes.hidden_case`，所以 `?redacted=false` 对隐藏用例无效。
    /// 非 admin 传 true 会把公开作业也脱敏（调试与截图用）。
    pub redacted: Option<bool>,
}

#[derive(Deserialize, Default)]
pub struct LogsQuery {
    pub stage: Option<String>,
    pub stream: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn default_limit() -> usize {
    16 * 1024
}

#[derive(Deserialize, Default)]
pub struct ReplayBody {
    /// `exact` | `latest_runtime` | `cross_board`。
    #[serde(default = "default_replay_mode")]
    pub mode: String,
    pub backend: Option<String>,
    pub runtime: Option<String>,
}

fn default_replay_mode() -> String {
    "exact".to_string()
}

/// `GET /jobs/{id}/result` —— L1 不可变存证。
pub async fn job_result(
    State(m): State<Arc<Manager>>,
    Path(id): Path<String>,
    Query(q): Query<ResultQuery>,
    principal: Option<axum::Extension<crate::auth::Principal>>,
) -> Result<Json<Value>, ApiError> {
    crate::guard_owner(&m, &id, principal.as_ref()).await?;
    // 库里有投影就直接读；没有就从权威 JobRecord 现算（兼容迁移期）。
    let stored = m
        .feedback
        .result(&id, q.attempt_id.as_deref())
        .map_err(|error| ApiError::bad(format!("feedback store: {error}")))?;
    if let Some(value) = stored {
        return Ok(Json(value));
    }
    let record = m.record_for(&id).await?;
    if q.attempt_id.is_some() {
        // 明确查某个 attempt 却只有当前记录：不能拿当前记录冒充。
        return Err(ApiError::missing());
    }
    Ok(Json(FeedbackStore::from_record(&record, 1).result))
}

/// `GET /jobs/{id}/attempts` —— 全部 attempt 摘要（历史不被覆盖）。
pub async fn job_attempts(
    State(m): State<Arc<Manager>>,
    Path(id): Path<String>,
    principal: Option<axum::Extension<crate::auth::Principal>>,
) -> Result<Json<Value>, ApiError> {
    crate::guard_owner(&m, &id, principal.as_ref()).await?;
    let mut attempts = m
        .feedback
        .attempts(&id)
        .map_err(|error| ApiError::bad(format!("feedback store: {error}")))?;
    if attempts.is_empty() {
        // 迁移期：把当前记录投影成一条，保证端点可用。
        let record = m.record_for(&id).await?;
        let projected = FeedbackStore::from_record(&record, 1);
        attempts = vec![json!({
            "attempt_id": projected.attempt_id,
            "attempt_seq": projected.attempt_seq,
            "worker_id": projected.worker_id,
            "board_id": projected.board_id,
            "runtime": {"id": projected.runtime_id, "version": projected.runtime_version},
            "state": projected.state,
            "leaderboard_eligible": projected.leaderboard_eligible,
            "median_ms": projected.median_ms,
            "speedup": projected.speedup,
            "primary_cluster": projected.primary_cluster,
            "primary_ipc": projected.primary_ipc,
            "hw_stability": projected.hw_stability,
            "created_at": projected.created_at,
            "finished_at": projected.finished_at,
        })];
    }
    Ok(Json(
        json!({"job_id": id, "count": attempts.len(), "attempts": attempts}),
    ))
}

/// `GET /jobs/{id}/report` —— L2 结构化报告，隐藏用例自动脱敏。
pub async fn job_report(
    State(m): State<Arc<Manager>>,
    Path(id): Path<String>,
    Query(q): Query<ReportQuery>,
    principal: Option<axum::Extension<crate::auth::Principal>>,
) -> Result<Json<Value>, ApiError> {
    crate::guard_owner(&m, &id, principal.as_ref()).await?;
    // 脱敏判据只看权威记录：隐藏用例的标记是 `attributes.hidden_case`，
    // 不是查询参数。`?redacted=false` 只能让 admin 拿到公开作业的完整报告，
    // 永远不能让任何人绕过隐藏用例保护。
    let record = m.record_for(&id).await?;
    let is_admin = principal
        .as_ref()
        .is_some_and(|axum::Extension(p)| p.is_admin);
    let redacted =
        feedback_store::is_hidden_record(&record) || (q.redacted.unwrap_or(false) && !is_admin);
    let stored = m
        .feedback
        .report(&id, redacted)
        .map_err(|error| ApiError::bad(format!("feedback store: {error}")))?;
    match stored {
        Some(value) => Ok(Json(value)),
        None => {
            // 还没有 L2 投影：明确报缺失，不拿 L1 冒充 L2。
            Err(ApiError::missing())
        }
    }
}

/// `GET /jobs/{id}/logs` —— L3 分阶段原始日志（分页）。
pub async fn job_logs(
    State(m): State<Arc<Manager>>,
    Path(id): Path<String>,
    Query(q): Query<LogsQuery>,
    principal: Option<axum::Extension<crate::auth::Principal>>,
) -> Result<Json<Value>, ApiError> {
    crate::guard_owner(&m, &id, principal.as_ref()).await?;
    // 隐藏用例的原始日志可能直接打印 shape / seed：admin 也不例外。
    // 与 worker 端 `/logs` 同一判据、同一状态码。
    let record = m.record_for(&id).await?;
    if feedback_store::is_hidden_record(&record) {
        return Err(ApiError(
            axum::http::StatusCode::FORBIDDEN,
            format!(
                "job {id} is a hidden case; stage logs are withheld \
                 (L2 report still reports pass/fail and mismatch_ratio)"
            ),
        ));
    }
    if let Some(stage) = &q.stage
        && !matches!(stage.as_str(), "build" | "smoke" | "measure" | "observe")
    {
        return Err(ApiError::bad(
            "stage must be one of build|smoke|measure|observe",
        ));
    }
    if let Some(stream) = &q.stream
        && !matches!(stream.as_str(), "stdout" | "stderr" | "combined")
    {
        return Err(ApiError::bad(
            "stream must be one of stdout|stderr|combined",
        ));
    }
    let limit = q.limit.clamp(1, 256 * 1024);
    let stored = m
        .feedback
        .logs(
            &id,
            q.stage.as_deref(),
            q.stream.as_deref(),
            q.offset,
            limit,
        )
        .map_err(|error| ApiError::bad(format!("feedback store: {error}")))?;
    stored.map(Json).ok_or_else(ApiError::missing)
}

/// `POST /jobs/{id}/replay` —— 按原 `replay_spec` 发起回放，生成新 `job_id`。
///
/// `exact` 锁定原 `board_id` / `runtime@version` / 环境；集群已无匹配环境时
/// 返回 **409 environment_drifted**，而不是悄悄换一台板子。
pub async fn job_replay(
    State(m): State<Arc<Manager>>,
    Path(id): Path<String>,
    principal: Option<axum::Extension<crate::auth::Principal>>,
    Json(body): Json<ReplayBody>,
) -> Result<Json<Value>, ApiError> {
    crate::guard_owner(&m, &id, principal.as_ref()).await?;
    if !matches!(
        body.mode.as_str(),
        "exact" | "latest_runtime" | "cross_board"
    ) {
        return Err(ApiError::bad(
            "mode must be one of exact|latest_runtime|cross_board",
        ));
    }
    let original = m.record_for(&id).await?;
    let mut request: JobRequest = original.request.clone();
    // 回放必须带上血缘，榜单与审计靠它区分"新作业"与"复测"。
    // 原请求可能根本没有 attributes（`rvb run` 不带 --attr 时就是 None），
    // 这时必须先建出来，否则血缘会静默丢失、回放与新作业无法区分。
    let attributes = request.attributes.get_or_insert_with(Default::default);
    attributes
        .additional_properties
        .insert("replayed_from".to_string(), json!(id));
    attributes
        .additional_properties
        .insert("replay_mode".to_string(), json!(body.mode));
    match body.mode.as_str() {
        "exact" => {
            // exact 不允许改 backend / runtime：给了就说明调用方想要别的语义。
            if body.backend.is_some() || body.runtime.is_some() {
                return Err(ApiError::bad(
                    "exact replay must not override backend or runtime; \
                     use latest_runtime or cross_board",
                ));
            }
            let board = original.board_id.clone();
            let runtime = request.runtime.as_ref().map(|r| r.to_string());
            if !m.environment_available(&board, runtime.as_deref()).await? {
                return Err(ApiError::conflict(format!(
                    "environment_drifted: no worker with board_id={board} \
                     and runtime={} is currently online",
                    runtime.as_deref().unwrap_or("(any)")
                )));
            }
            // 光检查"有这台板子"不够：必须把 board_id 钉进请求，
            // 否则调度可能把它派给另一块板子——那就不是 exact 回放了。
            attributes
                .additional_properties
                .insert("board_id".to_string(), json!(board));
        }
        "latest_runtime" => {
            if let Some(runtime) = &body.runtime {
                request.runtime = Some(parse_runtime_ref(runtime)?);
            } else {
                // 只放宽版本钉：保留 runtime id，交给调度选最新版本。
                let id_only = request
                    .runtime
                    .as_ref()
                    .map(|r| r.to_string())
                    .and_then(|reference| reference.split('@').next().map(str::to_string));
                request.runtime = id_only.as_deref().map(parse_runtime_ref).transpose()?;
            }
        }
        "cross_board" => {
            let backend = body
                .backend
                .clone()
                .ok_or_else(|| ApiError::bad("cross_board replay requires backend"))?;
            request.backend = parse_backend(&backend)?;
            if let Some(runtime) = &body.runtime {
                request.runtime = Some(parse_runtime_ref(runtime)?);
            }
        }
        _ => unreachable!("mode validated above"),
    }
    let submitted = m.submit_replay(request).await?;
    Ok(Json(json!({
        "job_id": submitted.job_id,
        "state": submitted.state,
        "replayed_from": id,
        "mode": body.mode,
    })))
}

/// `GET /compare?base=&target=` —— Derived 层：口径校验 + delta。
///
/// `comparable: false` 时**仍然**返回差异列表与已算出的 delta，
/// 让调用方自己决定要不要采信，而不是把整个响应丢掉。
pub async fn compare(
    State(m): State<Arc<Manager>>,
    Query(q): Query<CompareQuery>,
    principal: Option<axum::Extension<crate::auth::Principal>>,
) -> Result<Json<Value>, ApiError> {
    crate::guard_owner(&m, &q.base, principal.as_ref()).await?;
    crate::guard_owner(&m, &q.target, principal.as_ref()).await?;
    let base = m.record_for(&q.base).await?;
    let target = m.record_for(&q.target).await?;
    // 优先用库里 worker 落盘的 L1 原文：它带着 Manager 从 JobRecord 现算不出来的
    // 口径字段（hw_spec / hw_privilege / hw_roi_gated）。没有投影才退回现算。
    let base_fb = projection_for(&m, &base);
    let target_fb = projection_for(&m, &target);

    let differences = context_differences(&base, &base_fb, &target, &target_fb);

    Ok(Json(json!({
        "base": q.base,
        "target": q.target,
        "comparable": differences.is_empty(),
        "differences": differences,
        "context": {
            "base": context_of(&base_fb),
            "target": context_of(&target_fb),
        },
        "median_delta_ms": delta(base_fb.median_ms, target_fb.median_ms),
        "speedup_ratio": ratio(base_fb.speedup, target_fb.speedup),
        "ipc_delta": delta(base_fb.primary_ipc, target_fb.primary_ipc),
        "l1d_miss_rate_delta": delta(
            base_fb.primary_l1d_miss_rate,
            target_fb.primary_l1d_miss_rate,
        ),
        "stability_transition": stability_transition(
            base_fb.hw_stability.as_deref(),
            target_fb.hw_stability.as_deref(),
        ),
    })))
}

/// 两侧的口径差异列表。空 = 可比。
///
/// 抽成纯函数是为了能直接单测：口径判定是 `/compare` 唯一有判断力的地方，
/// 内联在 handler 里就只能靠端到端测试兜，而口径漏判（把不可比说成可比）
/// 恰恰是最容易被"看起来都对"的响应掩盖的错误。
fn context_differences(
    base: &rvbench_protocol::JobRecord,
    base_fb: &feedback_store::AttemptFeedback,
    target: &rvbench_protocol::JobRecord,
    target_fb: &feedback_store::AttemptFeedback,
) -> Vec<String> {
    let mut differences = Vec::new();
    if base.request.op != target.request.op {
        differences.push(format!(
            "op_diff: {} vs {}",
            base.request.op, target.request.op
        ));
    }
    if base.request.shape != target.request.shape {
        differences.push("shape_diff".to_string());
    }
    if base.request.dtype != target.request.dtype {
        differences.push(format!(
            "dtype_diff: {} vs {}",
            base.request.dtype, target.request.dtype
        ));
    }
    if base.request.kind != target.request.kind {
        differences.push("kind_diff".to_string());
    }
    if base.board_id != target.board_id {
        differences.push(format!(
            "board_diff: {} vs {}",
            base.board_id, target.board_id
        ));
    }
    if base_fb.runtime_id != target_fb.runtime_id {
        differences.push(format!(
            "runtime_diff: {} vs {}",
            base_fb.runtime_id, target_fb.runtime_id
        ));
    }
    if base_fb.runtime_version != target_fb.runtime_version {
        differences.push("runtime_version_diff".to_string());
    }
    if base_fb.primary_cluster != target_fb.primary_cluster {
        differences.push(format!(
            "cluster_diff: {:?} vs {:?}",
            base_fb.primary_cluster, target_fb.primary_cluster
        ));
    }
    // 硬件口径三件套。**任一侧缺失也算差异**：两边都是 `None` 意味着两次都没采到硬件，
    // 这时给出 IPC delta 只会误导；一侧有、一侧没有更是显然不可比。
    // 实测依据：全进程计数 vs ROI 门控的 A100 IPC 相差 6–7 倍（0.707 vs 0.105）。
    if base_fb.hw_spec != target_fb.hw_spec || base_fb.hw_spec.is_none() {
        differences.push(format!(
            "hw_spec_diff: {:?} vs {:?}",
            base_fb.hw_spec, target_fb.hw_spec
        ));
    }
    if base_fb.hw_privilege != target_fb.hw_privilege || base_fb.hw_privilege.is_none() {
        differences.push(format!(
            "hw_privilege_diff: {:?} vs {:?}",
            base_fb.hw_privilege, target_fb.hw_privilege
        ));
    }
    if base_fb.hw_roi_gated != target_fb.hw_roi_gated || base_fb.hw_roi_gated.is_none() {
        differences.push(format!(
            "hw_roi_gated_diff: {:?} vs {:?}",
            base_fb.hw_roi_gated, target_fb.hw_roi_gated
        ));
    }
    differences
}

/// 两侧的测量口径，响应里原样带出：调用方要能自己判断这些 delta 值不值得采信，
/// 而不是只看到一个 `comparable` 布尔。
fn context_of(feedback: &feedback_store::AttemptFeedback) -> Value {
    json!({
        "board_id": feedback.board_id,
        "runtime": {"id": feedback.runtime_id, "version": feedback.runtime_version},
        "cluster": feedback.primary_cluster,
        "hw_spec": feedback.hw_spec,
        "hw_privilege": feedback.hw_privilege,
        "hw_roi_gated": feedback.hw_roi_gated,
        "stability": feedback.hw_stability,
    })
}

/// 某 job 的最新 attempt 投影：库里有 worker 落盘的 L1 原文就用它，
/// 没有（迁移期 / 采集失败）才退回从 `JobRecord` 现算。
fn projection_for(
    m: &Arc<Manager>,
    record: &rvbench_protocol::JobRecord,
) -> feedback_store::AttemptFeedback {
    let mut feedback = FeedbackStore::from_record(record, 1);
    if let Ok(Some(result)) = m.feedback.result(&record.job_id, None) {
        feedback.result = result;
        apply_stored_context(&mut feedback);
    }
    feedback
}

/// 从 `result` 原文回填口径字段；缺失一律保持 `None`，不造值。
fn apply_stored_context(feedback: &mut feedback_store::AttemptFeedback) {
    let fingerprint = feedback.result.get("environment_fingerprint");
    feedback.hw_spec = fingerprint
        .and_then(|fp| fp.get("hw_spec"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .or(feedback.hw_spec.take());
    feedback.hw_privilege = fingerprint
        .and_then(|fp| fp.get("hw_privilege"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .or(feedback.hw_privilege.take());
    feedback.hw_roi_gated = fingerprint
        .and_then(|fp| fp.get("hw_roi_gated"))
        .and_then(Value::as_bool)
        .or(feedback.hw_roi_gated);
    feedback.primary_cluster = feedback
        .result
        .get("metrics")
        .and_then(|metrics| metrics.get("hw_summary"))
        .and_then(|summary| summary.get("primary_cluster"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .or(feedback.primary_cluster.take());
}

#[derive(Deserialize)]
pub struct CompareQuery {
    pub base: String,
    pub target: String,
}

fn delta(base: Option<f64>, target: Option<f64>) -> Value {
    match (base, target) {
        (Some(base), Some(target)) => json!(target - base),
        // 任一侧缺失就如实给 null：不能用 0 冒充"没变化"。
        _ => Value::Null,
    }
}

fn ratio(base: Option<f64>, target: Option<f64>) -> Value {
    match (base, target) {
        (Some(base), Some(target)) if base > 0.0 && target > 0.0 => json!(target / base),
        _ => Value::Null,
    }
}

fn stability_transition(base: Option<&str>, target: Option<&str>) -> Value {
    match (base, target) {
        (Some(base), Some(target)) if base == target => json!(target),
        (Some(base), Some(target)) => json!({ "from": base, "to": target }),
        _ => Value::Null,
    }
}

fn parse_runtime_ref(value: &str) -> Result<rvbench_protocol::RuntimeRef, ApiError> {
    serde_json::from_value(json!(value))
        .map_err(|_| ApiError::bad(format!("runtime `{value}` is not a valid RuntimeRef")))
}

fn parse_backend(value: &str) -> Result<rvbench_protocol::BackendId, ApiError> {
    serde_json::from_value(json!(value))
        .map_err(|_| ApiError::bad(format!("backend `{value}` is not a valid BackendId")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delta_is_null_when_either_side_is_missing() {
        assert_eq!(delta(Some(1.0), Some(2.0)), json!(1.0));
        assert_eq!(delta(Some(1.0), None), Value::Null);
        assert_eq!(delta(None, Some(2.0)), Value::Null);
        assert_eq!(delta(None, None), Value::Null);
    }

    #[test]
    fn ratio_refuses_zero_and_missing() {
        assert_eq!(ratio(Some(2.0), Some(4.0)), json!(2.0));
        assert_eq!(ratio(Some(0.0), Some(4.0)), Value::Null);
        assert_eq!(ratio(None, Some(4.0)), Value::Null);
    }

    #[test]
    fn stability_transition_reports_change_explicitly() {
        assert_eq!(
            stability_transition(Some("stable"), Some("stable")),
            json!("stable")
        );
        assert_eq!(
            stability_transition(Some("stable"), Some("unstable")),
            json!({"from": "stable", "to": "unstable"})
        );
        assert_eq!(stability_transition(None, Some("stable")), Value::Null);
    }

    #[test]
    fn replay_mode_default_is_exact() {
        let body: ReplayBody = serde_json::from_str("{}").expect("parse");
        assert_eq!(body.mode, "exact");
    }

    /// 脱敏判据只能来自权威记录，不能被查询参数翻转。
    fn record_with(attributes: Option<Value>) -> rvbench_protocol::JobRecord {
        let mut request: JobRequest =
            serde_json::from_str(rvbench_protocol::EXAMPLE_JOB).expect("example job parses");
        request.attributes = attributes.map(|value| serde_json::from_value(value).expect("attrs"));
        rvbench_protocol::record(request)
    }

    #[test]
    fn hidden_flag_is_read_from_the_authoritative_record() {
        assert!(
            feedback_store::is_hidden_record(&record_with(Some(json!({"hidden_case": true})))),
            "显式声明 hidden_case=true 必须被认成隐藏用例"
        );
        assert!(
            !feedback_store::is_hidden_record(&record_with(Some(json!({"hidden_case": false})))),
            "hidden_case=false 是公开用例"
        );
        assert!(
            !feedback_store::is_hidden_record(&record_with(None)),
            "没有 attributes 时默认公开：把公开结果误判成隐藏会毁掉可复现性"
        );
        assert!(
            !feedback_store::is_hidden_record(&record_with(Some(json!({"lane": "a100"})))),
            "其它 attributes 不能被当成隐藏标记"
        );
        assert!(
            !feedback_store::is_hidden_record(&record_with(Some(json!({"hidden_case": "yes"})))),
            "非布尔值不是隐藏标记：宁可当公开，也不要靠类型巧合放宽保护"
        );
    }

    /// 造一条带指定硬件口径的投影。
    fn projection(
        board: &str,
        hw_spec: Option<&str>,
        privilege: Option<&str>,
        roi_gated: Option<bool>,
    ) -> (rvbench_protocol::JobRecord, feedback_store::AttemptFeedback) {
        let mut record = record_with(None);
        record.board_id = board.to_string();
        let mut feedback = FeedbackStore::from_record(&record, 1);
        feedback.board_id = board.to_string();
        feedback.hw_spec = hw_spec.map(str::to_string);
        feedback.hw_privilege = privilege.map(str::to_string);
        feedback.hw_roi_gated = roi_gated;
        (record, feedback)
    }

    /// 口径完全一致才可比。
    #[test]
    fn identical_context_is_comparable() {
        let (base, base_fb) = projection("K3-1", Some("hw/1.5"), Some("user"), Some(true));
        let (target, target_fb) = projection("K3-1", Some("hw/1.5"), Some("user"), Some(true));
        assert_eq!(
            context_differences(&base, &base_fb, &target, &target_fb),
            Vec::<String>::new()
        );
    }

    /// 全进程计数 vs ROI 门控必须判不可比——实测 A100 IPC 差 6–7 倍，
    /// 把它们放在一起比出来的"提升"是假的。
    #[test]
    fn roi_gating_mismatch_is_not_comparable() {
        let (base, base_fb) = projection("K3-1", Some("hw/1.5"), Some("user"), Some(false));
        let (target, target_fb) = projection("K3-1", Some("hw/1.5"), Some("user"), Some(true));
        let differences = context_differences(&base, &base_fb, &target, &target_fb);
        assert!(
            differences
                .iter()
                .any(|d| d.starts_with("hw_roi_gated_diff")),
            "{differences:?}"
        );
    }

    #[test]
    fn spec_and_privilege_mismatch_are_not_comparable() {
        let (base, base_fb) = projection("K3-1", Some("hw/1.5"), Some("user"), Some(true));
        let (target, target_fb) = projection("K3-1", Some("hw/2"), Some("root"), Some(true));
        let differences = context_differences(&base, &base_fb, &target, &target_fb);
        assert!(
            differences.iter().any(|d| d.starts_with("hw_spec_diff")),
            "{differences:?}"
        );
        assert!(
            differences
                .iter()
                .any(|d| d.starts_with("hw_privilege_diff")),
            "{differences:?}"
        );
    }

    /// 两侧都没采到硬件时**仍然不可比**：这时给 IPC delta 只会误导，
    /// 不能因为"两边都是 None"就当成口径一致。
    #[test]
    fn both_sides_missing_hardware_are_still_not_comparable() {
        let (base, base_fb) = projection("K3-1", None, None, None);
        let (target, target_fb) = projection("K3-1", None, None, None);
        let differences = context_differences(&base, &base_fb, &target, &target_fb);
        assert!(
            differences.iter().any(|d| d.starts_with("hw_spec_diff")),
            "两侧都没采到硬件，必须报差异而不是当可比：{differences:?}"
        );
        assert!(
            differences
                .iter()
                .any(|d| d.starts_with("hw_roi_gated_diff")),
            "{differences:?}"
        );
    }

    #[test]
    fn different_boards_are_not_comparable() {
        let (base, base_fb) = projection("K3-1", Some("hw/1.5"), Some("user"), Some(true));
        let (target, target_fb) = projection("K3-2", Some("hw/1.5"), Some("user"), Some(true));
        let differences = context_differences(&base, &base_fb, &target, &target_fb);
        assert!(
            differences.iter().any(|d| d.starts_with("board_diff")),
            "{differences:?}"
        );
    }
}
