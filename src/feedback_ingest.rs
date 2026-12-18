//! Manager 侧的四级反馈采集（M5-2d）。
//!
//! `feedback.sqlite` 的写入只有两个触发点：
//! 1. **终态事件**：`cluster_events` 收到 worker 的终态 `JobEvent` 后立刻落 L1，
//!    随后按需拉 L2/L3；
//! 2. **后台补偿**：周期扫描"已终态但库里没有 L2/L3"的作业，补拉一次。
//!    拉取失败（worker 重启、暂时不可达、产物还没落盘）不产生任何错误状态：
//!    下一轮再试，L1 已经保证 `/result` 可读。
//!
//! 边界：
//! - **只拉 L1/L2/L3**。L4 `trace` 刻意不拉：Manager 不存储、不代理、不提供任何 trace 通道。
//! - 拉取用 worker 注册时上报的 `url`；worker 端点本身无鉴权，只在集群内网可达。
//! - 隐藏用例的 L3 日志在 worker 端就是 403，Manager 同样拿不到——这是设计，不是降级。

use std::sync::Arc;
use std::time::Duration;

use rvbench_protocol::{JobRecord, terminal};
use serde_json::Value;

use crate::{
    Manager,
    feedback_store::{self, AttemptFeedback, FeedbackStore},
};

/// `logs/` 下实际存在的阶段 × 流。worker 端 build 只有一份合并日志
/// `logs/build.log`（任一 stream 参数都返回同一文件），smoke/measure/observe
/// 才按 stdout/stderr 分文件；拉取时只请求真实存在的组合，避免重复存三份
/// build 日志与四次必然 404 的 combined 请求。
const STAGE_STREAMS: [(&str, &[&str]); 4] = [
    ("build", &["combined"]),
    ("smoke", &["stdout", "stderr"]),
    ("measure", &["stdout", "stderr"]),
    ("observe", &["stdout", "stderr"]),
];

/// 单页日志的拉取上限（字节）。worker 端 `/logs` 的 limit 上限是 256 KiB。
const LOG_PAGE: usize = 256 * 1024;
/// 单份日志拉取的总上限（build 日志本身 1 MiB 上限 + 截断标记）。
const MAX_LOG_BYTES: usize = 2 * 1024 * 1024;

/// 后台补偿的扫描间隔。
pub const BACKFILL_INTERVAL: Duration = Duration::from_secs(30);

/// 一次 attempt 最多拉多少份日志（build 1 份 + 3 阶段 × 2 流）。
const MAX_LOG_FILES: usize = 7;

/// 从 worker 拉一次 attempt 的 L1/L2/L3 并落库。
///
/// 任何一步失败都只记一行 stderr 并返回 `Ok(false)`：反馈采集是**旁路**，
/// 绝不能把一个已经 `done` 的作业变成失败，也绝不能让 worker 的终态事件重放。
pub async fn collect(m: &Arc<Manager>, record: &JobRecord, attempt_seq: i64) -> bool {
    let Some(url) = worker_url(m, &record.worker_id, &record.instance_id).await else {
        return false;
    };
    let base = url.trim_end_matches('/').to_string();
    let job_id = record.job_id.clone();

    // L1：worker 写的是真正的 `result.json`（含 attempt_seq / lineage / hw_summary），
    // 比 Manager 从 JobRecord 现算的投影更权威。有它就用它，没有才退回投影。
    let mut feedback = FeedbackStore::from_record(record, attempt_seq);
    if let Some(result) = fetch_json(m, &base, &job_id, "result").await {
        feedback.result = result;
        apply_result_metrics(&mut feedback);
    }

    // L2
    if let Some(report) = fetch_json(m, &base, &job_id, "report").await {
        feedback.report = Some(report);
    }

    // L3：逐阶段逐流拉。worker 对隐藏用例会 403，此时整个作业的日志都跳过。
    if !feedback_store::is_hidden_record(record) {
        for (stage, streams) in STAGE_STREAMS {
            for stream in streams {
                if feedback.logs.len() >= MAX_LOG_FILES {
                    break;
                }
                let Some(content) = fetch_log(m, &base, &job_id, stage, stream).await else {
                    continue;
                };
                feedback
                    .logs
                    .push((stage.to_string(), stream.to_string(), content));
            }
        }
    }

    match m.feedback.record(&feedback) {
        Ok(()) => true,
        Err(error) => {
            eprintln!(
                "feedback: cannot store job {} attempt {}: {error}",
                feedback.job_id, feedback.attempt_id
            );
            false
        }
    }
}

/// worker 事件到达后立即采集（`cluster_events` 调用）。
///
/// `attempt_seq` 由调用方按该 job 已有的 attempt 数推导，保证同一 job 的多次 attempt
/// 各占一行、互不覆盖。
pub async fn collect_on_terminal(m: &Arc<Manager>, record: &JobRecord) {
    if !terminal(&record.state) {
        return;
    }
    let seq = next_attempt_seq(m, &record.job_id);
    collect(m, record, seq).await;
}

/// 该 job 的下一个 attempt 序号（从 1 起）。
pub fn next_attempt_seq(m: &Arc<Manager>, job_id: &str) -> i64 {
    m.feedback
        .attempts(job_id)
        .map(|rows| rows.len() as i64 + 1)
        .unwrap_or(1)
}

/// 周期补偿：找出"已终态但库里没有 L2"的作业补拉一次。
///
/// 只扫最近 `LIMIT` 条终态记录：补偿是兜底，不是全量重建；历史数据由启动迁移负责。
pub async fn backfill_once(m: &Arc<Manager>) -> usize {
    const LIMIT: usize = 50;
    let candidates: Vec<JobRecord> = m
        .store
        .tx(|s| {
            let mut refs: Vec<&JobRecord> = s
                .jobs
                .values()
                .filter(|job| {
                    terminal(&job.state) && job.state != rvbench_protocol::JobState::Canceled
                })
                .collect();
            refs.sort_by(|a, b| b.submitted_at.cmp(&a.submitted_at));
            refs.truncate(LIMIT);
            Ok(refs.into_iter().cloned().collect())
        })
        .await
        .unwrap_or_default();

    let mut filled = 0;
    for record in candidates {
        // 已经有 L2 的不重复拉（轻量 EXISTS 查询，不反序列化整份 report JSON）。
        let has_report = m.feedback.has_report(&record.job_id).unwrap_or(false);
        if has_report {
            continue;
        }
        let seq = next_attempt_seq(m, &record.job_id);
        if collect(m, &record, seq).await {
            filled += 1;
        }
    }
    filled
}

/// worker 的 base URL（注册时上报；drained / 不在线的 worker 拿不到）。
async fn worker_url(m: &Arc<Manager>, worker_id: &str, instance_id: &str) -> Option<String> {
    let worker_id = worker_id.to_string();
    let instance_id = instance_id.to_string();
    m.store
        .tx(move |s| {
            let Some(node) = s.workers.get(&worker_id) else {
                return Ok(None);
            };
            if node.drained
                || node.info.instance_id != instance_id
                || node.info.url.is_empty()
                || rvbench_protocol::seconds() - node.last_seen > 30.0
            {
                return Ok(None);
            }
            Ok(Some(node.info.url.clone()))
        })
        .await
        .ok()
        .flatten()
}

/// `GET /jobs/{id}/result|report`；404 / 非 2xx / 非 JSON 一律当作"还没有"。
async fn fetch_json(m: &Arc<Manager>, base: &str, job_id: &str, kind: &str) -> Option<Value> {
    let url = format!("{base}/jobs/{job_id}/{kind}");
    let response = m.client.get(&url).send().await.ok()?;
    if !response.status().is_success() {
        return None;
    }
    response.json::<Value>().await.ok()
}

/// `GET /jobs/{id}/logs?stage=&stream=&offset=&limit=`；按 `next_offset` 翻页
/// 直到读完（上限 `MAX_LOG_BYTES`，覆盖 worker 侧 1 MiB 的 build.log 截断产物）。
/// 拿不到就返回 `None`。
async fn fetch_log(
    m: &Arc<Manager>,
    base: &str,
    job_id: &str,
    stage: &str,
    stream: &str,
) -> Option<String> {
    let mut offset = 0usize;
    let mut content = String::new();
    loop {
        let url = format!(
            "{base}/jobs/{job_id}/logs?stage={stage}&stream={stream}&offset={offset}&limit={LOG_PAGE}"
        );
        let response = m.client.get(&url).send().await.ok()?;
        if !response.status().is_success() {
            return if offset == 0 { None } else { Some(content) };
        }
        let body: Value = match response.json().await {
            Ok(body) => body,
            Err(_) => return if offset == 0 { None } else { Some(content) },
        };
        let Some(page) = body.get("content").and_then(Value::as_str) else {
            return if offset == 0 { None } else { Some(content) };
        };
        // 空文件没有投影价值：写一行空串只会让 `/logs` 返回一个 0 字节的假入口。
        if offset == 0 && page.is_empty() {
            return None;
        }
        content.push_str(page);
        let next = body
            .get("next_offset")
            .and_then(Value::as_u64)
            .map(|value| value as usize);
        match next {
            Some(next) if next > offset && content.len() < MAX_LOG_BYTES => offset = next,
            _ => break,
        }
    }
    (!content.is_empty()).then_some(content)
}

/// worker 的 `result.json` 里有 Manager 现算不出来的口径字段，回填到投影上。
///
/// 只回填**口径与索引**字段，不覆盖 Manager 从 `JobRecord` 算出的判定：
/// `leaderboard_eligible` 与 `state` 的权威源仍是 Manager 的调度记录。
pub(crate) fn apply_result_metrics(feedback: &mut AttemptFeedback) {
    let result = &feedback.result;
    let fingerprint = result.get("environment_fingerprint");
    feedback.runtime_version = fingerprint
        .and_then(|fp| fp.get("runtime"))
        .and_then(|rt| rt.get("version"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .or(feedback.runtime_version.take());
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

    let hw = result
        .get("metrics")
        .and_then(|metrics| metrics.get("hw_summary"));
    feedback.primary_cluster = hw
        .and_then(|summary| summary.get("primary_cluster"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .or(feedback.primary_cluster.take());

    // L1 的 latency 是唯一权威：median 只从 `metrics.candidate_ms.median` 读。
    feedback.median_ms = result
        .get("metrics")
        .and_then(|metrics| metrics.get("candidate_ms"))
        .and_then(|latency| latency.get("median"))
        .and_then(Value::as_f64)
        .or(feedback.median_ms);
    feedback.speedup = result
        .get("metrics")
        .and_then(|metrics| metrics.get("speedup"))
        .and_then(Value::as_f64)
        .or(feedback.speedup);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// worker 的 `result.json` 里带着 Manager 从 `JobRecord` 现算不出来的口径字段，
    /// 回填必须真的生效——否则 `/compare` 会把两次同口径的作业说成不可比。
    #[test]
    fn worker_result_backfills_the_measurement_context() {
        // 起点全是 None：口径只能来自 worker 的 L1，Manager 不许凭空造值。
        let mut feedback = AttemptFeedback {
            hw_spec: None,
            hw_privilege: None,
            hw_roi_gated: None,
            primary_cluster: None,
            median_ms: None,
            speedup: None,
            result: json!({
                "environment_fingerprint": {
                    "hw_spec": "hw/2",
                    "hw_privilege": "user",
                    "hw_roi_gated": true
                },
                "metrics": {
                    "candidate_ms": {"median": 0.118},
                    "speedup": 3.5,
                    "hw_summary": {"primary_cluster": "A100"}
                }
            }),
            ..Default::default()
        };
        apply_result_metrics(&mut feedback);
        assert_eq!(feedback.hw_spec.as_deref(), Some("hw/2"));
        assert_eq!(feedback.hw_privilege.as_deref(), Some("user"));
        assert_eq!(feedback.hw_roi_gated, Some(true));
        assert_eq!(feedback.primary_cluster.as_deref(), Some("A100"));
        assert_eq!(feedback.median_ms, Some(0.118));
        assert_eq!(feedback.speedup, Some(3.5));
    }

    /// 口径缺失时必须保持 `None`，不能被 L1 的 null 覆盖成假值，
    /// 也不能反过来把 Manager 已算出的值抹掉。
    #[test]
    fn missing_context_stays_none_and_never_invents_a_value() {
        let mut feedback = AttemptFeedback {
            hw_spec: Some("hw/2".to_string()),
            hw_roi_gated: Some(false),
            median_ms: Some(1.0),
            result: json!({
                "environment_fingerprint": {"hw_spec": null, "hw_roi_gated": null},
                "metrics": {"candidate_ms": {"median": null}, "speedup": null}
            }),
            ..Default::default()
        };
        apply_result_metrics(&mut feedback);
        assert_eq!(
            feedback.hw_spec.as_deref(),
            Some("hw/2"),
            "L1 的 null 不得抹掉 Manager 已算出的口径"
        );
        assert_eq!(feedback.hw_roi_gated, Some(false));
        assert_eq!(feedback.median_ms, Some(1.0));
        assert_eq!(
            feedback.speedup, None,
            "L1 明确 null 的 speedup 不该被 0 冒充"
        );
    }
}
