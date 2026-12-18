//! 四级反馈的关系库存储（M5-1）。
//!
//! 冷热分离（L1 永久 / L2 中期 / L3 限额可裁剪），与调度用的 `manager.sqlite` 分库：
//! - 调度状态（排队、租约、事件幂等）是热路径，改它会影响既有 113 条测试的隐含假设，
//!   所以本库只做**投影写入**：`JobRecord` 仍是权威源，这里是它的派生账本；
//! - 写入幂等（`INSERT OR REPLACE` 按 attempt 主键），重复上报不会产生重复行；
//! - **L4 `trace` 刻意不落库**：trace 只留 worker 本地，Manager 不拉取、不代理。
//!
//! 表结构对齐 `DRAFT_feedback-architecture §1.3`。

use std::path::Path;
use std::sync::{Arc, Mutex};

use rvbench_protocol::{JobRecord, JobState};
use serde_json::{Value, json};

/// 一次 attempt 的 L1/L2/L3 投影（由 worker 终态事件或 `/jobs/{id}` 轮询得到）。
#[derive(Debug, Clone, Default)]
pub struct AttemptFeedback {
    pub job_id: String,
    pub attempt_id: String,
    pub attempt_seq: i64,
    pub worker_id: String,
    pub board_id: String,
    pub instance_id: String,
    pub runtime_id: String,
    pub runtime_version: Option<String>,
    pub context_id: Option<String>,
    pub state: String,
    pub formal: bool,
    pub leaderboard_eligible: bool,
    pub median_ms: Option<f64>,
    pub speedup: Option<f64>,
    pub primary_cluster: Option<String>,
    pub primary_ipc: Option<f64>,
    pub primary_l1d_miss_rate: Option<f64>,
    pub hw_stability: Option<String>,
    /// 硬件计数器规格（metal 声明的 spec id）。跨 spec 比较没有意义。
    pub hw_spec: Option<String>,
    /// 采集权限（`root` / `user`）。不同权限下能读到的计数器集合不同。
    pub hw_privilege: Option<String>,
    /// ROI 门控是否真的生效。`false` 的数据含非算子开销，不得与 `true` 同榜。
    pub hw_roi_gated: Option<bool>,
    /// L1 `result.json` 原文。
    pub result: Value,
    /// L2 `report.json` 原文（可 TTL 裁剪）。
    pub report: Option<Value>,
    /// L3 分阶段日志：`(stage, stream, content)`。
    pub logs: Vec<(String, String, String)>,
    pub source_sha256: Option<String>,
    pub source_kind: Option<String>,
    pub source: Option<String>,
    pub created_at: String,
    pub finished_at: Option<String>,
}

/// 单阶段日志的硬上限（Manager 侧）：超出即截断并标 truncated。
pub const STAGE_LOG_CAP: usize = 32 * 1024;

/// L2 `job_reports` 的保留天数。L1 永久不可裁剪；L2 是可重建的投影。
pub const REPORT_TTL_DAYS: i64 = 90;

/// L3 `job_stage_logs` 的保留天数。原始日志体量最大，最先被裁。
pub const STAGE_LOG_TTL_DAYS: i64 = 14;

const SCHEMA: &str = r#"
PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;

-- 内容寻址源码库：去重存储，支撑任意历史任务精确回放。
CREATE TABLE IF NOT EXISTS sources (
  sha256      TEXT PRIMARY KEY,
  source_kind TEXT,
  size_bytes  INTEGER NOT NULL,
  content     BLOB NOT NULL,
  created_at  TEXT NOT NULL
);

-- L1 永久不可变账本：每次 attempt 独立一行，绝不覆盖历史。
CREATE TABLE IF NOT EXISTS job_attempts (
  attempt_id            TEXT PRIMARY KEY,
  job_id                TEXT NOT NULL,
  attempt_seq           INTEGER NOT NULL,
  worker_id             TEXT NOT NULL,
  board_id              TEXT NOT NULL,
  instance_id           TEXT NOT NULL,
  runtime_id            TEXT NOT NULL,
  runtime_version       TEXT,
  context_id            TEXT,
  state                 TEXT NOT NULL,
  formal                INTEGER NOT NULL DEFAULT 0,
  leaderboard_eligible  INTEGER NOT NULL DEFAULT 0,
  median_ms             REAL,
  speedup               REAL,
  primary_cluster       TEXT,
  primary_ipc           REAL,
  primary_l1d_miss_rate REAL,
  hw_stability          TEXT,
  hw_spec               TEXT,
  hw_privilege          TEXT,
  hw_roi_gated          INTEGER,
  result_json           TEXT NOT NULL,
  created_at            TEXT NOT NULL,
  finished_at           TEXT
);
CREATE INDEX IF NOT EXISTS idx_attempts_job ON job_attempts(job_id);
CREATE INDEX IF NOT EXISTS idx_attempts_cluster ON job_attempts(primary_cluster);
CREATE INDEX IF NOT EXISTS idx_attempts_ipc ON job_attempts(primary_ipc);

-- L2 中期保留：可按 TTL 独立裁剪，不影响 L1。
CREATE TABLE IF NOT EXISTS job_reports (
  attempt_id  TEXT PRIMARY KEY REFERENCES job_attempts(attempt_id),
  job_id      TEXT NOT NULL,
  report_json TEXT NOT NULL,
  created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reports_job ON job_reports(job_id);

-- L3 分阶段原始文本：单阶段有硬上限，可按 TTL 独立裁剪。
CREATE TABLE IF NOT EXISTS job_stage_logs (
  attempt_id TEXT NOT NULL REFERENCES job_attempts(attempt_id),
  stage      TEXT NOT NULL,
  stream     TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  truncated  INTEGER NOT NULL DEFAULT 0,
  content    TEXT NOT NULL,
  PRIMARY KEY (attempt_id, stage, stream)
);

-- Suite 聚合运行表：打通在线评测与离线 eval_results.schema.json。
CREATE TABLE IF NOT EXISTS suite_runs (
  suite_run_id TEXT PRIMARY KEY,
  owner_sub    TEXT,
  suite_name   TEXT NOT NULL,
  public_sha   TEXT NOT NULL,
  hidden_sha   TEXT,
  visibility   TEXT NOT NULL,
  summary_json TEXT NOT NULL,
  created_at   TEXT NOT NULL,
  finished_at  TEXT
);
"#;

/// 反馈库句柄。线程安全（连接加锁），可随 `Arc<Manager>` 共享。
#[derive(Clone)]
pub struct FeedbackStore {
    connection: Arc<Mutex<rusqlite::Connection>>,
}

impl FeedbackStore {
    /// 打开并建表。`path` 建议是 `<data_dir>/feedback.sqlite`。
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let connection = rusqlite::Connection::open(path)?;
        connection.busy_timeout(std::time::Duration::from_secs(5))?;
        connection.execute_batch(SCHEMA)?;
        // 兼容迁移：老 feedback.sqlite 没有口径三列。`CREATE TABLE IF NOT EXISTS`
        // 不会给已存在的表补列，缺列会让 record() 直接报 "no such column"。
        for (column, kind) in [
            ("hw_spec", "TEXT"),
            ("hw_privilege", "TEXT"),
            ("hw_roi_gated", "INTEGER"),
        ] {
            let present: i64 = connection.query_row(
                "SELECT COUNT(*) FROM pragma_table_info('job_attempts') WHERE name=?1",
                rusqlite::params![column],
                |row| row.get(0),
            )?;
            if present == 0 {
                connection.execute(
                    &format!("ALTER TABLE job_attempts ADD COLUMN {column} {kind}"),
                    [],
                )?;
            }
        }
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    /// 启动自检：确认五张核心表均已建立。
    ///
    /// 缺表直接报错而不是"用到再说"：反馈端点在缺表时会退化成 404，
    /// 看起来像"这个作业没有报告"，实际是库没建起来。
    pub fn self_check(&self) -> rusqlite::Result<()> {
        let connection = self.connection.lock().expect("feedback store poisoned");
        for table in [
            "sources",
            "job_attempts",
            "job_reports",
            "job_stage_logs",
            "suite_runs",
        ] {
            let exists: i64 = connection.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
                rusqlite::params![table],
                |row| row.get(0),
            )?;
            if exists == 0 {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }
        }
        Ok(())
    }

    /// 按 TTL 裁剪 L2/L3。**L1 永不裁剪**：它是不可变存证，删掉就再也说不清
    /// "这个作业当时跑出了什么"。
    ///
    /// `now` 由调用方给（RFC3339），测试里可以固定时间。
    /// 返回被删的行数 `(reports, log_files)`。
    pub fn prune(&self, now: &str) -> rusqlite::Result<(usize, usize)> {
        let connection = self.connection.lock().expect("feedback store poisoned");
        // `created_at` 是 RFC3339（带 `T`），SQLite 的 `datetime()` 产出空格分隔的串，
        // 裸比较会把所有行都判成"更早"从而一次删光。两侧都过 `datetime()` 归一化。
        let reports = connection.execute(
            "DELETE FROM job_reports
             WHERE datetime(created_at) < datetime(?1, ?2)",
            rusqlite::params![now, format!("-{REPORT_TTL_DAYS} days")],
        )?;
        // `job_stage_logs` 没有自己的时间列，借 attempt 的落库时间判断。
        let logs = connection.execute(
            "DELETE FROM job_stage_logs
             WHERE attempt_id IN (
                 SELECT attempt_id FROM job_attempts
                 WHERE datetime(created_at) < datetime(?1, ?2)
             )",
            rusqlite::params![now, format!("-{STAGE_LOG_TTL_DAYS} days")],
        )?;
        Ok((reports, logs))
    }

    /// 写一次 attempt 的 L1/L2/L3。幂等：同一 `attempt_id` 重复写不会产生重复行。
    ///
    /// **L1 不可覆盖**：`job_attempts` 用 `INSERT OR IGNORE`，
    /// 二次上报只补 L2/L3（report / logs 可裁剪重建），不改已落盘的存证。
    pub fn record(&self, feedback: &AttemptFeedback) -> rusqlite::Result<()> {
        let mut connection = self.connection.lock().expect("feedback store poisoned");
        let tx = connection.transaction()?;
        tx.execute(
            "INSERT OR IGNORE INTO job_attempts (
                attempt_id, job_id, attempt_seq, worker_id, board_id, instance_id,
                runtime_id, runtime_version, context_id, state, formal,
                leaderboard_eligible, median_ms, speedup, primary_cluster,
                primary_ipc, primary_l1d_miss_rate, hw_stability, hw_spec,
                hw_privilege, hw_roi_gated, result_json, created_at, finished_at
            ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24)",
            rusqlite::params![
                feedback.attempt_id,
                feedback.job_id,
                feedback.attempt_seq,
                feedback.worker_id,
                feedback.board_id,
                feedback.instance_id,
                feedback.runtime_id,
                feedback.runtime_version,
                feedback.context_id,
                feedback.state,
                i64::from(feedback.formal),
                i64::from(feedback.leaderboard_eligible),
                feedback.median_ms,
                feedback.speedup,
                feedback.primary_cluster,
                feedback.primary_ipc,
                feedback.primary_l1d_miss_rate,
                feedback.hw_stability,
                feedback.hw_spec,
                feedback.hw_privilege,
                feedback.hw_roi_gated.map(i64::from),
                feedback.result.to_string(),
                feedback.created_at,
                feedback.finished_at,
            ],
        )?;
        if let Some(report) = &feedback.report {
            tx.execute(
                "INSERT OR REPLACE INTO job_reports (attempt_id, job_id, report_json, created_at)
                 VALUES (?1,?2,?3,?4)",
                rusqlite::params![
                    feedback.attempt_id,
                    feedback.job_id,
                    report.to_string(),
                    feedback.created_at,
                ],
            )?;
        }
        for (stage, stream, content) in &feedback.logs {
            let original_len = content.len() as i64;
            let (body, truncated) = truncate(content, STAGE_LOG_CAP);
            tx.execute(
                "INSERT OR REPLACE INTO job_stage_logs
                 (attempt_id, stage, stream, size_bytes, truncated, content)
                 VALUES (?1,?2,?3,?4,?5,?6)",
                rusqlite::params![
                    feedback.attempt_id,
                    stage,
                    stream,
                    original_len,
                    i64::from(truncated),
                    body,
                ],
            )?;
        }
        if let (Some(sha), Some(source)) = (&feedback.source_sha256, &feedback.source) {
            tx.execute(
                "INSERT OR IGNORE INTO sources (sha256, source_kind, size_bytes, content, created_at)
                 VALUES (?1,?2,?3,?4,?5)",
                rusqlite::params![
                    sha,
                    feedback.source_kind,
                    source.len() as i64,
                    source.as_bytes(),
                    feedback.created_at,
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// 轻量判断某作业是否已有 L2 报告（避免反序列化整份 JSON）。
    pub fn has_report(&self, job_id: &str) -> rusqlite::Result<bool> {
        let connection = self.connection.lock().expect("feedback store poisoned");
        let exists: i64 = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM job_reports WHERE job_id=?1 LIMIT 1)",
            rusqlite::params![job_id],
            |row| row.get(0),
        )?;
        Ok(exists != 0)
    }

    /// 读某作业最新 attempt 的 L1（`?attempt_id=` 可查历史）。
    pub fn result(
        &self,
        job_id: &str,
        attempt_id: Option<&str>,
    ) -> rusqlite::Result<Option<Value>> {
        let connection = self.connection.lock().expect("feedback store poisoned");
        let sql = match attempt_id {
            Some(_) => "SELECT result_json FROM job_attempts WHERE job_id=?1 AND attempt_id=?2",
            None => {
                "SELECT result_json FROM job_attempts WHERE job_id=?1 \
                     ORDER BY attempt_seq DESC, created_at DESC LIMIT 1"
            }
        };
        let mut statement = connection.prepare(sql)?;
        let mut rows = match attempt_id {
            Some(attempt) => statement.query(rusqlite::params![job_id, attempt])?,
            None => statement.query(rusqlite::params![job_id])?,
        };
        match rows.next()? {
            Some(row) => Ok(serde_json::from_str(row.get_ref(0)?.as_str()?).ok()),
            None => Ok(None),
        }
    }

    /// 某作业的全部 attempt 摘要（最新在前）。
    pub fn attempts(&self, job_id: &str) -> rusqlite::Result<Vec<Value>> {
        let connection = self.connection.lock().expect("feedback store poisoned");
        let mut statement = connection.prepare(
            "SELECT attempt_id, attempt_seq, worker_id, board_id, runtime_id, runtime_version,
                    state, leaderboard_eligible, median_ms, speedup, primary_cluster,
                    primary_ipc, hw_stability, created_at, finished_at
             FROM job_attempts WHERE job_id=?1 ORDER BY attempt_seq DESC, created_at DESC",
        )?;
        let rows = statement.query_map(rusqlite::params![job_id], |row| {
            Ok(json!({
                "attempt_id": row.get::<_, String>(0)?,
                "attempt_seq": row.get::<_, i64>(1)?,
                "worker_id": row.get::<_, String>(2)?,
                "board_id": row.get::<_, String>(3)?,
                "runtime": {
                    "id": row.get::<_, String>(4)?,
                    "version": row.get::<_, Option<String>>(5)?,
                },
                "state": row.get::<_, String>(6)?,
                "leaderboard_eligible": row.get::<_, i64>(7)? != 0,
                "median_ms": row.get::<_, Option<f64>>(8)?,
                "speedup": row.get::<_, Option<f64>>(9)?,
                "primary_cluster": row.get::<_, Option<String>>(10)?,
                "primary_ipc": row.get::<_, Option<f64>>(11)?,
                "hw_stability": row.get::<_, Option<String>>(12)?,
                "created_at": row.get::<_, String>(13)?,
                "finished_at": row.get::<_, Option<String>>(14)?,
            }))
        })?;
        rows.collect::<rusqlite::Result<Vec<Value>>>()
    }

    /// 读 L2。`redacted=true` 时清空敏感字段（隐藏用例防逆向）。
    pub fn report(&self, job_id: &str, redacted: bool) -> rusqlite::Result<Option<Value>> {
        let connection = self.connection.lock().expect("feedback store poisoned");
        let mut statement = connection.prepare(
            "SELECT r.report_json FROM job_reports r
             JOIN job_attempts a ON a.attempt_id = r.attempt_id
             WHERE r.job_id=?1 ORDER BY a.attempt_seq DESC, a.created_at DESC LIMIT 1",
        )?;
        let mut rows = statement.query(rusqlite::params![job_id])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let value: Value = serde_json::from_str(row.get_ref(0)?.as_str()?).unwrap_or(Value::Null);
        Ok(Some(if redacted {
            redact_report(&value)
        } else {
            value
        }))
    }

    /// 读 L3 分阶段日志，按 `offset`/`limit` 分页。
    pub fn logs(
        &self,
        job_id: &str,
        stage: Option<&str>,
        stream: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> rusqlite::Result<Option<Value>> {
        let connection = self.connection.lock().expect("feedback store poisoned");
        let mut statement = connection.prepare(
            "SELECT l.stage, l.stream, l.size_bytes, l.truncated, l.content
             FROM job_stage_logs l
             JOIN job_attempts a ON a.attempt_id = l.attempt_id
             WHERE a.job_id=?1
               AND (?2 IS NULL OR l.stage=?2)
               AND (?3 IS NULL OR l.stream=?3)
             ORDER BY a.attempt_seq DESC, l.stage, l.stream LIMIT 1",
        )?;
        let mut rows = statement.query(rusqlite::params![job_id, stage, stream])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let content = row.get::<_, String>(4)?;
        // 日志里全是中文与编译诊断，按字节切会切在 UTF-8 序列中间直接 panic。
        // offset/limit 仍按字节对外（与 worker 端 `/logs` 口径一致），两端都向下吸附到字符边界：
        // 这样返回的字节数永不超过 limit，被切掉的字符不会丢——next_offset 正好指向它的起点。
        let (start, end) = page_bounds(&content, offset, limit);
        Ok(Some(json!({
            "job_id": job_id,
            "stage": row.get::<_, String>(0)?,
            "stream": row.get::<_, String>(1)?,
            "size_bytes": row.get::<_, i64>(2)?,
            "truncated": row.get::<_, i64>(3)? != 0,
            "offset": start,
            "limit": limit,
            "next_offset": if end < content.len() { Some(end) } else { None },
            "content": &content[start..end],
        })))
    }

    /// 从一条 `JobRecord` 构造投影（迁移与轮询补齐共用）。
    pub fn from_record(record: &JobRecord, attempt_seq: i64) -> AttemptFeedback {
        let details = record
            .evaluation
            .as_ref()
            .map(|phase| phase.details.additional_properties.clone())
            .unwrap_or_default();
        let stamp = crate::runtimes::stamp(record);
        let runtime_id = stamp.id;
        let runtime_version = stamp.version;
        let hardware = record
            .evaluation
            .as_ref()
            .and_then(|phase| phase.hardware.as_ref());
        let primary_cluster = hardware.and_then(|hw| hw.scope.cluster.clone());
        let primary_ipc = hardware.and_then(|hw| hw.derived.ipc);
        let primary_l1d = hardware.and_then(|hw| hw.derived.l1d_miss_rate);
        let hw_stability = hardware.map(|hw| {
            match hw.scope.cv_max {
                Some(cv) if cv > 0.10 => "unstable",
                Some(cv) if cv >= 0.05 => "warning",
                _ if hw.unstable => "unstable",
                _ => "stable",
            }
            .to_string()
        });
        let correct = details.get("correct").and_then(Value::as_bool);
        let median = details.get("median_ms").and_then(Value::as_f64);
        // 口径三件套走 details 侧信道（wire 1.5.0 的 HardwareMetrics 带不了）：
        // 缺省必须是 `None`，不是 `false` / `"unknown"`——用假值冒充会让 /compare
        // 把"没采到"误判成"口径不同"。
        let hw_roi_gated = details.get("hw_roi_gated").and_then(Value::as_bool);
        let hw_spec = details
            .get("hw_spec")
            .and_then(Value::as_str)
            .map(str::to_string);
        let hw_privilege = details
            .get("hw_privilege")
            .and_then(Value::as_str)
            .map(str::to_string);
        let reference = details
            .get("reference_samples_ms")
            .and_then(Value::as_array)
            .filter(|samples| !samples.is_empty())
            .and_then(|samples| {
                let values: Vec<f64> = samples.iter().filter_map(Value::as_f64).collect();
                rvbench_protocol::console::median(values)
            });
        AttemptFeedback {
            job_id: record.job_id.clone(),
            attempt_id: record
                .attempt_id
                .clone()
                .unwrap_or_else(|| record.job_id.clone()),
            attempt_seq,
            worker_id: record.worker_id.clone(),
            board_id: record.board_id.clone(),
            instance_id: record.instance_id.clone(),
            runtime_id,
            runtime_version,
            context_id: hardware.and_then(|hw| hw.scope.cluster.clone()),
            state: state_text(&record.state),
            formal: crate::runtimes::job_status(record).is_formal(),
            leaderboard_eligible: record.state == JobState::Done
                && record.request.kind == rvbench_protocol::JobKind::Performance
                && correct != Some(false)
                && crate::runtimes::job_status(record).is_formal()
                && !hardware.is_some_and(|hw| hw.unstable),
            median_ms: median,
            speedup: match (median, reference) {
                (Some(median), Some(reference)) if median > 0.0 => Some(reference / median),
                _ => None,
            },
            primary_cluster,
            primary_ipc,
            primary_l1d_miss_rate: primary_l1d,
            hw_stability,
            hw_spec,
            hw_privilege,
            hw_roi_gated,
            result: json!({
                "job_id": record.job_id,
                "attempt_id": record.attempt_id,
                "state": state_text(&record.state),
                "request": record.request,
                "worker_id": record.worker_id,
                "board_id": record.board_id,
                "instance_id": record.instance_id,
                "submitted_at": record.submitted_at,
                "started_at": record.started_at,
                "finished_at": record.finished_at,
                "compilation": record.compilation,
                "evaluation": record.evaluation,
                "error": record.error,
            }),
            report: None,
            logs: Vec::new(),
            source_sha256: Some(rvbench_protocol::json::sha256(
                record
                    .request
                    .source
                    .as_deref()
                    .unwrap_or_default()
                    .as_bytes(),
            )),
            source_kind: record.request.source_kind.as_ref().map(|k| k.to_string()),
            source: record.request.source.clone(),
            created_at: record.submitted_at.clone(),
            finished_at: record.finished_at.clone(),
        }
    }
}

/// 隐藏用例的 `attributes` 标记键（与 worker 侧 `feedback::HIDDEN_ATTRIBUTE` 同名同义）。
pub const HIDDEN_ATTRIBUTE: &str = "hidden_case";

/// 请求是否声明为隐藏用例。判据只看权威 `JobRecord`，不看查询参数：
/// 由调用方传 `?redacted=false` 来关脱敏，等于给任何人一把绕过隐藏用例保护的钥匙。
pub fn is_hidden_record(record: &JobRecord) -> bool {
    record
        .request
        .attributes
        .as_ref()
        .and_then(|attributes| attributes.additional_properties.get(HIDDEN_ATTRIBUTE))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// 隐藏用例脱敏：保留能判断"是否失败"的事实，清掉能反推测试集的内容。
///
/// 保留 `outcome` / `error.code` / `passed` / `mismatch_ratio`；
/// 清零 `worst_samples`（index 直接指出测试集坐标）、`total_elements`（暴露 shape 乘积）、
/// 全部耗时（隐藏用例的 shape 不公开，耗时本身没有可复现的参照）与日志入口。
///
/// L2 schema 本身没有 `shape` / `seed` 字段，所以这里不需要清它们；
/// 那是 L1 的事，由 worker 在落盘时处理（契约 `job_result.schema.json` 的 `allOf` 钉死）。
pub fn redact_report(report: &Value) -> Value {
    let mut out = report.clone();
    if let Some(object) = out.as_object_mut() {
        object.insert("redacted".to_string(), Value::Bool(true));
        if let Some(correctness) = object.get_mut("correctness").and_then(Value::as_object_mut) {
            correctness.insert("worst_samples".to_string(), json!([]));
            correctness.insert("total_elements".to_string(), Value::Null);
            correctness.insert("mismatch_count".to_string(), Value::Null);
            correctness.insert("nan_count".to_string(), Value::Null);
            correctness.insert("inf_count".to_string(), Value::Null);
        }
        if let Some(performance) = object.get_mut("performance").and_then(Value::as_object_mut) {
            performance.insert("candidate_ms".to_string(), Value::Null);
            performance.insert("reference_ms".to_string(), Value::Null);
            performance.insert("speedup".to_string(), Value::Null);
            performance.insert("runtime_breakdown_ms".to_string(), Value::Null);
        }
        if let Some(logs) = object.get_mut("available_logs") {
            *logs = json!([]);
        }
    }
    out
}

/// 截断到上限：保留头尾，中间写明丢了多少字节。
///
/// 上限按字节算（与 `size_bytes` 口径一致），但切点必须落在 UTF-8 字符边界上：
/// 编译诊断与中文日志里切在多字节序列中间会 panic。
fn truncate(text: &str, cap: usize) -> (String, bool) {
    if text.len() <= cap {
        return (text.to_string(), false);
    }
    let keep = cap / 2;
    let head = floor_char_boundary(text, keep);
    let tail_start = ceil_char_boundary(text, text.len() - keep);
    let dropped = tail_start - head;
    (
        format!(
            "{}\n…[truncated {dropped} bytes]…\n{}",
            &text[..head],
            &text[tail_start..]
        ),
        true,
    )
}

/// 不超过 `index` 的最大字符边界（`str::floor_char_boundary` 的稳定版）。
fn floor_char_boundary(text: &str, index: usize) -> usize {
    let mut at = index.min(text.len());
    while at > 0 && !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// 不小于 `index` 的最小字符边界（`str::ceil_char_boundary` 的稳定版）。
fn ceil_char_boundary(text: &str, index: usize) -> usize {
    let mut at = index.min(text.len());
    while at < text.len() && !text.is_char_boundary(at) {
        at += 1;
    }
    at
}

/// 按字节上限分页的返回片。`end` 向内吸附，保证不切半个字符。
fn page_bounds(text: &str, offset: usize, limit: usize) -> (usize, usize) {
    let start = floor_char_boundary(text, offset.min(text.len()));
    let end = floor_char_boundary(text, start.saturating_add(limit).min(text.len()));
    (start, end)
}

fn state_text(state: &JobState) -> String {
    serde_json::to_value(state)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> FeedbackStore {
        let dir = tempfile::tempdir().expect("temp dir");
        // tempdir 在测试结束时会删目录，这里用它的路径即可（连接已持有文件句柄）。
        FeedbackStore::open(&dir.path().join("feedback.sqlite")).expect("open")
    }

    fn sample(attempt_id: &str, seq: i64) -> AttemptFeedback {
        AttemptFeedback {
            job_id: "job-1".to_string(),
            attempt_id: attempt_id.to_string(),
            attempt_seq: seq,
            worker_id: "w1".to_string(),
            board_id: "b1".to_string(),
            instance_id: "i1".to_string(),
            runtime_id: "llvm".to_string(),
            runtime_version: Some("0.2.0".to_string()),
            context_id: Some("A100".to_string()),
            state: "done".to_string(),
            formal: true,
            leaderboard_eligible: true,
            median_ms: Some(1.5),
            speedup: Some(2.0),
            primary_cluster: Some("A100".to_string()),
            primary_ipc: Some(0.7),
            primary_l1d_miss_rate: Some(0.03),
            hw_stability: Some("stable".to_string()),
            hw_spec: Some("hw/2".to_string()),
            hw_privilege: Some("user".to_string()),
            hw_roi_gated: Some(false),
            result: json!({"schema_version": "rvbench-result/1.0", "job_id": "job-1"}),
            report: Some(json!({
                "schema_version": "rvbench-report/1.0",
                "outcome": "failed",
                "correctness": {
                    "passed": false,
                    "mismatch_ratio": 0.01,
                    "total_elements": 4096,
                    "worst_samples": [{"index": [3], "candidate": 1.0, "reference": 0.0}],
                },
                "performance": {"candidate_ms": {"median": 1.5}, "speedup": 2.0},
                "available_logs": [{"stage": "build", "stream": "combined", "size_bytes": 10}],
            })),
            logs: vec![(
                "measure".to_string(),
                "stdout".to_string(),
                "x".repeat(STAGE_LOG_CAP + 100),
            )],
            source_sha256: Some("a".repeat(64)),
            source_kind: Some("c".to_string()),
            source: Some("void candidate(){}".to_string()),
            created_at: "2026-12-09T00:00:00Z".to_string(),
            finished_at: Some("2026-12-09T00:00:10Z".to_string()),
        }
    }

    #[test]
    fn l1_is_never_overwritten_by_a_second_report() {
        let store = store();
        store.record(&sample("att-1", 1)).expect("first record");
        let mut second = sample("att-1", 1);
        second.median_ms = Some(999.0);
        store.record(&second).expect("second record");
        let attempts = store.attempts("job-1").expect("attempts");
        assert_eq!(attempts.len(), 1, "同一 attempt 只能有一行 L1");
        assert_eq!(
            attempts[0]["median_ms"].as_f64(),
            Some(1.5),
            "L1 存证不可被二次上报覆盖"
        );
    }

    #[test]
    fn attempts_are_ordered_newest_first_and_all_kept() {
        let store = store();
        store.record(&sample("att-1", 1)).expect("record 1");
        store.record(&sample("att-2", 2)).expect("record 2");
        let attempts = store.attempts("job-1").expect("attempts");
        assert_eq!(attempts.len(), 2, "历史 attempt 绝不被覆盖");
        assert_eq!(attempts[0]["attempt_id"], "att-2");
        assert_eq!(attempts[1]["attempt_id"], "att-1");
    }

    #[test]
    fn stage_logs_are_capped_and_marked_truncated() {
        let store = store();
        store.record(&sample("att-1", 1)).expect("record");
        // 上限是按字节算的；ASCII 重复串正好 1 字节 1 字符，所以长度就是字节数。
        let log = store
            .logs("job-1", Some("measure"), Some("stdout"), 0, STAGE_LOG_CAP)
            .expect("logs")
            .expect("present");
        assert_eq!(log["truncated"], true, "超上限必须标记 truncated");
        assert!(
            log["content"].as_str().unwrap().contains("truncated"),
            "截断必须写明丢了多少字节"
        );
    }

    #[test]
    fn logs_support_paging_with_next_offset() {
        let store = store();
        let mut feedback = sample("att-1", 1);
        feedback.logs = vec![(
            "build".to_string(),
            "combined".to_string(),
            "abcdefghij".to_string(),
        )];
        store.record(&feedback).expect("record");
        let page = store
            .logs("job-1", Some("build"), None, 3, 4)
            .expect("logs")
            .expect("present");
        assert_eq!(page["content"], "defg");
        assert_eq!(page["next_offset"], 7);
        let last = store
            .logs("job-1", Some("build"), None, 7, 100)
            .expect("logs")
            .expect("present");
        assert_eq!(last["next_offset"], Value::Null);
    }

    #[test]
    fn redacted_reports_drop_samples_and_timings() {
        let store = store();
        store.record(&sample("att-1", 1)).expect("record");
        let redacted = store
            .report("job-1", true)
            .expect("report")
            .expect("present");
        assert_eq!(redacted["redacted"], true);
        assert_eq!(redacted["correctness"]["worst_samples"], json!([]));
        assert_eq!(redacted["correctness"]["total_elements"], Value::Null);
        assert_eq!(redacted["performance"]["speedup"], Value::Null);
        assert_eq!(redacted["available_logs"], json!([]));
        // 能判断"失败"的事实必须保留，否则脱敏会把诊断也一起抹掉。
        assert_eq!(redacted["outcome"], "failed");
        assert_eq!(redacted["correctness"]["passed"], false);
        assert_eq!(redacted["correctness"]["mismatch_ratio"], 0.01);
    }

    #[test]
    fn unredacted_report_keeps_everything() {
        let store = store();
        store.record(&sample("att-1", 1)).expect("record");
        let full = store
            .report("job-1", false)
            .expect("report")
            .expect("present");
        assert_eq!(full["redacted"], Value::Null);
        assert_eq!(full["correctness"]["worst_samples"][0]["index"], json!([3]));
    }

    #[test]
    fn missing_job_returns_none_instead_of_erroring() {
        let store = store();
        assert!(store.result("nope", None).expect("query").is_none());
        assert!(store.report("nope", false).expect("query").is_none());
        assert!(
            store
                .logs("nope", None, None, 0, 10)
                .expect("query")
                .is_none()
        );
    }

    #[test]
    fn result_can_be_read_by_explicit_attempt_id() {
        let store = store();
        store.record(&sample("att-1", 1)).expect("record 1");
        store.record(&sample("att-2", 2)).expect("record 2");
        let latest = store
            .result("job-1", None)
            .expect("query")
            .expect("present");
        assert_eq!(latest["job_id"], "job-1");
        let historical = store
            .result("job-1", Some("att-1"))
            .expect("query")
            .expect("present");
        assert_eq!(historical["attempt_id"], Value::Null);
        assert!(
            store
                .result("job-1", Some("att-9"))
                .expect("query")
                .is_none(),
            "不存在的 attempt 必须返回 None"
        );
    }

    /// 日志里全是中文与编译诊断：切点落在多字节序列中间会让切片直接 panic。
    /// 这条测试钉死"任何 offset/limit 组合都不 panic，且返回的仍是合法 UTF-8"。
    #[test]
    fn multibyte_logs_never_panic_on_any_offset_or_limit() {
        let store = store();
        let mut feedback = sample("att-1", 1);
        // 每个汉字 3 字节，ASCII 1 字节：切点必然大量落在序列中间。
        let body = "编译失败: 未定义符号 αβγ\n".repeat(40);
        feedback.logs = vec![("build".to_string(), "stderr".to_string(), body.clone())];
        store.record(&feedback).expect("record");

        for offset in 0..=body.len() + 4 {
            for limit in [1usize, 2, 3, 5, 7, 64, STAGE_LOG_CAP] {
                let page = store
                    .logs("job-1", Some("build"), Some("stderr"), offset, limit)
                    .expect("logs must not error")
                    .expect("present");
                let content = page["content"].as_str().expect("content is a string");
                assert!(
                    content.len() <= limit,
                    "返回的字节数不能超过 limit（offset={offset} limit={limit}）"
                );
                let next = page["next_offset"].as_u64();
                assert_eq!(
                    next.is_some(),
                    page["offset"].as_u64().unwrap() as usize + content.len() < body.len(),
                    "next_offset 只能在还有剩余时给出"
                );
            }
        }
    }

    /// 截断标记也必须落在字符边界上，否则写入阶段就会 panic。
    #[test]
    fn truncating_multibyte_text_keeps_valid_utf8() {
        let text = "错误".repeat(200); // 1200 字节，上限设小一点强制截断
        let (body, truncated) = truncate(&text, 100);
        assert!(truncated);
        assert!(body.contains("truncated"));
        // 头尾各保留一段原文，中间是说明。
        assert!(body.starts_with('错'));
        assert!(body.ends_with('误'));
        // 丢掉的是原始内容，不是说明行本身。
        let dropped: usize = body
            .lines()
            .find_map(|line| {
                line.strip_prefix("…[truncated ")
                    .and_then(|rest| rest.strip_suffix(" bytes]…"))
                    .and_then(|n| n.parse().ok())
            })
            .expect("must state how many bytes were dropped");
        assert!(dropped > 0);
    }

    /// TTL 裁剪只动 L2/L3，L1 存证必须原样保留。
    #[test]
    fn prune_drops_stale_l2_and_l3_but_never_touches_l1() {
        let store = store();
        let mut old = sample("att-old", 1);
        old.created_at = "2020-01-01T00:00:00Z".to_string();
        old.finished_at = Some("2020-01-01T00:00:10Z".to_string());
        store.record(&old).expect("record old");

        let mut fresh = sample("att-new", 2);
        fresh.job_id = "job-2".to_string();
        fresh.created_at = "2026-12-09T00:00:00Z".to_string();
        store.record(&fresh).expect("record fresh");

        let (reports, logs) = store.prune("2026-12-09T00:00:00Z").expect("prune");
        assert_eq!(reports, 1, "过期的 L2 被裁");
        assert!(logs >= 1, "过期的 L3 被裁");

        // L1 必须还在——它是不可变存证。
        assert!(
            store
                .result("job-1", Some("att-old"))
                .expect("query")
                .is_some(),
            "L1 存证绝不能被 TTL 裁掉"
        );
        // 新作业的 L2/L3 完整保留。
        assert!(
            store.report("job-2", false).expect("query").is_some(),
            "未过期的 L2 必须保留"
        );
    }

    #[test]
    fn self_check_passes_on_a_freshly_opened_store() {
        store()
            .self_check()
            .expect("fresh store must pass self-check");
    }
}
