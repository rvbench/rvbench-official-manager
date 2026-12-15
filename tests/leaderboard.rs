//! R08: 榜单/结果的 runtime 版本分桶、speedup 口径、status 分桶与旧数据兼容。
//!
//! 覆盖 FINAL §11.1 R08 + §11.4 M5：
//! - 榜单按 `evaluation.json.runtime_version`（即 program.json.runtime.version）
//!   精确分桶，不同实现版本不混桶；旧数据无版本时显式落 unattributed。
//! - speedup 由 evaluation details 的 reference_samples_ms 计算（wire 投影），
//!   median 只由 samples_ms 计算；旧数据缺 reference 时降级为无 speedup，不报错。
//! - dev / not-ready / qemu 结果不进正式榜（qemu 强制视为 dev）；stable 与旧
//!   数据（status 缺失 -> unknown）保留，保证升级不隐藏历史。
use rvbench_manager::{Config, Manager};
use rvbench_protocol::*;
use serde_json::{Value, json};
use std::sync::Arc;

fn config(dir: &std::path::Path) -> Config {
    Config {
        listen: "127.0.0.1:0".into(),
        data_dir: dir.into(),
        victoriametrics: None,
        auth: None,
        worker_tokens: Vec::new(),
    }
}
async fn start() -> (tempfile::TempDir, String, Arc<Manager>) {
    let temp = tempfile::tempdir().unwrap();
    let m = Manager::open(config(temp.path())).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = m.clone();
    tokio::spawn(axum::serve(listener, rvbench_manager::router(app)).into_future());
    (temp, base, m)
}
/// A worker declaring one `llvm` runtime with a `toolchain.status`.
fn registration(id: &str, backend: &str, status: &str) -> WorkerRegistration {
    let instance = rvbench_protocol::id();
    serde_json::from_value(json!({
        "worker_id": id,
        "board_id": format!("{id}-board"),
        "instance_id": instance,
        "backend": backend,
        "kinds": ["func", "correctness", "performance"],
        "delivery": "pull",
        "url": "http://127.0.0.1:1",
        "capacity": 1,
        "direct_active": 0,
        "ready": true,
        "environment": {"ops": ["add"], "dtypes": ["float32"]},
        "protocol_version": "v0.1.0-alpha.0",
        "runtimes": [{
            "id": "llvm",
            "version": "0.2.0",
            "ready": true,
            "source_kinds": ["c"],
            "entry": {"abi": "c", "symbol": "candidate"},
            "ops": ["add"],
            "dtypes": ["float32"],
            "toolchain": {
                "status": status,
                "protocol": "rvbench-runtime/0.1.0-alpha",
            },
        }],
    }))
    .unwrap()
}
/// Run one job through claim -> ack -> terminal event and return its job id.
/// `evaluation` is the extra evaluation details (samples, runtime identity, …);
/// the phase evidence required by the manager is filled in here.
async fn deliver(
    m: &Arc<Manager>,
    worker: &WorkerRegistration,
    kind: JobKind,
    repetitions: i64,
    source: &str,
    evaluation: Value,
) -> String {
    let mut request: JobRequest = serde_json::from_str(rvbench_protocol::EXAMPLE_JOB).unwrap();
    request.backend = worker.backend.clone();
    request.kind = kind.clone();
    request.repetitions = repetitions;
    request.runtime = Some("llvm".into());
    let job = m.submit(request, None).await.unwrap();
    let job_id = job.job_id.clone();
    let claim = ClaimRequest {
        worker_id: worker.worker_id.clone(),
        instance_id: worker.instance_id.clone(),
        request_id: id(),
        wait_s: 0,
    };
    let assignment = m.claim(claim).await.unwrap().expect("job was not granted");
    assert_eq!(assignment.job_id, job.job_id);
    let ack = Ack {
        worker_id: worker.worker_id.clone(),
        instance_id: worker.instance_id.clone(),
        lease_id: assignment.lease_id.clone(),
        worker_job_id: assignment.job_id.clone(),
    };
    m.acknowledge(assignment.assignment_id.clone(), ack.clone(), false)
        .await
        .unwrap();
    m.acknowledge(assignment.lease_id.clone(), ack, true)
        .await
        .unwrap();
    let mut record = job;
    record.state = JobState::Done;
    record.worker_id = worker.worker_id.clone();
    record.board_id = worker.board_id.clone();
    record.instance_id = worker.instance_id.clone();
    record.assignment_id = Some(assignment.assignment_id.clone());
    record.attempt_id = Some(assignment.attempt_id.clone());
    record.lease_id = Some(assignment.lease_id.clone());
    record.finished_at = Some(now());
    record.compilation = Some(
        serde_json::from_value(json!({
            "status": "passed",
            "details": {"environment": {"runtime": "llvm", "cpus": "0-7"}},
            "artifacts": [
                // Distinct candidate digests keep two jobs in one wire group
                // (the wire projection keeps latest-per-implementation), so the
                // manager's version split is what separates the versions.
                {"path": "candidate.c", "sha256": format!("{source:0>64}"), "size_bytes": 1},
                {"path": "harness.c", "sha256": "f".repeat(64), "size_bytes": 1},
            ],
        }))
        .unwrap(),
    );
    let mut details = evaluation;
    details["correct"] = json!(true);
    details["clock"] = json!("CLOCK_MONOTONIC");
    details["compilation_excluded"] = json!(true);
    record.evaluation = Some(
        serde_json::from_value(json!({
            "status": "passed",
            "details": details,
            "artifacts": [
                {"path": "evaluation.json", "sha256": "e".repeat(64), "size_bytes": 1},
            ],
        }))
        .unwrap(),
    );
    let event = JobEvent {
        assignment: assignment.clone(),
        event_id: format!("{}:terminal", assignment.attempt_id),
        event_seq: 1,
        record,
    };
    m.receive(assignment.assignment_id.clone(), event)
        .await
        .unwrap();
    job_id
}
fn performance(version: &str, status: &str) -> Value {
    json!({
        "runtime": "llvm",
        "runtime_version": version,
        "status": status,
        "samples_ms": [3.0, 4.0, 5.0],
        "reference_samples_ms": [8.0, 12.0, 16.0],
    })
}
async fn get(base: &str, path: &str) -> Value {
    reqwest::get(format!("{base}{path}"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

#[tokio::test]
async fn observed_runtime_version_and_speedup_reach_results_and_boards() {
    let (_temp, base, m) = start().await;
    let worker = registration("w-llvm", "k3", "stable");
    m.register(worker.clone()).await.unwrap();
    let job_id = deliver(
        &m,
        &worker,
        JobKind::Performance,
        3,
        "a",
        performance("0.2.0", "stable"),
    )
    .await;

    // /results: the stamp is the observed version, and both medians come from
    // the samples arrays (samples_ms / reference_samples_ms), not an average.
    let rows = get(&base, "/results?limit=10").await;
    validate("ResultsPage", &rows).unwrap();
    let row = rows["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["job_id"] == job_id)
        .expect("result row");
    assert_eq!(row["runtime"]["id"], "llvm");
    assert_eq!(
        row["runtime"]["version"], "0.2.0",
        "observed evaluation.runtime_version must be the result stamp: {row}"
    );
    assert_eq!(row["median_ms"], 4.0);
    assert_eq!(row["reference_median_ms"], 12.0);

    // group_by=runtime: exact version bucket + speedup + status marker.
    let board = get(&base, "/leaderboard?group_by=runtime").await;
    let groups = board["groups"].as_array().unwrap();
    let group = groups
        .iter()
        .find(|group| group["entries"][0]["job"]["job_id"] == job_id)
        .expect("runtime bucket");
    assert_eq!(group["runtime"]["id"], "llvm");
    assert_eq!(group["runtime"]["version"], "0.2.0");
    assert_eq!(group["status"], "stable");
    assert_eq!(
        group["entries"][0]["speedup"], 3.0,
        "12ms reference / 4ms median"
    );
    assert_eq!(group["entries"][0]["job"]["reference_median_ms"], 12.0);
    assert_eq!(group["entries"][0]["job"]["runtime"]["version"], "0.2.0");

    // The default backend grouping is version-bucketed as well and validates
    // against the shared wire board schema.
    let board = get(&base, "/leaderboard").await;
    validate("LeaderboardPage", &board).unwrap();
    let group = board["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["entries"][0]["job"]["job_id"] == job_id)
        .expect("backend group");
    assert_eq!(group["entries"][0]["speedup"], 3.0);
    assert_eq!(group["entries"][0]["job"]["runtime"]["version"], "0.2.0");
    assert_eq!(group["runtime"]["version"], "0.2.0");
}

#[tokio::test]
async fn versions_never_share_a_bucket_and_legacy_rows_stay_compatible() {
    let (_temp, base, m) = start().await;
    let worker = registration("w-llvm", "k3", "stable");
    m.register(worker.clone()).await.unwrap();
    let first = deliver(
        &m,
        &worker,
        JobKind::Performance,
        3,
        "a",
        performance("0.2.0", "stable"),
    )
    .await;
    let second = deliver(
        &m,
        &worker,
        JobKind::Performance,
        3,
        "b",
        performance("0.2.1", "stable"),
    )
    .await;
    // Legacy data: no runtime/runtime_version/status/reference_samples fields.
    let legacy = deliver(
        &m,
        &worker,
        JobKind::Performance,
        3,
        "c",
        json!({"samples_ms": [2.0, 4.0, 6.0]}),
    )
    .await;

    let board = get(&base, "/leaderboard?group_by=runtime").await;
    let groups = board["groups"].as_array().unwrap();
    let bucket = |job_id: &str| {
        groups
            .iter()
            .find(|group| {
                group["entries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|entry| entry["job"]["job_id"] == job_id)
            })
            .unwrap_or_else(|| panic!("no bucket for {job_id}: {board}"))
    };
    let a = bucket(&first);
    let b = bucket(&second);
    assert_eq!(a["runtime"]["version"], "0.2.0");
    assert_eq!(b["runtime"]["version"], "0.2.1");
    assert_ne!(
        a["group_id"], b["group_id"],
        "different implementation versions must never mix"
    );
    assert_eq!(a["entries"].as_array().unwrap().len(), 1);
    assert_eq!(b["entries"].as_array().unwrap().len(), 1);
    // The legacy row is kept (upgrade must not hide history), labelled unknown
    // and bucketed with an explicit unattributed version marker.
    let old = bucket(&legacy);
    assert!(
        old["runtime"]["version"].is_null(),
        "explicit unattributed marker"
    );
    assert_eq!(old["status"], "unknown");
    assert_eq!(old["entries"][0]["job"]["runtime"]["version"], Value::Null);
    assert_eq!(old["entries"][0]["job"]["median_ms"], 4.0);
    assert!(
        old["entries"][0].get("speedup").is_none() || old["entries"][0]["speedup"].is_null(),
        "missing reference_samples_ms degrades to no speedup instead of failing"
    );
    // Results remain listing (not the formal board) for legacy rows.
    let rows = get(&base, "/results?limit=10").await;
    validate("ResultsPage", &rows).unwrap();
    assert_eq!(rows["items"].as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn dev_and_qemu_never_enter_the_formal_board() {
    let (_temp, base, m) = start().await;
    let stable_worker = registration("w-stable", "k3", "stable");
    let dev_worker = registration("w-dev", "k3", "dev");
    let qemu_worker = registration("w-qemu", "qemu", "stable");
    for worker in [&stable_worker, &dev_worker, &qemu_worker] {
        m.register(worker.clone()).await.unwrap();
    }
    let stable = deliver(
        &m,
        &stable_worker,
        JobKind::Performance,
        3,
        "a",
        performance("0.2.0", "stable"),
    )
    .await;
    let dev = deliver(
        &m,
        &dev_worker,
        JobKind::Performance,
        3,
        "b",
        performance("0.2.0", "dev"),
    )
    .await;
    // qemu claims stable, but the backend forces dev.
    let qemu = deliver(
        &m,
        &qemu_worker,
        JobKind::Performance,
        3,
        "c",
        performance("0.2.0", "stable"),
    )
    .await;

    for path in ["/leaderboard", "/leaderboard?group_by=runtime"] {
        let board = get(&base, path).await;
        let text = serde_json::to_string(&board).unwrap();
        assert!(
            text.contains(&stable),
            "{path} must rank the stable job: {board}"
        );
        assert!(!text.contains(&dev), "{path} must exclude dev: {board}");
        assert!(!text.contains(&qemu), "{path} must exclude qemu: {board}");
        assert!(
            board["excluded"].as_i64().unwrap() >= 2,
            "{path} must count the excluded dev/qemu rows: {board}"
        );
        assert!(
            board["policy"]
                .as_str()
                .unwrap()
                .contains("stable-and-legacy-only"),
            "{path} policy must state the formal-status rule: {board}"
        );
    }
    // Both excluded jobs still have evidence: /results is the record listing.
    let rows = get(&base, "/results?limit=10").await;
    let ids: Vec<&str> = rows["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row["job_id"].as_str())
        .collect();
    for job in [&stable, &dev, &qemu] {
        assert!(
            ids.contains(&job.as_str()),
            "evidence for {job} must remain"
        );
    }
}

#[tokio::test]
async fn unfinished_reference_samples_do_not_break_the_board() {
    // Old data with a valid median but no reference array: the formal board
    // keeps the row and simply has no speedup for it (degrade, never 500).
    let (_temp, base, m) = start().await;
    let worker = registration("w-llvm", "k3", "stable");
    m.register(worker.clone()).await.unwrap();
    let job = deliver(
        &m,
        &worker,
        JobKind::Performance,
        3,
        "a",
        json!({
            "runtime": "llvm",
            "runtime_version": "0.2.0",
            "status": "stable",
            "samples_ms": [1.0, 2.0, 6.0],
        }),
    )
    .await;
    let board = get(&base, "/leaderboard?group_by=runtime").await;
    let group = board["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["entries"][0]["job"]["job_id"] == job)
        .expect("bucket");
    assert_eq!(group["entries"][0]["job"]["median_ms"], 2.0);
    assert!(group["entries"][0].get("speedup").is_none());
    assert!(
        group["entries"][0]["job"]
            .get("reference_median_ms")
            .is_none()
    );
}
