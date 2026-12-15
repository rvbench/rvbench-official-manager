//! `/runtimes` catalog and result runtime stamps (plan 2026-11-02 W1 manager).
use rvbench_manager::{Config, Manager};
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
    let m2 = m.clone();
    tokio::spawn(axum::serve(listener, rvbench_manager::router(m2)).into_future());
    (temp, base, m)
}
fn runtime(id: &str, version: &str, source_kinds: Value, ops: Value, dtypes: Value) -> Value {
    json!({
        "id": id,
        "version": version,
        "ready": true,
        "source_kinds": source_kinds,
        "ops": ops,
        "dtypes": dtypes,
        "entry": {"abi": "python", "symbol": "candidate"},
    })
}
/// A registration as raw JSON so a legacy worker can omit `runtimes`/`slots`
/// entirely, exactly like a pre-runtime worker on the wire.
fn worker(id: &str, runtimes: Option<Value>, slots: Option<Value>) -> Value {
    let mut body = json!({
        "worker_id": id,
        "board_id": "K3-1-32G",
        "instance_id": rvbench_protocol::id(),
        "backend": "k3",
        "kinds": ["correctness"],
        "delivery": "pull",
        "url": "http://127.0.0.1:1",
        "capacity": 4,
        "direct_active": 0,
        "ready": true,
        "environment": {"ops": ["add"], "dtypes": ["float32"]},
        "protocol_version": "v0.1.0-alpha.0",
    });
    if let Some(runtimes) = runtimes {
        body["runtimes"] = runtimes;
    }
    if let Some(slots) = slots {
        body["slots"] = slots;
    }
    body
}
#[tokio::test]
async fn directory_merges_declarations_and_never_invents_legacy_rows() {
    let (_temp, base, _m) = start().await;
    let c = reqwest::Client::new();
    let first = worker(
        "rvbench-worker-k3-1",
        Some(json!([
            runtime(
                "triton",
                "0.3.1",
                json!(["python", "triton"]),
                json!(["add"]),
                json!(["float32", "float16"]),
            ),
            runtime(
                "llvm",
                "1.0.0",
                json!(["c"]),
                json!(["add"]),
                json!(["float32"]),
            ),
        ])),
        Some(json!([
            {"context": "x100", "runtime": "triton", "capacity": 2},
            {"context": "x100", "runtime": "llvm", "capacity": 1},
        ])),
    );
    let second = worker(
        "rvbench-worker-k3-2",
        Some(json!([runtime(
            "triton",
            "0.3.1",
            json!(["python"]),
            json!(["abs"]),
            json!(["float16"]),
        )])),
        Some(json!([
            {"context": "a100", "runtime": "triton", "capacity": 1},
        ])),
    );
    let legacy = worker("rvbench-worker-k3-legacy", None, None);
    for body in [first, second, legacy] {
        let response = c
            .post(format!("{base}/cluster/workers/register"))
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = response.status();
        let text = response.text().await.unwrap();
        assert!(status.is_success(), "{}: {text}", body["worker_id"]);
    }
    let page: Value = c
        .get(format!("{base}/runtimes"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    println!("{}", serde_json::to_string_pretty(&page).unwrap());
    let items = page["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "legacy workers do not appear");
    let triton = items.iter().find(|i| i["id"] == "triton").unwrap();
    assert_eq!(triton["versions"], json!(["0.3.1"]));
    assert_eq!(triton["ops"], json!(["abs", "add"]));
    assert_eq!(triton["dtypes"], json!(["float16", "float32"]));
    assert_eq!(triton["source_kinds"], json!(["python", "triton"]));
    assert_eq!(triton["kinds"], json!(["correctness"]));
    assert_eq!(triton["ready"], true);
    assert_eq!(triton["slots"], 3);
    assert_eq!(
        triton["workers"],
        json!(["rvbench-worker-k3-1", "rvbench-worker-k3-2"])
    );
    let llvm = items.iter().find(|i| i["id"] == "llvm").unwrap();
    assert_eq!(llvm["slots"], 1);
    assert_eq!(llvm["workers"], json!(["rvbench-worker-k3-1"]));
    let one: Value = c
        .get(format!("{base}/runtimes/triton"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(one["id"], "triton");
    assert_eq!(one["slots"], 3);
    let missing = c
        .get(format!("{base}/runtimes/ruyiai-sdk"))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), 404);
}
#[tokio::test]
async fn results_carry_the_runtime_stamp_and_reject_unknown_grouping() {
    let (_temp, base, m) = start().await;
    let c = reqwest::Client::new();
    let mut request: rvbench_protocol::JobRequest =
        serde_json::from_str(rvbench_protocol::EXAMPLE_JOB).unwrap();
    // 契约 1.5.0：runtime 必填；显式点名 triton，戳记的 id 就来自请求。
    request.runtime = Some("triton".into());
    let job = m.submit(request, None).await.unwrap();
    let page: Value = c
        .get(format!("{base}/results"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let item = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["job_id"] == job.job_id)
        .unwrap();
    assert_eq!(item["runtime"]["id"], "triton");
    assert!(
        item["runtime"]["version"].is_null(),
        "a derived ref never claims an observed version"
    );
    let board: Value = c
        .get(format!("{base}/leaderboard?group_by=backend"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(board["groups"].is_array());
    let bad = c
        .get(format!("{base}/leaderboard?group_by=board"))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 400);
}
#[tokio::test]
async fn duplicate_declarations_are_observable_with_a_fixed_dedupe_rule() {
    // One registration repeats the same runtime id with two versions. The manager must keep
    // serving the union (no crash, no silent first-wins) and expose the ambiguity with a
    // machine-readable reason (FINAL §2.2 / R08 duplicate handling). 契约 1.5.0 删除了
    // RuntimeDecl.default，所以没有 defaults 字段，也没有 multiple-defaults 诊断。
    let (_temp, base, _m) = start().await;
    let c = reqwest::Client::new();
    let mut body = worker(
        "rvbench-worker-k3-dup",
        None,
        Some(json!([{"context": "x100", "runtime": "triton", "capacity": 2}])),
    );
    body["runtimes"] = json!([
        {
            "id": "triton",
            "version": "0.3.1",
            "ready": true,
            "source_kinds": ["python", "triton"],
            "ops": ["add"],
            "dtypes": ["float32"],
            "entry": {"abi": "python", "symbol": "candidate"},
            "toolchain": {"status": "stable"}
        },
        {
            "id": "triton",
            "version": "0.3.7",
            "ready": false,
            "source_kinds": ["python"],
            "ops": ["abs"],
            "dtypes": ["float16"],
            "entry": {"abi": "python", "symbol": "candidate"},
            "toolchain": {"status": "dev"}
        },
    ]);
    let response = c
        .post(format!("{base}/cluster/workers/register"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert!(response.status().is_success());
    let page: Value = c
        .get(format!("{base}/runtimes"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let item = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == "triton")
        .unwrap();
    assert_eq!(item["versions"], json!(["0.3.1", "0.3.7"]));
    assert_eq!(item["ops"], json!(["abs", "add"]));
    assert_eq!(item["dtypes"], json!(["float16", "float32"]));
    assert_eq!(item["statuses"], json!(["dev", "stable"]));
    assert_eq!(
        item["status"], "dev",
        "aggregate status only degrades, never upgrades"
    );
    assert!(
        item.get("defaults").is_none(),
        "catalog rows carry no defaults after 1.5.0: {item}"
    );
    assert_eq!(item["slots"], 2, "duplicate declarations count slots once");
    let issues = item["declaration_issues"].as_array().unwrap();
    assert_eq!(
        issues.len(),
        1,
        "only duplicate-runtime-id remains: {issues:?}"
    );
    let duplicate = issues
        .iter()
        .find(|issue| issue["kind"] == "duplicate-runtime-id")
        .unwrap();
    assert_eq!(duplicate["worker_id"], "rvbench-worker-k3-dup");
    assert_eq!(duplicate["runtime_id"], "triton");
    assert_eq!(duplicate["count"], 2);
    assert!(
        duplicate["reason"].as_str().unwrap().contains("不静默"),
        "the reason must explain the fixed dedupe rule: {duplicate}"
    );
    assert!(
        issues
            .iter()
            .all(|issue| issue["kind"] != "multiple-defaults"),
        "multiple-defaults is gone with RuntimeDecl.default: {issues:?}"
    );
    // The single-runtime endpoint carries the same observable issues.
    let one: Value = c
        .get(format!("{base}/runtimes/triton"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(one["declaration_issues"], item["declaration_issues"]);
    // A well-formed registration declares no duplicate/default ambiguity.
    let clean = worker(
        "rvbench-worker-k3-clean",
        Some(json!([runtime(
            "llvm",
            "1.0.0",
            json!(["c"]),
            json!(["add"]),
            json!(["float32"]),
        )])),
        None,
    );
    assert!(
        c.post(format!("{base}/cluster/workers/register"))
            .json(&clean)
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    let page: Value = c
        .get(format!("{base}/runtimes"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let llvm = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == "llvm")
        .unwrap();
    assert_eq!(llvm["declaration_issues"], json!([]));
    assert_eq!(llvm["statuses"], json!([]));
    assert!(llvm["status"].is_null());
}
