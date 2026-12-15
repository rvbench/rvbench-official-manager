use axum::body::{Bytes, to_bytes};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use rvbench_manager::{Config, Manager, mcp};
use rvbench_protocol::*;
use serde_json::{Value, json};

fn registration() -> WorkerRegistration {
    serde_json::from_value(json!({
        "worker_id": "test-k3", "board_id": "board", "instance_id": id(),
        "backend": "k3", "kinds": ["correctness", "performance"],
        "delivery": "pull", "url": "http://127.0.0.1:18801",
        "capacity": 1, "direct_active": 0, "ready": true,
        "environment": {"ops": ["add", "abs"], "dtypes": ["float32"]},
        "runtimes": [{
            "id": "triton", "version": "0.3.0",
            "source_kinds": ["triton"], "entry": {"symbol": "candidate", "abi": "triton"},
            "ops": ["add", "softmax"], "dtypes": ["float32", "float16"],
            "limits": {"max_source_bytes": 1048576}, "ready": true
        }],
        "protocol_version": "v0.1.0-alpha.0"
    }))
    .unwrap()
}

async fn manager() -> (tempfile::TempDir, std::sync::Arc<Manager>) {
    let temp = tempfile::tempdir().unwrap();
    let m = Manager::open(Config {
        victoriametrics: None,
        auth: None,
        worker_tokens: Vec::new(),
        listen: "127.0.0.1:0".into(),
        data_dir: temp.path().into(),
    })
    .await
    .unwrap();
    (temp, m)
}

async fn rpc(m: &std::sync::Arc<Manager>, body: Value) -> (StatusCode, Value) {
    let resp = mcp::handle(
        State(m.clone()),
        HeaderMap::new(),
        Bytes::from(serde_json::to_vec(&body).unwrap()),
    )
    .await;
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn call(m: &std::sync::Arc<Manager>, tool: &str, args: Value) -> Value {
    let (_, body) = rpc(
        m,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": tool, "arguments": args}}),
    )
    .await;
    body["result"].clone()
}

fn text(result: &Value) -> Value {
    serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap()
}

#[tokio::test]
async fn initialize_reports_protocol_and_server_name() {
    let (_t, m) = manager().await;
    let (status, body) = rpc(
        &m,
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["result"]["serverInfo"]["name"], "rvbench");
    assert!(
        body["result"]["protocolVersion"]
            .as_str()
            .unwrap()
            .starts_with("2025")
    );
}

#[tokio::test]
async fn tools_list_covers_all_nine() {
    let (_t, m) = manager().await;
    let (_, body) = rpc(
        &m,
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    )
    .await;
    let names: Vec<&str> = body["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    for expected in [
        "capabilities",
        "workers",
        "preflight",
        "submit",
        "job",
        "cancel",
        "results",
        "describe",
        "explain",
        "job_report",
        "job_result",
        "job_logs",
        "job_replay",
        "compare",
        "leaderboard",
    ] {
        assert!(names.contains(&expected), "缺少工具 {expected}");
    }
    assert_eq!(names.len(), 15);
}

#[tokio::test]
async fn tool_schemas_keep_runtime_open() {
    // PLAN §9.2 C4: the implementation enum is gone; runtime is an open runtime
    // id (with an optional version pin), llvm/triton only as examples.
    let (_t, m) = manager().await;
    let (_, body) = rpc(
        &m,
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    )
    .await;
    let tools = body["result"]["tools"].as_array().unwrap();
    let tool = tools.iter().find(|t| t["name"] == "preflight").unwrap();
    let props = &tool["inputSchema"]["properties"];
    assert!(
        props.get("implementation").is_none(),
        "the KernelImplementation parameter must be gone: {props}"
    );
    let runtime = &props["runtime"];
    assert!(
        runtime["pattern"]
            .as_str()
            .unwrap()
            .starts_with("^[a-z][a-z0-9-]"),
        "runtime schema must declare the wire pattern: {runtime}"
    );
    assert_eq!(
        runtime["examples"],
        json!(["llvm", "triton"]),
        "llvm/triton stay as examples, not a closed enum: {runtime}"
    );
}

#[tokio::test]
async fn tool_schemas_keep_backend_open() {
    // PLAN §9.1 方案 B / §14: the MCP surface must not close the backend to the
    // two historical values — pattern + examples instead of enum.
    let (_t, m) = manager().await;
    let (_, body) = rpc(
        &m,
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    )
    .await;
    let tools = body["result"]["tools"].as_array().unwrap();
    for name in ["capabilities", "preflight", "results"] {
        let tool = tools.iter().find(|t| t["name"] == name).unwrap();
        let backend = &tool["inputSchema"]["properties"]["backend"];
        assert_eq!(
            backend["pattern"], "^[a-z0-9][a-z0-9-]*$",
            "{name} backend schema: {backend}"
        );
        assert!(
            backend.get("enum").is_none(),
            "{name} must not close the backend set: {backend}"
        );
        assert_eq!(
            backend["examples"],
            json!(["k1", "k3"]),
            "{name} keeps the historical values as examples"
        );
    }
}

#[tokio::test]
async fn notification_gets_202_without_body() {
    let (_t, m) = manager().await;
    let resp = mcp::handle(
        State(m.clone()),
        HeaderMap::new(),
        Bytes::from(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
}

#[tokio::test]
async fn unknown_method_is_method_not_found() {
    let (_t, m) = manager().await;
    let (_, body) = rpc(&m, json!({"jsonrpc": "2.0", "id": 3, "method": "nope"})).await;
    assert_eq!(body["error"]["code"], -32601);
}

#[tokio::test]
async fn describe_projects_job_request_fields() {
    let (_t, m) = manager().await;
    let out = text(&call(&m, "describe", json!({"kind": "JobRequest"})).await);
    let required: Vec<&str> = out["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(required.contains(&"backend"));
    assert!(required.contains(&"timeout_secs"));
    let fields = out["fields"].as_array().unwrap();
    let timeout = fields.iter().find(|f| f["name"] == "timeout_secs").unwrap();
    assert_eq!(timeout["maximum"], 1800);
    // 示例来自协议仓的 examples/job.json，必须能通过合同。
    assert!(out["example"]["backend"].is_string());
}

#[tokio::test]
async fn describe_unknown_kind_is_an_error() {
    let (_t, m) = manager().await;
    let out = call(&m, "describe", json!({"kind": "Nope"})).await;
    assert_eq!(out["isError"], true);
}

#[tokio::test]
async fn explain_marks_retryability() {
    let (_t, m) = manager().await;
    let unsupported = text(&call(&m, "explain", json!({"code": "OP_UNSUPPORTED"})).await);
    assert_eq!(unsupported["retryable"], false);
    let busy = text(&call(&m, "explain", json!({"code": "CONTEXT_BUSY"})).await);
    assert_eq!(busy["retryable"], true);
    let unknown = call(&m, "explain", json!({"code": "NOPE"})).await;
    assert_eq!(unknown["isError"], true);
}

#[tokio::test]
async fn capabilities_indexes_ops_after_worker_registration() {
    let (_t, m) = manager().await;
    m.register(registration()).await.unwrap();
    let out = text(&call(&m, "capabilities", json!({})).await);
    let ops = out["ops"].as_object().unwrap();
    assert!(ops.contains_key("add"), "op 索引应含 add");
    assert!(ops.contains_key("softmax"), "op 索引应含 softmax");
    let add = ops["add"].as_array().unwrap();
    assert_eq!(add[0]["runtime"], "triton");
    assert_eq!(add[0]["backends"], json!(["k3"]));
}

#[tokio::test]
async fn capabilities_filters_by_op() {
    let (_t, m) = manager().await;
    m.register(registration()).await.unwrap();
    let hit = text(&call(&m, "capabilities", json!({"op": "softmax"})).await);
    assert_eq!(hit["runtimes"].as_array().unwrap().len(), 1);
    let miss = text(&call(&m, "capabilities", json!({"op": "conv3d"})).await);
    assert!(miss["runtimes"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn workers_are_trimmed_and_flatten_ops() {
    let (_t, m) = manager().await;
    m.register(registration()).await.unwrap();
    let out = text(&call(&m, "workers", json!({})).await);
    let row = &out["items"][0];
    assert_eq!(row["worker_id"], "test-k3");
    assert_eq!(row["ready"], true);
    assert_eq!(row["busy"], 0);
    // 只有 ready 的 runtime 贡献能力。
    assert_eq!(row["ops"], json!(["add", "softmax"]));
    assert_eq!(row["dtypes"], json!(["float16", "float32"]));
    assert_eq!(row["runtimes"], json!(["triton"]));
    // UI 用的字段不再出现。
    assert!(row.get("assignments").is_none());
    assert!(row.get("environment").is_none());
}

#[tokio::test]
async fn preflight_explains_rejection_per_worker() {
    let (_t, m) = manager().await;
    m.register(registration()).await.unwrap();

    // The runtime is passed by id: under the pinned protocol rev a runtime-less
    // k3 request still derives the pre-C1 default, so an explicit id keeps this
    // assertion about the declared capability, not about protocol constants.
    let ok = text(
        &call(
            &m,
            "preflight",
            json!({"backend": "k3", "op": "add", "runtime": "triton"}),
        )
        .await,
    );
    assert_eq!(ok["admissible"], true);
    assert_eq!(ok["candidates"][0]["supports"], true);

    let bad = text(
        &call(
            &m,
            "preflight",
            json!({"backend": "k3", "op": "conv3d", "runtime": "triton"}),
        )
        .await,
    );
    assert_eq!(bad["admissible"], false);
    assert_eq!(bad["candidates"][0]["reason"], "OP_UNSUPPORTED");
}

#[tokio::test]
async fn submit_returns_a_job_id_and_state() {
    let (_t, m) = manager().await;
    let request = serde_json::from_str::<Value>(rvbench_protocol::EXAMPLE_JOB).unwrap();
    let out = text(&call(&m, "submit", json!({"request": request})).await);
    assert!(out["job_id"].as_str().unwrap().len() > 10);
    assert_eq!(out["state"], "queued");
}

#[tokio::test]
async fn job_detail_is_trimmed_by_default() {
    let (_t, m) = manager().await;
    let mut request: JobRequest = serde_json::from_str(rvbench_protocol::EXAMPLE_JOB).unwrap();
    request.source = Some("x".repeat(4096));
    let record = m.submit(request, None).await.unwrap();

    let short = text(&call(&m, "job", json!({"job_id": record.job_id})).await);
    let source = short["request"]["source"].as_str().unwrap();
    assert!(source.contains("omitted"), "默认应裁掉源码，实际 {source}");

    let full = text(&call(&m, "job", json!({"job_id": record.job_id, "full": true})).await);
    assert_eq!(full["request"]["source"].as_str().unwrap().len(), 4096);
}
