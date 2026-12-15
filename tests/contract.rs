use rvbench_manager::{Config, Manager};
use rvbench_protocol::*;
use serde_json::{Value, json};
fn request() -> JobRequest {
    serde_json::from_str(rvbench_protocol::EXAMPLE_JOB).unwrap()
}
/// 契约 1.5.0：可调度的 worker 必须声明 `runtimes[]`（没有隐式默认 runtime）；
/// 这里声明与 `EXAMPLE_JOB`（backend k3 / runtime triton / op add / float32）匹配的一份。
fn registration() -> WorkerRegistration {
    serde_json::from_value(json!({"worker_id":"test","board_id":"board","instance_id":id(),"backend":"k3","kinds":["func","correctness"],"delivery":"pull","url":"http://127.0.0.1:18801","capacity":1,"direct_active":0,"ready":true,"environment":{"ops":["add","abs"],"dtypes":["float32"]},"protocol_version":"v0.1.0-alpha.0","runtimes":[{"id":"triton","version":"0.3.0","source_kinds":["python","triton"],"entry":{"symbol":"candidate","abi":"python"},"ops":["add","abs"],"dtypes":["float32"],"ready":true}]})).unwrap()
}
/// One runtime declaration on the target runtime-id axis (PLAN §9.2 C4).
fn runtime(id: &str, ready: bool, dtypes: &[&str], source_kinds: &[&str]) -> Value {
    json!({
        "id": id, "version": "0.3.0",
        "source_kinds": source_kinds,
        "entry": {"symbol": "candidate", "abi": "triton"},
        "ops": ["add"],
        "dtypes": dtypes,
        "ready": ready,
    })
}
#[tokio::test]
async fn claims_match_runtime_capabilities_on_either_hardware() {
    // Data-driven backend values (PLAN §9.1 方案 B): deserialize from the wire
    // string instead of naming enum variants, so this test still compiles when
    // `BackendId` becomes a string newtype.
    for backend in ["k1", "k3"] {
        let backend: BackendId = serde_json::from_value(json!(backend)).unwrap();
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
        // The runtime-id axis is the only declaration source (C4): the legacy
        // environment.implementations map is gone and must not be used.
        let mut c = registration();
        c.backend = backend.clone();
        c.runtimes = Some(
            serde_json::from_value(json!([
                runtime("llvm", true, &["float32"], &["c"]),
                runtime(
                    "triton",
                    false,
                    &["float32", "float16"],
                    &["python", "triton"]
                ),
            ]))
            .unwrap(),
        );
        m.register(c.clone()).await.unwrap();
        let mut t = c.clone();
        t.worker_id = "triton-worker".into();
        t.instance_id = id();
        t.runtimes = Some(
            serde_json::from_value(json!([runtime(
                "triton",
                true,
                &["float32", "float16"],
                &["python", "triton"]
            )]))
            .unwrap(),
        );
        m.register(t.clone()).await.unwrap();
        let mut r = request();
        r.backend = backend;
        // 契约 1.5.0：runtime 必填（没有协议常量可补默认），所以必须显式点名。
        r.runtime = Some("triton".into());
        r.dtype = JobRequestDtype::Float16;
        let triton_job = m.submit(r.clone(), None).await.unwrap();
        r.runtime = Some("llvm".into());
        let unsupported_dtype = m.submit(r.clone(), None).await.unwrap();
        r.dtype = JobRequestDtype::Float32;
        let c_job = m.submit(r, None).await.unwrap();
        let claim = |w: &WorkerRegistration| ClaimRequest {
            worker_id: w.worker_id.clone(),
            instance_id: w.instance_id.clone(),
            request_id: id(),
            wait_s: 0,
        };
        let a = m.claim(claim(&c)).await.unwrap().unwrap();
        assert_eq!(a.job_id, c_job.job_id);
        assert_ne!(a.job_id, unsupported_dtype.job_id);
        let a = m.claim(claim(&t)).await.unwrap().unwrap();
        assert_eq!(a.job_id, triton_job.job_id);
    }
}
#[tokio::test]
async fn atomic_claims_fencing_replays_and_durable_results() {
    let temp = tempfile::tempdir().unwrap();
    let config = Config {
        victoriametrics: None,
        auth: None,
        worker_tokens: Vec::new(),
        listen: "127.0.0.1:0".into(),
        data_dir: temp.path().into(),
    };
    let m = Manager::open(config.clone()).await.unwrap();
    let w = registration();
    m.register(w.clone()).await.unwrap();
    let mut req = request();
    req.op = "add".into();
    req.kind = JobKind::Correctness;
    req.client_request_id = Some("same".into());
    let j = m.submit(req.clone(), None).await.unwrap();
    let counters_before = m.console.snapshot().metrics.clone();
    assert_eq!(m.submit(req.clone(), None).await.unwrap().job_id, j.job_id);
    assert_eq!(counters_before, m.console.snapshot().metrics);
    let mut changed = req.clone();
    changed.seed += 1;
    assert_eq!(m.submit(changed, None).await.unwrap_err().0, 409);
    let c = ClaimRequest {
        worker_id: w.worker_id.clone(),
        instance_id: w.instance_id.clone(),
        request_id: id(),
        wait_s: 0,
    };
    let c2 = ClaimRequest {
        request_id: id(),
        ..c.clone()
    };
    let (a, b) = tokio::join!(m.claim(c.clone()), m.claim(c2));
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(a.is_some() as u8 + b.is_some() as u8, 1);
    let a = a.or(b).unwrap();
    if let Some(replay) = m.claim(c.clone()).await.unwrap() {
        assert_eq!(replay.assignment_id, a.assignment_id);
    }
    let mut wrong = c.clone();
    wrong.wait_s = 1;
    assert_eq!(m.claim(wrong).await.unwrap_err().0, 409);
    let mut ack = Ack {
        worker_id: w.worker_id.clone(),
        instance_id: w.instance_id.clone(),
        lease_id: id(),
        worker_job_id: j.job_id.clone(),
    };
    assert_eq!(
        m.acknowledge(a.assignment_id.clone(), ack.clone(), false)
            .await
            .unwrap_err()
            .0,
        409
    );
    ack.lease_id = a.lease_id.clone();
    m.acknowledge(a.assignment_id.clone(), ack.clone(), false)
        .await
        .unwrap();
    m.acknowledge(a.lease_id.clone(), ack, true).await.unwrap();
    let phase:PhaseResult=serde_json::from_value(json!({"status":"passed","details":{},"artifacts":[{"path":"evaluation.json","sha256":"0".repeat(64),"size_bytes":1}]})).unwrap();
    let mut r = j;
    let logical_submitted_at = r.submitted_at.clone();
    r.submitted_at = "2030-01-01T00:00:00Z".into();
    r.state = JobState::Done;
    r.compilation = Some(phase.clone());
    r.evaluation = Some(phase);
    r.worker_id = w.worker_id;
    r.board_id = w.board_id;
    r.instance_id = w.instance_id;
    r.assignment_id = Some(a.assignment_id.clone());
    r.attempt_id = Some(a.attempt_id.clone());
    r.lease_id = Some(a.lease_id.clone());
    r.finished_at = Some(now());
    let e = JobEvent {
        assignment: a.clone(),
        event_id: format!("{}:terminal", a.attempt_id),
        event_seq: 1,
        record: r,
    };
    m.receive(a.assignment_id.clone(), e.clone()).await.unwrap();
    assert_eq!(
        m.console
            .snapshot()
            .results
            .iter()
            .find(|r| r.job_id == a.job_id)
            .unwrap()
            .submitted_at,
        logical_submitted_at
    );
    assert_eq!(
        m.receive(a.assignment_id.clone(), e.clone()).await.unwrap()["duplicate"],
        true
    );
    let mut forged = e.clone();
    forged.record.logs = "changed".into();
    assert_eq!(
        m.receive(a.assignment_id.clone(), forged)
            .await
            .unwrap_err()
            .0,
        409
    );
    drop(m);
    let m = Manager::open(config).await.unwrap();
    assert_eq!(
        m.receive(a.assignment_id, e).await.unwrap()["duplicate"],
        true
    );
}
#[tokio::test]
async fn unauthenticated_http_validates_contract_and_role_matching() {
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
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let task =
        tokio::spawn(axum::serve(listener, rvbench_manager::router(m.clone())).into_future());
    let client = reqwest::Client::new();
    let mut w = registration();
    w.kinds = vec![JobKind::Performance];
    assert!(
        client
            .post(format!("{base}/cluster/workers/register"))
            .json(&w)
            .send()
            .await
            .unwrap()
            .status()
            .is_success()
    );
    let mut request: Value = serde_json::to_value(request()).unwrap();
    request["op"] = json!("add");
    request["kind"] = json!("correctness");
    let response = client
        .post(format!("{base}/jobs"))
        .json(&request)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 202);
    validate("JobRecord", &response.json::<Value>().await.unwrap()).unwrap();
    // 契约 1.5.0：runtime 必填——省缺 runtime 的请求由 schema 拒绝（400），不再有默认 runtime。
    let mut without_runtime = request.clone();
    without_runtime.as_object_mut().unwrap().remove("runtime");
    assert_eq!(
        client
            .post(format!("{base}/jobs"))
            .json(&without_runtime)
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    let duplicate = format!(
        "{{\"backend\":\"k3\",{}",
        serde_json::to_string(&request)
            .unwrap()
            .trim_start_matches('{')
    );
    assert_eq!(
        client
            .post(format!("{base}/jobs"))
            .header("Content-Type", "application/json")
            .body(duplicate)
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    request["repetitions"] = json!(0);
    assert_eq!(
        client
            .post(format!("{base}/jobs"))
            .json(&request)
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    let claim = ClaimRequest {
        worker_id: w.worker_id,
        instance_id: w.instance_id,
        request_id: id(),
        wait_s: 0,
    };
    assert!(m.claim(claim).await.unwrap().is_none());
    task.abort();
}

#[tokio::test]
async fn healthz_reports_contract_protocol_version() {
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
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(axum::serve(listener, rvbench_manager::router(m)).into_future());
    let resp = reqwest::Client::new()
        .get(format!("{base}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["service"], "rvbench-manager");
    assert_eq!(
        body["protocol_version"],
        rvbench_protocol::protocol_version()
    );
    assert_eq!(body["protocol_version"], "v0.1.0-alpha.0");
    task.abort();
}

#[tokio::test]
async fn register_accepts_only_v0_1_0_alpha_0_and_rejects_legacy_versions() {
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
    let mut ok_raw = serde_json::to_value(registration()).unwrap();
    ok_raw["worker_id"] = json!("worker-v010");
    ok_raw["instance_id"] = json!(id());
    ok_raw["protocol_version"] = json!("v0.1.0-alpha.0");
    let reg: WorkerRegistration = decode("WorkerRegistration", ok_raw).unwrap();
    assert_eq!(reg.protocol_version.as_str(), "v0.1.0-alpha.0");
    m.register(reg).await.unwrap();

    for legacy in ["1.0.0", "1.5.0", "0.1.0-alpha.0"] {
        let mut bad_raw = serde_json::to_value(registration()).unwrap();
        bad_raw["worker_id"] = json!("worker-legacy");
        bad_raw["instance_id"] = json!(id());
        bad_raw["protocol_version"] = json!(legacy);
        assert!(
            decode::<WorkerRegistration>("WorkerRegistration", bad_raw).is_err(),
            "WorkerRegistration must reject legacy protocol_version={legacy}"
        );
    }
}
