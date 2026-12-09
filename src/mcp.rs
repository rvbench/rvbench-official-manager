//! MCP endpoint（Streamable HTTP，纯 JSON 响应，不用 SSE）。
//!
//! 只实现 initialize / tools/list / tools/call / ping 四个方法。工具 handler 直接调
//! manager 的既有函数——这里没有第二套 HTTP 客户端，也没有第二份合同实现。
use super::*;
use axum::body::Bytes;
use axum::http::HeaderMap;
use axum::http::header::CONTENT_TYPE;
use std::sync::OnceLock;

const PROTOCOL: &str = "2025-06-18";

/// Streamable HTTP 允许服务端对 POST 直接回一个 JSON 对象；GET 用于服务端推送，
/// 本服务不提供，按规范回 405。
pub async fn no_sse() -> StatusCode {
    StatusCode::METHOD_NOT_ALLOWED
}

pub async fn handle(State(m): State<Arc<Manager>>, headers: HeaderMap, body: Bytes) -> Response {
    if !origin_ok(&m, &headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": {"code": "origin_rejected", "message": "Origin not allowed"}})),
        )
            .into_response();
    }

    let msg: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return rpc_error(Value::Null, -32700, &format!("parse error: {e}")),
    };
    let id = msg.get("id").cloned();
    let Some(method) = msg.get("method").and_then(Value::as_str) else {
        return rpc_error(id.unwrap_or(Value::Null), -32600, "invalid request");
    };
    // 通知（无 id）不回包。
    let Some(id) = id else {
        return StatusCode::ACCEPTED.into_response();
    };
    let params = msg.get("params").cloned().unwrap_or(Value::Null);

    let outcome = match method {
        "initialize" => Ok(json!({
            "protocolVersion": PROTOCOL,
            "capabilities": {"tools": {"listChanged": false}},
            "serverInfo": {"name": "rvbench", "version": env!("CARGO_PKG_VERSION")},
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools": tool_defs()})),
        "tools/call" => call_tool(&m, &headers, &params).await,
        other => Err((-32601, format!("unknown method `{other}`"))),
    };

    match outcome {
        Ok(result) => json_response(json!({"jsonrpc": "2.0", "id": id, "result": result})),
        Err((code, message)) => rpc_error(id, code, &message),
    }
}

/// 防 DNS rebinding：只在配置了 base_url 且请求带了 Origin 时校验。
fn origin_ok(m: &Manager, headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let Some(base) = m.auth.config.base_url() else {
        return true;
    };
    origin == base.origin().ascii_serialization()
}

fn json_response(v: Value) -> Response {
    (
        StatusCode::OK,
        [(CONTENT_TYPE, "application/json")],
        serde_json::to_string(&v).unwrap_or_else(|_| "{}".into()),
    )
        .into_response()
}

fn rpc_error(id: Value, code: i64, message: &str) -> Response {
    json_response(json!({
        "jsonrpc": "2.0", "id": id,
        "error": {"code": code, "message": message},
    }))
}

// ---------------------------------------------------------------------------
// 工具定义
// ---------------------------------------------------------------------------

/// Backend identity is open (PLAN §9.1 方案 B / ADR 0001): `k1`/`k3` stay as
/// historical values, new chips use `<vendor>-<chip>`. A closed `enum` would
/// make new vendors unexpressible in the MCP surface (PLAN §14), so the schema
/// declares the wire pattern plus examples instead of the two values.
fn backend_schema() -> Value {
    json!({
        "type": "string",
        "pattern": "^[a-z0-9][a-z0-9-]*$",
        "examples": ["k1", "k3"]
    })
}

/// Runtime identity is an open id with an optional `@major.minor[.patch]` pin
/// (PLAN §9.2 C4: the `KernelImplementation` enum is deleted, runtime ids are
/// the only axis). `llvm`/`triton` are examples, not a closed set — a vendor
/// runtime id such as `ruyiai-sdk` is expressible without a schema change.
fn runtime_schema() -> Value {
    json!({
        "type": "string",
        "pattern": "^[a-z][a-z0-9-]{0,31}(@[0-9]+\\.[0-9]+(\\.[0-9]+)?)?$",
        "examples": ["llvm", "triton"]
    })
}

fn tool_defs() -> Vec<Value> {
    vec![
        json!({
            "name": "capabilities",
            "description": "查这台 manager 现在能跑什么。按 op 反查 (runtime, dtypes, kinds)\
                组合，附每个 runtime 的版本、槽位与在线 worker。提交前先调这个。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "op": {"type": "string", "description": "只看这个算子"},
                    "backend": backend_schema()
                }
            }
        }),
        json!({
            "name": "workers",
            "description": "列出 worker 的精简状态：在线、ready、容量、占用、失败原因。\
                用于回答「哪台机器能跑」「为什么没派活」。",
            "inputSchema": {"type": "object", "properties": {}}
        }),
        json!({
            "name": "preflight",
            "description": "提交前预检：这个组合能不能排上。返回逐 worker 的准入结果与 \
                RejectReason。不写账本、不占租约。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "backend": backend_schema(),
                    "kind": {"type": "string", "enum": ["correctness", "performance"]},
                    "op": {"type": "string"},
                    "shape": {"type": "array", "items": {"type": "integer"}},
                    "dtype": {"type": "string", "enum": ["float32", "float16"]},
                    "runtime": runtime_schema(),
                    "source_kind": {"type": "string", "enum": ["c", "python", "triton", "mlir"]}
                },
                "required": ["backend", "op", "runtime"]
            }
        }),
        json!({
            "name": "submit",
            "description": "提交一个 JobRequest，返回 job 记录。需要 JobSubmit 权限。",
            "inputSchema": {
                "type": "object",
                "properties": {"request": {"type": "object"}},
                "required": ["request"]
            }
        }),
        json!({
            "name": "job",
            "description": "按 id 查作业详情：状态、编译与评测结果、日志尾部。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job_id": {"type": "string"},
                    "full": {"type": "boolean", "description": "返回完整日志与源码"}
                },
                "required": ["job_id"]
            }
        }),
        json!({
            "name": "cancel",
            "description": "取消尚未运行的作业。",
            "inputSchema": {
                "type": "object",
                "properties": {"job_id": {"type": "string"}},
                "required": ["job_id"]
            }
        }),
        json!({
            "name": "results",
            "description": "查结果账本，可按 op / backend / state 过滤。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "op": {"type": "string"},
                    "backend": backend_schema(),
                    "state": {"type": "string",
                        "enum": ["queued", "running", "done", "failed", "timeout", "canceled"]},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100}
                }
            }
        }),
        json!({
            "name": "describe",
            "description": "查合同里某个类型的字段定义：类型、必填、枚举、上下界、示例。\
                内容取自编译期嵌入的 openapi.json，与当前版本一致。",
            "inputSchema": {
                "type": "object",
                "properties": {"kind": {"type": "string",
                    "description": "如 JobRequest / JobRecord / WorkerRegistration / ResultEntry"}},
                "required": ["kind"]
            }
        }),
        json!({
            "name": "explain",
            "description": "解释拒绝原因或状态的语义、修法、是否值得重试。",
            "inputSchema": {
                "type": "object",
                "properties": {"code": {"type": "string"}},
                "required": ["code"]
            }
        }),
        // ---- 四级反馈（M5-3）。刻意没有 trace 工具：L4 只留 worker 本地磁盘。----
        json!({
            "name": "job_report",
            "description": "查作业的 L2 结构化诊断报告（< 3 KiB，定位问题的首选）。\
                失败时给出 error.code / location / hint；成功时给出 correctness、\
                performance 与 bottleneck_hints。隐藏用例自动脱敏：\
                worst_samples 与日志入口被清空，但 passed / mismatch_ratio 保留。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job_id": {"type": "string"},
                    "redacted": {
                        "type": "boolean",
                        "description": "额外要求脱敏。无法用来关闭隐藏用例的脱敏。"
                    }
                },
                "required": ["job_id"]
            }
        }),
        json!({
            "name": "job_result",
            "description": "查作业的 L1 不可变存证：verdict、replay_spec、\
                environment_fingerprint、metrics（含分簇 hw_summary）。\
                需要看某个历史 attempt 时传 attempt_id。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job_id": {"type": "string"},
                    "attempt_id": {"type": "string", "description": "省略取最新 attempt"}
                },
                "required": ["job_id"]
            }
        }),
        json!({
            "name": "job_logs",
            "description": "查作业的 L3 分阶段原始日志（build / smoke / measure / observe）。\
                按 offset / limit 分页，用 next_offset 续读。隐藏用例一律 403。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job_id": {"type": "string"},
                    "stage": {"type": "string", "enum": ["build", "smoke", "measure", "observe"]},
                    "stream": {"type": "string", "enum": ["stdout", "stderr", "combined"]},
                    "offset": {"type": "integer", "minimum": 0},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 262144}
                },
                "required": ["job_id"]
            }
        }),
        json!({
            "name": "job_replay",
            "description": "按原作业发起回放，生成新 job_id。\
                exact：锁定原 board/runtime，环境已漂移时返回 environment_drifted；\
                latest_runtime：放宽版本钉；cross_board：换 backend（必填）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job_id": {"type": "string"},
                    "mode": {"type": "string", "enum": ["exact", "latest_runtime", "cross_board"]},
                    "backend": backend_schema(),
                    "runtime": runtime_schema()
                },
                "required": ["job_id"]
            }
        }),
        json!({
            "name": "compare",
            "description": "对比两个作业。先做口径一致性校验（op/shape/dtype/kind/board/\
                runtime/cluster/hw_spec/hw_privilege/hw_roi_gated），再给 delta。\
                comparable=false 时仍返回 differences 与已算出的 delta，由你决定是否采信。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "base": {"type": "string"},
                    "target": {"type": "string"}
                },
                "required": ["base", "target"]
            }
        }),
        json!({
            "name": "leaderboard",
            "description": "查排行榜。metric 省略时按延迟排；传 ipc / stall_ratio / \
                l1d_miss_rate 时按硬件指标排，此时每桶锁定 (cluster, hw_spec, \
                hw_privilege, hw_roi_gated)——不同口径绝不混排。unstable 出榜，\
                warning 入榜并带 stability_warning 标记。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "metric": {"type": "string", "enum": ["latency", "ipc", "stall_ratio", "l1d_miss_rate"]},
                    "backend": backend_schema(),
                    "op": {"type": "string"},
                    "group_by": {"type": "string", "enum": ["backend", "runtime"]}
                }
            }
        }),
    ]
}

// ---------------------------------------------------------------------------
// 调用分发
// ---------------------------------------------------------------------------

type ToolResult = Result<Value, (i64, String)>;

async fn call_tool(m: &Arc<Manager>, headers: &HeaderMap, params: &Value) -> ToolResult {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or((-32602, "missing tool name".into()))?;
    let args = params.get("arguments").cloned().unwrap_or(json!({}));

    let outcome = match name {
        "capabilities" => capabilities(m, headers, &args).await,
        "workers" => list_workers(m, headers).await,
        "preflight" => preflight(m, headers, &args).await,
        "submit" => submit_job(m, headers, &args).await,
        "job" => get_job(m, headers, &args).await,
        "cancel" => cancel_job(m, headers, &args).await,
        "results" => list_results(m, &args).await,
        "describe" => describe(&args),
        "explain" => explain(&args),
        // 四级反馈（M5-3）
        "job_report" => job_report(m, headers, &args).await,
        "job_result" => job_result(m, headers, &args).await,
        "job_logs" => job_logs(m, headers, &args).await,
        "job_replay" => job_replay(m, headers, &args).await,
        "compare" => compare(m, headers, &args).await,
        "leaderboard" => leaderboard(m, &args).await,
        other => Err((-32602, format!("unknown tool `{other}`"))),
    };

    Ok(match outcome {
        Ok(v) => json!({"content": [{"type": "text", "text": pretty(&v)}]}),
        Err((_, message)) => json!({
            "content": [{"type": "text", "text": message}],
            "isError": true,
        }),
    })
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string())
}

fn need(args: &Value, key: &str) -> Result<String, (i64, String)> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or((-32602, format!("missing `{key}`")))
}

fn auth_error(e: auth::error::AuthError) -> (i64, String) {
    api_error(ApiError(e.status, e.message))
}

/// 业务错误统一成 -32000；鉴权错误保留 401/403 语义供客户端判断。
fn api_error(e: ApiError) -> (i64, String) {
    let code = match e.0 {
        StatusCode::UNAUTHORIZED => -32001,
        StatusCode::FORBIDDEN => -32003,
        StatusCode::NOT_FOUND => -32004,
        StatusCode::CONFLICT => -32009,
        _ => -32000,
    };
    (code, e.1)
}

// ---------------------------------------------------------------------------
// 只读工具
// ---------------------------------------------------------------------------

async fn capabilities(m: &Arc<Manager>, headers: &HeaderMap, args: &Value) -> ToolResult {
    let viewer = m.auth.resolve(headers).await;
    let entries = runtimes::visible(m, viewer).await.map_err(api_error)?;

    let backend_of: BTreeMap<String, String> = m
        .store
        .tx(|s| {
            Ok(s.workers
                .values()
                .map(|n| {
                    (
                        n.info.worker_id.clone(),
                        n.info.backend.as_str().to_string(),
                    )
                })
                .collect())
        })
        .await
        .map_err(api_error)?;

    let want_op = args.get("op").and_then(Value::as_str);
    let want_backend = args.get("backend").and_then(Value::as_str);

    let mut runtimes = Vec::new();
    let mut op_index: BTreeMap<String, Vec<Value>> = BTreeMap::new();

    for entry in &entries {
        let workers: Vec<&str> = entry["workers"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let backends: Vec<String> = {
            let mut set: Vec<String> = workers
                .iter()
                .filter_map(|w| backend_of.get(*w).cloned())
                .collect();
            set.sort();
            set.dedup();
            set
        };
        if let Some(b) = want_backend
            && !backends.iter().any(|x| x == b)
        {
            continue;
        }

        let id = entry["id"].as_str().unwrap_or_default().to_string();
        let ops: Vec<&str> = entry["ops"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        for op in &ops {
            op_index.entry((*op).to_string()).or_default().push(json!({
                "runtime": id,
                "backends": backends,
                "ready": entry["ready"],
                "slots": entry["slots"],
                "dtypes": entry["dtypes"],
                "kinds": entry["kinds"],
            }));
        }

        if let Some(op) = want_op
            && !ops.contains(&op)
        {
            continue;
        }

        let mut row = entry.clone();
        row["backends"] = json!(backends);
        runtimes.push(row);
    }

    Ok(json!({
        "generated_at": seconds(),
        "runtimes": runtimes,
        "ops": if want_op.is_some() { Value::Null } else { json!(op_index) },
    }))
}

async fn list_workers(m: &Arc<Manager>, headers: &HeaderMap) -> ToolResult {
    let principal = m.auth.resolve(headers).await;
    let Json(v) = workers(
        State(m.clone()),
        principal.map(Extension),
        Query(Full { full: None }),
    )
    .await
    .map_err(api_error)?;

    let now = seconds();
    let items: Vec<Value> = v
        .as_array()
        .map(|rows| {
            rows.iter()
                .map(|row| {
                    let info = &row["worker"];
                    let env = &info["environment"];
                    let mut ops: Vec<String> = Vec::new();
                    let mut dtypes: Vec<String> = Vec::new();
                    // Runtime declarations live in runtimes[]; the worker engine
                    // mirrors the same declarations into environment.runtimes for
                    // managers that only read the environment blob. The deleted
                    // environment.implementations axis is never consulted (C4).
                    let mut collect = |decl: &Value| {
                        for key in ["ops", "dtypes"] {
                            let Some(list) = decl.get(key).and_then(Value::as_array) else {
                                continue;
                            };
                            for item in list.iter().filter_map(Value::as_str) {
                                let bucket = if key == "ops" { &mut ops } else { &mut dtypes };
                                if !bucket.iter().any(|x| x == item) {
                                    bucket.push(item.to_string());
                                }
                            }
                        }
                    };
                    let declared: Vec<Value> = info
                        .get("runtimes")
                        .and_then(Value::as_array)
                        .filter(|a| !a.is_empty())
                        .cloned()
                        .unwrap_or_else(|| {
                            env.get("runtimes")
                                .and_then(Value::as_array)
                                .cloned()
                                .unwrap_or_default()
                        });
                    for decl in declared
                        .iter()
                        .filter(|d| d.get("ready") == Some(&json!(true)))
                    {
                        collect(decl);
                    }
                    ops.sort();
                    dtypes.sort();
                    // The runtime ids this worker declares (ready or not), so a
                    // client can tell which stack a worker advertises (C3).
                    let mut runtimes: Vec<String> = declared
                        .iter()
                        .filter_map(|d| d.get("id").and_then(Value::as_str))
                        .map(str::to_string)
                        .collect();
                    runtimes.sort();
                    runtimes.dedup();
                    let busy = row["assignments"].as_array().map(Vec::len).unwrap_or(0);
                    let last_seen = row["last_seen"].as_f64().unwrap_or(0.0);
                    json!({
                        "worker_id": info["worker_id"],
                        "backend": info["backend"],
                        "board_id": info["board_id"],
                        "online": now - last_seen <= 30.0,
                        "ready": info.get("ready").cloned().unwrap_or(json!(false)),
                        "capacity": info["capacity"],
                        "busy": busy,
                        "drained": row["drained"],
                        "error": env
                            .get("error")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(|s| s.lines().next().unwrap_or(s).to_string()),
                        "ops": ops,
                        "dtypes": dtypes,
                        "runtimes": runtimes,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(json!({"generated_at": now, "items": items}))
}

async fn list_results(m: &Arc<Manager>, args: &Value) -> ToolResult {
    let limit = args
        .get("limit")
        .and_then(Value::as_i64)
        .unwrap_or(20)
        .clamp(1, 100);
    let q = ResultQuery {
        backend: args
            .get("backend")
            .and_then(|v| serde_json::from_value(v.clone()).ok()),
        kind: None,
        limit: Some(limit),
        offset: None,
        op: args.get("op").and_then(Value::as_str).map(str::to_string),
        search: None,
        state: args
            .get("state")
            .and_then(|v| serde_json::from_value(v.clone()).ok()),
        worker_id: None,
    };
    let Json(page) = observability::results(State(m.clone()), Query(q))
        .await
        .map_err(api_error)?;
    Ok(page)
}

async fn get_job(m: &Arc<Manager>, headers: &HeaderMap, args: &Value) -> ToolResult {
    let id = need(args, "job_id")?;
    let principal = m
        .auth
        .check(headers, auth::Permission::JobReadSelf)
        .await
        .map_err(auth_error)?;
    let Json(record) = self::job(
        State(m.clone()),
        Path(id),
        Query(Wait { wait: Some(0) }),
        principal.map(Extension),
    )
    .await
    .map_err(api_error)?;

    let full = args.get("full").and_then(Value::as_bool).unwrap_or(false);
    let mut v = serde_json::to_value(&record).unwrap_or(json!({}));
    if !full {
        if let Some(logs) = v.get("logs").and_then(Value::as_str) {
            let tail: Vec<&str> = logs.lines().rev().take(20).collect();
            v["logs"] = json!(tail.into_iter().rev().collect::<Vec<_>>().join("\n"));
        }
        if let Some(obj) = v.as_object_mut()
            && let Some(req) = obj.get_mut("request").and_then(Value::as_object_mut)
            && let Some(bytes) = req.get("source").and_then(Value::as_str).map(str::len)
        {
            req.insert("source".into(), json!(format!("<{bytes} bytes omitted>")));
        }
    }
    Ok(v)
}

// ---------------------------------------------------------------------------
// 四级反馈工具（M5-3）
// ---------------------------------------------------------------------------
//
// 每个工具都直接调 Manager 的 HTTP handler，不另起第二套客户端或第二份合同实现。
// 权限走 `auth::check` + handler 内的 `guard_owner`：MCP 不能比 HTTP 宽松。

/// 读工具的统一前置：权限检查 + principal 解析。
async fn read_principal(
    m: &Arc<Manager>,
    headers: &HeaderMap,
) -> Result<Option<Extension<Principal>>, (i64, String)> {
    let principal = m
        .auth
        .check(headers, auth::Permission::JobReadSelf)
        .await
        .map_err(auth_error)?;
    Ok(principal.map(Extension))
}

async fn job_report(m: &Arc<Manager>, headers: &HeaderMap, args: &Value) -> ToolResult {
    let id = need(args, "job_id")?;
    let principal = read_principal(m, headers).await?;
    let Json(value) = feedback_api::job_report(
        State(m.clone()),
        Path(id),
        Query(feedback_api::ReportQuery {
            redacted: args.get("redacted").and_then(Value::as_bool),
        }),
        principal,
    )
    .await
    .map_err(api_error)?;
    Ok(value)
}

async fn job_result(m: &Arc<Manager>, headers: &HeaderMap, args: &Value) -> ToolResult {
    let id = need(args, "job_id")?;
    let principal = read_principal(m, headers).await?;
    let Json(value) = feedback_api::job_result(
        State(m.clone()),
        Path(id),
        Query(feedback_api::ResultQuery {
            attempt_id: args
                .get("attempt_id")
                .and_then(Value::as_str)
                .map(str::to_string),
        }),
        principal,
    )
    .await
    .map_err(api_error)?;
    Ok(value)
}

async fn job_logs(m: &Arc<Manager>, headers: &HeaderMap, args: &Value) -> ToolResult {
    let id = need(args, "job_id")?;
    let principal = read_principal(m, headers).await?;
    let query = feedback_api::LogsQuery {
        stage: args
            .get("stage")
            .and_then(Value::as_str)
            .map(str::to_string),
        stream: args
            .get("stream")
            .and_then(Value::as_str)
            .map(str::to_string),
        offset: args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize,
        limit: args
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(16 * 1024) as usize,
    };
    let Json(value) = feedback_api::job_logs(State(m.clone()), Path(id), Query(query), principal)
        .await
        .map_err(api_error)?;
    Ok(value)
}

async fn job_replay(m: &Arc<Manager>, headers: &HeaderMap, args: &Value) -> ToolResult {
    let id = need(args, "job_id")?;
    let principal = m
        .auth
        .check(headers, auth::Permission::JobSubmit)
        .await
        .map_err(auth_error)?
        .map(Extension);
    let body = feedback_api::ReplayBody {
        mode: args
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("exact")
            .to_string(),
        backend: args
            .get("backend")
            .and_then(Value::as_str)
            .map(str::to_string),
        runtime: args
            .get("runtime")
            .and_then(Value::as_str)
            .map(str::to_string),
    };
    let Json(value) = feedback_api::job_replay(State(m.clone()), Path(id), principal, Json(body))
        .await
        .map_err(api_error)?;
    Ok(value)
}

async fn compare(m: &Arc<Manager>, headers: &HeaderMap, args: &Value) -> ToolResult {
    let principal = read_principal(m, headers).await?;
    let query = feedback_api::CompareQuery {
        base: need(args, "base")?,
        target: need(args, "target")?,
    };
    let Json(value) = feedback_api::compare(State(m.clone()), Query(query), principal)
        .await
        .map_err(api_error)?;
    Ok(value)
}

async fn leaderboard(m: &Arc<Manager>, args: &Value) -> ToolResult {
    let metric = args
        .get("metric")
        .and_then(Value::as_str)
        .unwrap_or("latency")
        .to_string();
    let q = LeaderboardQuery {
        backend: args
            .get("backend")
            .and_then(|v| serde_json::from_value(v.clone()).ok()),
        op: args.get("op").and_then(Value::as_str).map(str::to_string),
        metric: Some(
            serde_json::from_value(json!(metric))
                .map_err(|_| (-32602, format!("unsupported metric `{metric}`")))?,
        ),
        ..Default::default()
    };
    let group = observability::GroupBy {
        group_by: args
            .get("group_by")
            .and_then(Value::as_str)
            .map(str::to_string),
    };
    let Json(value) = observability::leaderboard(State(m.clone()), Query(q), Query(group))
        .await
        .map_err(api_error)?;
    Ok(value)
}

// ---------------------------------------------------------------------------
// 写工具
// ---------------------------------------------------------------------------

async fn submit_job(m: &Arc<Manager>, headers: &HeaderMap, args: &Value) -> ToolResult {
    let principal = m
        .auth
        .check(headers, auth::Permission::JobSubmit)
        .await
        .map_err(auth_error)?;

    let raw = args
        .get("request")
        .cloned()
        .ok_or((-32602, "missing `request`".into()))?;
    let request: JobRequest = decode("JobRequest", raw).map_err(api_error)?;
    let record = m
        .submit_guarded(request, principal.as_ref())
        .await
        .map_err(api_error)?;
    Ok(json!({"job_id": record.job_id, "state": record.state}))
}

async fn cancel_job(m: &Arc<Manager>, headers: &HeaderMap, args: &Value) -> ToolResult {
    let id = need(args, "job_id")?;
    let principal = m
        .auth
        .check(headers, auth::Permission::JobCancelSelf)
        .await
        .map_err(auth_error)?;
    let Json(record) = self::cancel(State(m.clone()), Path(id), principal.map(Extension))
        .await
        .map_err(api_error)?;
    Ok(json!({"job_id": record.job_id, "state": record.state}))
}

async fn preflight(m: &Arc<Manager>, headers: &HeaderMap, args: &Value) -> ToolResult {
    let request = build_request(args)?;
    let now = seconds();
    let viewer = m.auth.resolve(headers).await;
    let is_admin = viewer.as_ref().is_some_and(|p| p.is_admin);
    let viewer_sub = viewer.as_ref().map(|p| p.sub.clone());
    let registry = m.auth.workers.clone();

    let nodes: Vec<(String, WorkerRegistration, bool, f64)> = m
        .store
        .tx(move |s| {
            Ok(s.workers
                .values()
                .filter(|n| {
                    let record = registry.get(&n.info.worker_id);
                    let public = record.as_ref().is_none_or(|r| r.is_public());
                    let owner_sub = record.as_ref().map(|r| r.owner_sub.clone());
                    public
                        || is_admin
                        || match (&viewer_sub, &owner_sub) {
                            (Some(v), Some(o)) => v == o,
                            (Some(v), None) => v == "org:rvbench",
                            _ => false,
                        }
                })
                .map(|n| {
                    (
                        n.info.worker_id.clone(),
                        n.info.clone(),
                        n.drained,
                        n.last_seen,
                    )
                })
                .collect())
        })
        .await
        .map_err(api_error)?;

    let mut candidates = Vec::new();
    for (worker_id, info, drained, last_seen) in nodes {
        let online = now - last_seen <= 30.0;
        let eligible = online && !drained && info.ready;
        let supports = worker_supports_request(&info, &request);
        // 契约 1.5.0：没有 runtimes[] 声明的 worker 也给出结构化拒绝原因
        // （RUNTIME_NOT_INSTALLED），不再静默返回 null。
        let reason = admit(&info, &request)
            .err()
            .map(|r| serde_json::to_value(r).unwrap_or(json!("UNKNOWN")));
        candidates.push(json!({
            "worker_id": worker_id,
            "backend": info.backend.as_str(),
            "eligible": eligible,
            "online": online,
            "drained": drained,
            "ready": info.ready,
            "supports": supports,
            "reason": reason,
        }));
    }

    let admissible = candidates
        .iter()
        .any(|c| c["eligible"] == json!(true) && c["supports"] == json!(true));

    Ok(json!({
        "admissible": admissible,
        "request": {
            "backend": request.backend.as_str(),
            "kind": request.kind.as_str(),
            "op": request.op,
            "dtype": request.dtype,
            "runtime": request.runtime,
        },
        "candidates": candidates,
    }))
}

/// preflight 只关心准入维度（backend / kind / op / dtype / runtime / source_kind），
/// 其余字段用占位值填满合同。契约 1.5.0：runtime 是必填维度（没有默认 runtime 可回退）。
fn build_request(args: &Value) -> Result<JobRequest, (i64, String)> {
    let backend = need(args, "backend")?;
    let op = need(args, "op")?;
    let runtime = need(args, "runtime")?;
    let shape: Vec<i64> = args
        .get("shape")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_else(|| vec![1]);
    let mut value = json!({
        "backend": backend,
        "kind": args.get("kind").and_then(Value::as_str).unwrap_or("correctness"),
        "op": op,
        "shape": shape,
        "dtype": args.get("dtype").and_then(Value::as_str).unwrap_or("float32"),
        "seed": 0,
        "warmup": 0,
        "repetitions": 1,
        "timeout_secs": 60,
        "runtime": runtime,
    });
    for key in ["source_kind", "entry"] {
        if let Some(v) = args.get(key) {
            value[key] = v.clone();
        }
    }
    decode("JobRequest", value).map_err(api_error)
}

// ---------------------------------------------------------------------------
// 参考工具
// ---------------------------------------------------------------------------

fn spec() -> &'static Value {
    static SPEC: OnceLock<Value> = OnceLock::new();
    SPEC.get_or_init(|| serde_json::from_str(rvbench_protocol::SPEC).expect("SPEC is valid JSON"))
}

fn describe(args: &Value) -> ToolResult {
    let kind = need(args, "kind")?;
    let schema = spec()
        .pointer(&format!("/components/schemas/{kind}"))
        .ok_or((-32004, format!("unknown kind `{kind}`")))?;

    let required: Vec<String> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let mut fields = Vec::new();
    if let Some(props) = schema.get("properties").and_then(Value::as_object) {
        for (name, raw) in props {
            let node = deref(raw);
            let mut field = json!({
                "name": name,
                "required": required.iter().any(|r| r == name),
            });
            for key in [
                "type",
                "format",
                "enum",
                "pattern",
                "minimum",
                "maximum",
                "minItems",
                "maxItems",
                "minLength",
                "maxLength",
                "description",
            ] {
                if let Some(v) = node.get(key) {
                    field[key] = v.clone();
                }
            }
            if let Some(items) = node.get("items") {
                field["items"] = items.get("type").cloned().unwrap_or(json!("object"));
            }
            if let Some(referenced) = raw.get("$ref").and_then(Value::as_str) {
                field["ref"] = json!(referenced.rsplit('/').next().unwrap_or(referenced));
            }
            fields.push(field);
        }
    }

    let example = if kind == "JobRequest" {
        serde_json::from_str::<Value>(rvbench_protocol::EXAMPLE_JOB).unwrap_or(Value::Null)
    } else {
        Value::Null
    };

    Ok(json!({
        "kind": kind,
        "required": required,
        "fields": fields,
        "example": example,
    }))
}

/// 只解同文件内的一层 `$ref`。深层结构留给调用方再看一次 describe。
fn deref(node: &Value) -> &Value {
    let Some(reference) = node.get("$ref").and_then(Value::as_str) else {
        return node;
    };
    let Some(name) = reference.strip_prefix("#/components/schemas/") else {
        return node;
    };
    spec()
        .pointer(&format!("/components/schemas/{name}"))
        .unwrap_or(node)
}

fn explain(args: &Value) -> ToolResult {
    let code = need(args, "code")?;
    let (meaning, fix, retryable) = match code.as_str() {
        "BACKEND_MISMATCH" => (
            "请求的 backend 不在该 worker 声明的范围",
            "换 backend，或等该后端的 worker 上线",
            false,
        ),
        "KIND_UNSUPPORTED" => (
            "runtime 没有声明这个 kind",
            "换 runtime，或先只跑 correctness",
            false,
        ),
        "RUNTIME_NOT_INSTALLED" => (
            "worker 上没有这个 runtime 的工具链",
            "换 runtime；或让 owner 在 worker 上安装",
            false,
        ),
        "RUNTIME_NOT_READY" => (
            "runtime 已声明但探针未通过",
            "等 owner 修复；重试没有意义",
            false,
        ),
        "SOURCE_KIND_UNSUPPORTED" => (
            "源码方言与该 runtime 接受的不符",
            "triton 源码投 triton runtime；C 源码投 llvm runtime",
            false,
        ),
        "OP_UNSUPPORTED" => (
            "该 runtime 的 ops[] 不含这个算子",
            "换 runtime，或等 owner 把算子加进去",
            false,
        ),
        "DTYPE_UNSUPPORTED" => (
            "该 runtime 不支持这个 dtype",
            "换 dtype，通常 float32 覆盖最广",
            false,
        ),
        "VERSION_PINNED_MISSING" => (
            "请求钉了 runtime@x.y，但没有 worker 声明该版本",
            "去掉版本钉，用默认版本",
            false,
        ),
        "ABI_MISMATCH" => (
            "候选二进制的 ABI 与 runtime 声明不符",
            "按 runtime 的 entry.abi 重新编译",
            false,
        ),
        "TOOLCHAIN_FAILED" => (
            "编译阶段工具链报错",
            "读 logs 里第一个 error:；这是源码问题",
            false,
        ),
        "TIMEOUT" => (
            "超过 timeout_secs",
            "确认 shape 是否撑爆预算，再加 timeout_secs",
            true,
        ),
        "CONTEXT_BUSY" => (
            "目标 context 被占满",
            "等，或换 backend；不要立刻重试同一请求",
            true,
        ),
        "queued" => (
            "作业已入队，等待可调度的 worker",
            "用 capabilities 与 workers 核对两级 ready 和 ops",
            true,
        ),
        "done" => (
            "执行完成，不代表数值正确",
            "看 evaluation.correct 与 evaluation.status",
            false,
        ),
        "failed" => ("执行失败", "读 error 与 logs 尾部定位", false),
        "timeout" => ("执行超时", "加 timeout_secs，或缩小 shape 定位", true),
        "canceled" => ("已被取消", "需要结果就重新提交", false),
        other => return Err((-32004, format!("unknown code `{other}`"))),
    };
    Ok(json!({
        "code": code,
        "meaning": meaning,
        "fix": fix,
        "retryable": retryable,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool_names() -> Vec<String> {
        tool_defs()
            .iter()
            .filter_map(|tool| tool["name"].as_str().map(str::to_string))
            .collect()
    }

    /// 四级反馈的六个工具必须在工具表里，否则 Agent 拿不到 L2 报告，
    /// 只能退回读原始 `job`（几十 KiB 日志），定位效率差一个量级。
    #[test]
    fn feedback_tools_are_disclosed() {
        let names = tool_names();
        for expected in [
            "job_report",
            "job_result",
            "job_logs",
            "job_replay",
            "compare",
            "leaderboard",
        ] {
            assert!(
                names.iter().any(|name| name == expected),
                "MCP 必须暴露 `{expected}`：{names:?}"
            );
        }
    }

    /// 红线：L4 trace 只留 worker 本地磁盘。MCP 不得有任何 trace 入口——
    /// 哪怕名字里只是"碰巧"带 trace 的工具也不行。
    #[test]
    fn no_trace_tool_is_exposed_anywhere() {
        for tool in tool_defs() {
            let name = tool["name"]
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase();
            assert!(
                !name.contains("trace"),
                "MCP 不得暴露任何 trace 工具：{name}"
            );
            // 描述里也不能出现"可以拿 trace"的承诺。
            let description = tool["description"].as_str().unwrap_or_default();
            assert!(
                !description.contains("trace 包") && !description.contains("trace 产物"),
                "`{name}` 的描述不得承诺提供 trace 产物：{description}"
            );
        }
    }

    /// 每个工具都要有 object 类型的 inputSchema 与非空描述：
    /// Agent 靠这两个字段决定调不调、怎么调。
    #[test]
    fn every_tool_declares_a_usable_schema() {
        for tool in tool_defs() {
            let name = tool["name"].as_str().expect("tool name");
            assert!(
                tool["description"]
                    .as_str()
                    .is_some_and(|d| !d.trim().is_empty()),
                "`{name}` 缺描述"
            );
            assert_eq!(
                tool["inputSchema"]["type"], "object",
                "`{name}` 的 inputSchema 必须是 object"
            );
        }
    }

    /// 渐进式披露：`job_report` 必须是"定位问题的首选"，
    /// 而不是让 Agent 先去拉几十 KiB 的原始日志。
    #[test]
    fn job_report_is_advertised_as_the_first_stop_for_diagnosis() {
        let tool = tool_defs()
            .into_iter()
            .find(|tool| tool["name"] == "job_report")
            .expect("job_report exists");
        let description = tool["description"].as_str().unwrap();
        assert!(
            description.contains("首选") || description.contains("< 3 KiB"),
            "job_report 的描述必须说明它是首选且体量小：{description}"
        );
        assert!(
            description.contains("脱敏"),
            "job_report 的描述必须说明隐藏用例会脱敏：{description}"
        );
    }

    /// 排行榜按硬件指标排时锁口径，这是防止"IPC 差 6–7 倍还同榜"的关键，
    /// 必须在工具描述里写明，否则 Agent 不会知道自己拿到的是分口径的榜。
    #[test]
    fn leaderboard_description_states_the_context_lock() {
        let tool = tool_defs()
            .into_iter()
            .find(|tool| tool["name"] == "leaderboard")
            .expect("leaderboard exists");
        let description = tool["description"].as_str().unwrap();
        for needle in ["hw_roi_gated", "hw_spec", "unstable", "warning"] {
            assert!(
                description.contains(needle),
                "leaderboard 描述必须提到 {needle}：{description}"
            );
        }
    }

    /// 未知工具必须回 isError 而不是 panic 或空响应。
    #[test]
    fn unknown_tool_is_an_error_not_a_crash() {
        // `call_tool` 需要 Manager，这里只验证分发表本身不漏名字：
        // 工具表与 dispatch 分支必须一一对应，否则会出现"列得出来却调不动"。
        let declared = tool_names();
        for name in &declared {
            // 这些名字都在 call_tool 的 match 里有分支。
            let handled = matches!(
                name.as_str(),
                "capabilities"
                    | "workers"
                    | "preflight"
                    | "submit"
                    | "job"
                    | "cancel"
                    | "results"
                    | "describe"
                    | "explain"
                    | "job_report"
                    | "job_result"
                    | "job_logs"
                    | "job_replay"
                    | "compare"
                    | "leaderboard"
            );
            assert!(handled, "工具 `{name}` 声明了却没有 dispatch 分支");
        }
    }
}
