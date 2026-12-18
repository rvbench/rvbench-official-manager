//! /console/* aggregated endpoints (plan 2026-10-27 console 整体升级, S1-S4).
//!
//! One computation entry builds every block: bootstrap embeds the exact values
//! the dedicated endpoints serve (risk table: /console/* and /observability/*
//! must not drift). All cluster numbers aggregate the committed Console
//! projection - the same View behind /observability/summary and /cluster/workers
//! - except done_today, which needs finished_at and reads the store snapshot.
//!
//! Auth note (plan §5): these routes are console-only and never join the gray
//! release - handlers resolve the principal directly (no `check()`), so
//! mode=warn still demands a login and mode=off yields 401.
//!
//! The module is declared in lib.rs as `console_api` (file src/console.rs): a
//! plain `pub mod console;` would shadow the glob-imported
//! rvbench_protocol::console used by lib.rs and observability.rs.
use crate::Manager;
use crate::auth::{self, AuthError, Principal};
use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use rvbench_protocol::console::LeaseView;
use rvbench_protocol::console::timestamp as rfc3339_to_unix;
use rvbench_protocol::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The runtime-id axis of the display (PLAN §9.2 C3/C4): rows are wire runtime
/// ids, never `KernelImplementation` names. The two target ids seed the
/// capability matrix so a fresh manager still renders the familiar grid; every
/// runtime id registrations actually declare is appended verbatim. Track C has
/// no alias table (D4): an old worker still reporting `spacemit-*` renders
/// under its own id, marked unknown, and never lightens an `llvm`/`triton`
/// cell (one cut, no dual read).
const RUNTIMES: [&str; 2] = ["llvm", "triton"];

/// Board cards the console has a dedicated presentation for. This is a display
/// seed, **not** an admission whitelist: any backend string a worker registers
/// is rendered, an unknown value verbatim plus a "未知芯片" marker (PLAN §9.1
/// 方案 B / §14). It also seeds the matrix so a fresh manager still renders the
/// familiar grid (C2: the frontend only pads these known columns).
const KNOWN_BACKENDS: &[&str] = &["k1", "k3"];

/// Whether the console ships a dedicated card for this backend. String-only on
/// purpose: it keeps compiling when `BackendId` becomes a string newtype
/// (ADR 0001) and never doubles as an admission gate.
fn backend_known(backend: &str) -> bool {
    KNOWN_BACKENDS.contains(&backend)
}

/// Display label: the wire value verbatim, annotated only when the console has
/// no dedicated card for it. Never panics and never falls back to another chip.
fn backend_label(backend: &str) -> String {
    if backend_known(backend) {
        backend.to_string()
    } else {
        format!("{backend}（未知芯片）")
    }
}

/// Capability-matrix columns: the known display seed plus every backend present
/// in the projection (PLAN §14: the matrix must not stop at two hardcoded
/// rows). Data-driven, so a new vendor appears as soon as its worker registers;
/// unknown strings are appended verbatim, never matched against the wire enum.
fn backend_columns<'a>(registered: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut columns: Vec<String> = KNOWN_BACKENDS.iter().map(|b| b.to_string()).collect();
    for backend in registered {
        if !columns.iter().any(|column| column == backend) {
            columns.push(backend.to_string());
        }
    }
    columns
}

/// Whether the console ships a dedicated presentation for this runtime id. Same
/// display-only policy as [`backend_known`]: it never gates admission.
fn runtime_known(runtime: &str) -> bool {
    RUNTIMES.contains(&runtime)
}

/// Runtime display label: the wire id verbatim, annotated only when the console
/// has no dedicated presentation for it. Never panics and never maps an old
/// spelling onto a target id.
fn runtime_label(runtime: &str) -> String {
    if runtime_known(runtime) {
        runtime.to_string()
    } else {
        format!("{runtime}（未知运行时）")
    }
}

/// Capability-matrix runtime columns: the target display seed plus every runtime
/// id some registration declared (top-level `runtimes[]` or its
/// `environment.runtimes` mirror), deduped and otherwise verbatim. A worker
/// still on the old `spacemit-*` ids therefore adds its own column instead of
/// being aliased onto `llvm`/`triton` (PLAN §9.2 D4).
fn runtime_columns(declared: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut columns: Vec<String> = RUNTIMES.iter().map(|runtime| runtime.to_string()).collect();
    for runtime in declared {
        if !columns.iter().any(|column| column == &runtime) {
            columns.push(runtime);
        }
    }
    columns
}

/// User-independent bootstrap blocks, cached 2s (plan §7 risk table). The cache
/// never contains per-user data: me/nav are computed on every request. It lives
/// on the Manager (not a process static) so distinct Manager instances — tests,
/// embedders — never serve each other's snapshot.
const GLOBAL_TTL: Duration = Duration::from_secs(2);
struct CachedBlocks {
    at: Instant,
    blocks: Arc<Value>,
}
#[derive(Default)]
pub struct GlobalCache(Mutex<Option<CachedBlocks>>);

// ---------------------------------------------------------------------------
// N1 GET /console/bootstrap
// ---------------------------------------------------------------------------

pub async fn bootstrap(
    State(m): State<Arc<Manager>>,
    headers: HeaderMap,
) -> Result<Response, AuthError> {
    let principal = require_login(&m, &headers).await?;
    let global = global_blocks(&m).await?;
    let body = bootstrap_body(&principal, &global);
    // ETag 必须覆盖 per-user 的 me 块（角色/权限），否则角色变更后在 global 缓存
    // 不变的窗口内（空闲集群甚至更久）客户端会一直收到 304 与陈旧权限。
    let tag = etag_for(&format!("{}\0{}", principal.sub, body["me"]), &global);
    if etag_matches(&headers, &tag) {
        return Ok(([(header::ETAG, tag)], StatusCode::NOT_MODIFIED).into_response());
    }
    Ok(([(header::ETAG, tag)], Json(body)).into_response())
}

/// Per-request shell (me/nav) plus the cached global blocks. Keys are exactly
/// generated_at, me, nav, kpi, facilities, recent, capabilities, features.
fn bootstrap_body(principal: &Principal, global: &Value) -> Value {
    let mut body = json!({
        "generated_at": seconds() as i64,
        "me": me_view(principal),
        "nav": nav_rows(),
    });
    if let Some(dst) = body.as_object_mut() {
        for (k, v) in global.as_object().into_iter().flatten() {
            dst.insert(k.clone(), v.clone());
        }
    }
    body
}

fn me_view(p: &Principal) -> Value {
    json!({
        "sub": p.sub,
        "login": p.login,
        "name": p.name,
        "avatar_url": p.avatar_url,
        "roles": p.roles.iter().map(|r| r.as_str()).collect::<Vec<_>>(),
        "permissions": p.permissions.iter().map(|x| x.as_str()).collect::<Vec<_>>(),
        "roles_stale": p.roles_stale,
    })
}

/// Weak ETag over the caller scope (sub + serialized `me`) plus the serialized
/// global part, so a hit is per-user and invalidated by role changes even while
/// the cached blocks are shared (first 16 hex chars).
fn etag_for(sub: &str, global: &Value) -> String {
    let mut hasher = Sha256::new();
    hasher.update(sub.as_bytes());
    hasher.update(serde_json::to_vec(global).unwrap_or_default());
    let hex: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("W/\"{}\"", &hex[..16])
}

fn etag_matches(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').map(str::trim).any(|c| c == etag || c == "*"))
}

// ---------------------------------------------------------------------------
// Shared global blocks (single computation entry for bootstrap / facilities /
// capabilities / features)
// ---------------------------------------------------------------------------

async fn global_blocks(m: &Manager) -> Result<Arc<Value>, AuthError> {
    let cache = &m.console_cache.0;
    {
        let guard = cache.lock().unwrap();
        if let Some(hit) = guard.as_ref()
            && hit.at.elapsed() < GLOBAL_TTL
        {
            return Ok(hit.blocks.clone());
        }
    }
    // Recompute outside the lock; a concurrent refresh is idempotent and the
    // last writer wins. The lock is never held across an await.
    let fresh = CachedBlocks {
        at: Instant::now(),
        blocks: Arc::new(recompute_blocks(m).await?),
    };
    let blocks = fresh.blocks.clone();
    *cache.lock().unwrap() = Some(fresh);
    Ok(blocks)
}

async fn recompute_blocks(m: &Manager) -> Result<Value, AuthError> {
    // finished_at is the only datum missing from the committed projection, so
    // done_today reads the store while everything else aggregates the same View
    // the /observability/* endpoints serve; both sources run concurrently.
    let store = m.store.clone();
    let done = store.tx(|s| {
        let now = seconds() as i64;
        // "today" starts at UTC midnight.
        let midnight = now - now.rem_euclid(86_400);
        Ok(s.jobs
            .values()
            .filter(|j| {
                j.state == JobState::Done
                    && j.finished_at
                        .as_deref()
                        .and_then(rfc3339_to_unix)
                        .is_some_and(|t| t >= midnight as f64)
            })
            .count() as i64)
    });
    let (done_today, view) = tokio::join!(done, async { m.console.snapshot() });
    let done_today = done_today.map_err(|e| AuthError::internal(&e.1))?;
    // Console::workers recomputes online (30s heartbeat TTL) and splits leases
    // into acknowledged / pending_ack (live) and uncertain (expired).
    let workers = m.console.workers(&view);
    let revoked: BTreeSet<String> = view
        .workers
        .iter()
        .filter(|w| {
            m.auth
                .workers
                .get(&w.worker.worker_id)
                .is_some_and(|r| r.status == "revoked")
        })
        .map(|w| w.worker.worker_id.clone())
        .collect();
    let now = seconds();
    let queued: i64 = view
        .counts
        .iter()
        .filter(|c| c.state.as_str() == "queued")
        .map(|c| c.count)
        .sum();
    let running: i64 = view
        .counts
        .iter()
        .filter(|c| c.state.as_str() == "running")
        .map(|c| c.count)
        .sum();
    // artifacts = 证据工件数, i.e. the unfiltered /results total.
    let recent = recent_rows(&view.results);
    Ok(json!({
        "kpi": {
            "queued": queued,
            "running": running,
            "done_today": done_today,
            "artifacts": view.results.len(),
        },
        "facilities": facilities_rows(&workers, &view.leases, &revoked, now),
        "recent": recent,
        "capabilities": capabilities_view(
            &workers,
            &revoked,
            m.auth.workers.channel_active(),
        ),
        "features": features_rows(),
    }))
}

/// Display id for the runtime a row is attributed to (PLAN §9.2 C3). The wire
/// keeps the stamp optional because pre-runtime records have none: those rows
/// render an em dash rather than an invented id, and an empty id is treated the
/// same way. Never panics.
fn runtime_display(runtime: Option<&RuntimeStamp>) -> &str {
    runtime
        .map(|stamp| stamp.id.as_str())
        .filter(|id| !id.is_empty())
        .unwrap_or("—")
}

/// Recent evidence stream (bootstrap `recent`, at most 5 rows). `backend` and
/// `runtime` are the two display axes; both are wire values verbatim, and a
/// record that predates runtime attribution renders "—" instead of failing.
fn recent_rows(results: &[ResultEntry]) -> Vec<Value> {
    results
        .iter()
        .take(5)
        .map(|r| {
            json!({
                "job_id": r.job_id,
                "op": r.op,
                "backend": r.backend.as_str(),
                "runtime": runtime_display(r.runtime.as_ref()),
                "state": r.state.as_str(),
                "at": rfc3339_to_unix(&r.submitted_at).map(|t| t as i64).unwrap_or(0),
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// N2 GET /console/facilities
// ---------------------------------------------------------------------------

pub async fn facilities(
    State(m): State<Arc<Manager>>,
    headers: HeaderMap,
) -> Result<Json<Value>, AuthError> {
    require_login(&m, &headers).await?;
    let global = global_blocks(&m).await?;
    Ok(Json(json!({"items": global["facilities"].clone()})))
}

#[derive(Default)]
struct FacilityAgg {
    online: i64,
    ready: i64,
    capacity: i64,
    occupied: i64,
    min_remaining: Option<f64>,
    last_seen: Option<f64>,
}

/// Aggregates the projection by backend. Only backends with at least one
/// registered worker appear; the row keeps the wire value verbatim and adds a
/// display `label` (unknown chips are annotated instead of dropped or
/// defaulted — PLAN §9.1 方案 B). Online excludes revoked records and
/// heartbeats older than 30s; ready additionally requires not drained, the
/// worker-declared ready bit and a free capacity slot.
fn facilities_rows(
    workers: &[ObservedWorker],
    leases: &[LeaseView],
    revoked: &BTreeSet<String>,
    now: f64,
) -> Value {
    let mut groups: BTreeMap<String, FacilityAgg> = BTreeMap::new();
    for w in workers {
        let is_revoked = revoked.contains(&w.worker.worker_id);
        let live = w.acknowledged + w.pending_ack;
        let online = w.online && !is_revoked;
        let busy = live + w.worker.direct_active >= w.worker.capacity;
        let g = groups
            .entry(w.worker.backend.as_str().to_string())
            .or_default();
        g.online += online as i64;
        if online {
            g.capacity += w.worker.capacity;
        }
        if online && !w.drained && w.worker.ready && !busy {
            g.ready += 1;
        }
        if !is_revoked {
            if live > 0 {
                g.occupied += 1;
            }
            g.last_seen = Some(g.last_seen.map_or(w.last_seen, |t| t.max(w.last_seen)));
        }
    }
    let backend_of: BTreeMap<&str, &str> = workers
        .iter()
        .map(|w| (w.worker.worker_id.as_str(), w.worker.backend.as_str()))
        .collect();
    for l in leases {
        if l.deadline <= now || revoked.contains(&l.worker) {
            continue;
        }
        if let Some(g) = backend_of
            .get(l.worker.as_str())
            .and_then(|b| groups.get_mut(*b))
        {
            g.min_remaining = Some(
                g.min_remaining
                    .map_or(l.deadline - now, |t| t.min(l.deadline - now)),
            );
        }
    }
    json!(
        groups
            .into_iter()
            .map(|(backend, g)| {
                json!({
                    "backend": backend,
                    "known": backend_known(&backend),
                    "label": backend_label(&backend),
                    "online": g.online,
                    "ready": g.ready,
                    "capacity": g.capacity,
                    "occupied": g.occupied,
                    "min_lease_seconds": g.min_remaining.map(|r| r.ceil() as i64),
                    "last_seen": g.last_seen.map(auth::iso),
                })
            })
            .collect::<Vec<_>>()
    )
}

// ---------------------------------------------------------------------------
// N3 GET /console/capabilities
// ---------------------------------------------------------------------------

pub async fn capabilities(
    State(m): State<Arc<Manager>>,
    headers: HeaderMap,
) -> Result<Json<Value>, AuthError> {
    require_login(&m, &headers).await?;
    let global = global_blocks(&m).await?;
    Ok(Json(global["capabilities"].clone()))
}

/// Runtime x backend availability matrix. A runtime is available when an
/// online, non-revoked worker of that backend declares it ready; dtypes/kinds
/// aggregate from those supporters only.
fn capabilities_view(
    workers: &[ObservedWorker],
    revoked: &BTreeSet<String>,
    token_channel: bool,
) -> Value {
    // Columns are data-driven (PLAN §14 / §9.1 方案 B): the known display seed
    // keeps rendering the familiar grid even with zero registrations (C2, all
    // false + reason), and every registered backend is appended as-is. Unknown
    // chips are labelled, never rejected or expanded by a match on the wire enum.
    let backends = backend_columns(workers.iter().map(|w| w.worker.backend.as_str()));
    // Runtime rows are the target display seed plus every declared runtime id
    // (PLAN §9.2 C3): a vendor that ships a new runtime appears without a code
    // change, and an old `spacemit-*` declaration keeps its own column instead
    // of being folded onto a target id (D4 has no aliases).
    let runtimes = runtime_columns(
        workers
            .iter()
            .flat_map(|w| crate::runtimes::declarations(&w.worker))
            .map(|decl| decl.id),
    );
    let mut items = Vec::new();
    for backend in backends {
        let backend = backend.as_str();
        let online: Vec<&ObservedWorker> = workers
            .iter()
            .filter(|w| {
                w.worker.backend.as_str() == backend
                    && w.online
                    && !revoked.contains(&w.worker.worker_id)
            })
            .collect();
        for runtime in &runtimes {
            let runtime = runtime.as_str();
            let mut dtypes = BTreeSet::new();
            let mut kinds = BTreeSet::new();
            let mut available = false;
            for w in &online {
                if let Some(ds) = runtime_dtypes(w, runtime) {
                    available = true;
                    dtypes.extend(ds);
                    kinds.extend(w.worker.kinds.iter().map(|k| k.as_str()));
                }
            }
            // `toolchain.status` is display metadata (FINAL §2.4 / INTERFACES §5):
            // the cell carries the worst declared status of the online workers,
            // and it never changes admission (the capability sets above do).
            let declared: BTreeSet<&str> = online
                .iter()
                .filter_map(|w| runtime_status(w, runtime))
                .collect();
            let status = if declared.contains(crate::runtimes::STATUS_NOT_READY) {
                Some(crate::runtimes::STATUS_NOT_READY)
            } else if declared.contains(crate::runtimes::STATUS_DEV) {
                Some(crate::runtimes::STATUS_DEV)
            } else if declared.contains(crate::runtimes::STATUS_STABLE) {
                Some(crate::runtimes::STATUS_STABLE)
            } else {
                None
            };
            let reason = if available {
                None
            } else if online.is_empty() {
                Some("该后端暂无在线 worker")
            } else {
                Some("无在线 worker 声明该运行时")
            };
            items.push(json!({
                "runtime": runtime,
                // Display markers for the runtime axis: unknown ids keep the
                // verbatim wire value and never panic (PLAN §9.2 D4 window).
                "runtime_known": runtime_known(runtime),
                "runtime_label": runtime_label(runtime),
                "backend": backend,
                "known": backend_known(backend),
                "label": backend_label(backend),
                "available": available,
                "reason": reason,
                "dtypes": dtypes.into_iter().collect::<Vec<_>>(),
                "kinds": kinds.into_iter().collect::<Vec<_>>(),
                "status": status,
            }));
        }
    }
    json!({
        // C3: the worker channel enforces rvbw_ tokens as soon as one exists.
        "worker_auth": if token_channel { "token" } else { "open" },
        "items": items,
    })
}

/// Runtime capability mapping for the matrix, on the runtime-id axis only
/// (PLAN §9.2 C3/C4). A runtime is declared by the wire `runtimes[]` or by the
/// `environment.runtimes` mirror the worker engine writes for old managers; a
/// registration with neither declares nothing and is rendered as unknown
/// instead of guessing from the backend or from the deleted
/// `environment.implementations` map. Matching is exact — `triton` and
/// `spacemit-triton` are different ids — so Track C needs no alias table.
fn runtime_dtypes(w: &ObservedWorker, runtime: &str) -> Option<Vec<String>> {
    let declared = crate::runtimes::declarations(&w.worker);
    // Duplicate declarations of one runtime id merge by union (same fixed rule
    // as the /runtimes catalog); never silently keep the first declaration.
    let matching: Vec<&RuntimeDecl> = declared.iter().filter(|decl| decl.id == runtime).collect();
    if matching.is_empty() {
        return None;
    }
    matching.iter().any(|decl| decl.ready).then(|| {
        matching
            .iter()
            .flat_map(|decl| decl.dtypes.iter().map(|dtype| dtype.as_str().to_string()))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    })
}
/// Declared `toolchain.status` for one runtime id on this registration, worst
/// wins (the axis only degrades). Display-only: it never gates admission.
fn runtime_status(w: &ObservedWorker, runtime: &str) -> Option<&'static str> {
    let declared = crate::runtimes::declarations(&w.worker);
    crate::runtimes::aggregate_status(declared.iter().filter(|decl| decl.id == runtime))
        .map(|status| status.as_str())
}

// ---------------------------------------------------------------------------
// N4 GET /console/features
// ---------------------------------------------------------------------------

pub async fn features(
    State(m): State<Arc<Manager>>,
    headers: HeaderMap,
) -> Result<Json<Value>, AuthError> {
    require_login(&m, &headers).await?;
    Ok(Json(json!({"items": features_rows()})))
}

struct FeatureRow {
    key: &'static str,
    name: &'static str,
    area: &'static str,
    status: &'static str,
    note: &'static str,
    doc: &'static str,
}

/// Embedded 12-row availability matrix (plan N4): static content, no library.
const FEATURES: &[FeatureRow] = &[
    FeatureRow {
        key: "job-submit",
        name: "任务提交",
        area: "工作台",
        status: "ga",
        note: "软件/硬件两类提交，client_request_id 幂等重试",
        doc: "/docs/features/job-submit.md",
    },
    FeatureRow {
        key: "records-filter",
        name: "任务记录筛选",
        area: "工作台",
        status: "ga",
        note: "搜索/后端/类型/状态多条件筛选与分页",
        doc: "/docs/features/records-filter.md",
    },
    FeatureRow {
        key: "leaderboard",
        name: "排行榜",
        area: "工作台",
        status: "ga",
        note: "同板同环境分组，按 runtime 取最新有效测量",
        doc: "/docs/features/leaderboard.md",
    },
    FeatureRow {
        key: "presets",
        name: "预设方案",
        area: "工作台",
        status: "beta",
        note: "v1 存 localStorage，支持 JSON 导入导出",
        doc: "/docs/features/presets.md",
    },
    FeatureRow {
        key: "profile",
        name: "个人中心",
        area: "工作台",
        status: "ga",
        note: "档案、凭证、会话与账号注销",
        doc: "/docs/features/profile.md",
    },
    FeatureRow {
        key: "api-tokens",
        name: "API 凭证",
        area: "工作台",
        status: "ga",
        note: "CLI rvb_ token 自助创建与吊销",
        doc: "/docs/features/api-tokens.md",
    },
    FeatureRow {
        key: "audit",
        name: "审计查询",
        area: "控制台",
        status: "ga",
        note: "管理员可查登录与敏感操作审计流水",
        doc: "/docs/features/audit.md",
    },
    FeatureRow {
        key: "console-users",
        name: "用户与角色管理",
        area: "控制台",
        status: "beta",
        note: "成员列表与角色授予；viewer 只读角色随 S6 落地",
        doc: "/docs/features/console-users.md",
    },
    FeatureRow {
        key: "facilities",
        name: "设施管理",
        area: "控制台",
        status: "beta",
        note: "worker 排空/恢复与控制面自述",
        doc: "/docs/features/facilities.md",
    },
    FeatureRow {
        key: "runtime-matrix",
        name: "运行时矩阵",
        area: "设施",
        status: "beta",
        note: "llvm/triton 实时可用性聚合；未知 runtime id 原样展示并标记",
        doc: "/docs/features/runtime-matrix.md",
    },
    FeatureRow {
        key: "suites",
        name: "评测套件",
        area: "设施",
        status: "beta",
        note: "套件卡与契约提示；发布/运行需 early_access",
        doc: "/docs/features/suites.md",
    },
    FeatureRow {
        key: "multi-board",
        name: "多板卡支持",
        area: "设施",
        status: "planned",
        note: "XiangShan/Ruyi/XuanTie 注册后自动进入后端列表（数据驱动）",
        doc: "",
    },
];

fn features_rows() -> Value {
    json!(
        FEATURES
            .iter()
            .map(|f| {
                json!({
                    "key": f.key,
                    "name": f.name,
                    "area": f.area,
                    "status": f.status,
                    "note": f.note,
                    "doc": f.doc,
                })
            })
            .collect::<Vec<_>>()
    )
}

// ---------------------------------------------------------------------------
// Navigation catalog (12 views, front plan 2026-10-27 §0/§1)
// ---------------------------------------------------------------------------

struct NavEntry {
    key: &'static str,
    group: &'static str,
    label: &'static str,
    permission: Option<&'static str>,
}

/// 工作台 6 (submit split into software/hardware), 控制台 3 (admin pages carry
/// an admin-only permission bit; the frontend also gates #/admin/* on the
/// admin role), 设施 3. A null permission is visible to every logged-in user.
const NAV: &[NavEntry] = &[
    NavEntry {
        key: "status",
        group: "工作台",
        label: "总控台",
        permission: None,
    },
    NavEntry {
        key: "submit",
        group: "工作台",
        label: "任务提交 · 软件",
        permission: Some("job:submit"),
    },
    NavEntry {
        key: "submit-hardware",
        group: "工作台",
        label: "任务提交 · 硬件",
        permission: Some("job:submit"),
    },
    NavEntry {
        key: "results",
        group: "工作台",
        label: "任务记录",
        permission: None,
    },
    NavEntry {
        key: "leaderboard",
        group: "工作台",
        label: "排行榜",
        permission: None,
    },
    NavEntry {
        key: "profile",
        group: "工作台",
        label: "个人中心",
        permission: None,
    },
    NavEntry {
        key: "admin-users",
        group: "控制台",
        label: "用户管理",
        permission: Some("job:read:all"),
    },
    NavEntry {
        key: "admin-roles",
        group: "控制台",
        label: "权限管理",
        permission: Some("job:read:all"),
    },
    NavEntry {
        key: "admin-facilities",
        group: "控制台",
        label: "设施管理",
        permission: Some("worker:manage:all"),
    },
    NavEntry {
        key: "workers",
        group: "设施",
        label: "后端 Workers",
        permission: None,
    },
    NavEntry {
        key: "suites",
        group: "设施",
        label: "评测套件",
        permission: Some("suite:read:self"),
    },
    NavEntry {
        key: "features",
        group: "设施",
        label: "功能可用性",
        permission: None,
    },
];

fn nav_rows() -> Value {
    json!(
        NAV.iter()
            .map(|n| {
                json!({
                    "key": n.key,
                    "group": n.group,
                    "label": n.label,
                    "permission": n.permission,
                })
            })
            .collect::<Vec<_>>()
    )
}

// ---------------------------------------------------------------------------
// N8 GET /console/instance (admin only)
// ---------------------------------------------------------------------------

pub async fn instance(
    State(m): State<Arc<Manager>>,
    headers: HeaderMap,
) -> Result<Json<Value>, AuthError> {
    let principal = require_login(&m, &headers).await?;
    if !principal.is_admin {
        return Err(AuthError::forbidden("admin role required"));
    }
    // ledger = the ManagerData snapshot file (manager.sqlite) written by Store.
    let ledger_bytes = tokio::fs::metadata(m.config.data_dir.join("manager.sqlite"))
        .await
        .map(|md| md.len() as i64)
        .unwrap_or(0);
    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        // Console::started is captured once at Manager::open and backs the
        // process_start_time_seconds metric.
        "started_at": m.console.started as i64,
        "listen": m.config.listen,
        "data_dir": m.config.data_dir.display().to_string(),
        "ledger_bytes": ledger_bytes,
        // The snapshot store serializes writes internally (Store::tx); there is
        // no externally visible snapshot write-lock state, so this stays false.
        "locked": false,
        "victoriametrics": vm_probe(&m).await,
    })))
}

/// Lightweight VictoriaMetrics /health probe (2s budget). Any HTTP answer
/// counts as reachable; a failure degrades the field, never the endpoint.
async fn vm_probe(m: &Manager) -> Value {
    let Some(base) = m.config.victoriametrics.as_deref() else {
        return json!({"configured": false, "reachable": null, "latency_ms": null});
    };
    let started = Instant::now();
    let reached = m
        .client
        .get(format!("{}/health", base.trim_end_matches('/')))
        .timeout(Duration::from_secs(2))
        .send()
        .await;
    match reached {
        Ok(_) => json!({
            "configured": true,
            "reachable": true,
            "latency_ms": started.elapsed().as_millis() as u64,
        }),
        Err(_) => json!({"configured": true, "reachable": false, "latency_ms": null}),
    }
}

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------

/// Any logged-in principal (user or machine channel); no gray release.
async fn require_login(m: &Manager, headers: &HeaderMap) -> Result<Principal, AuthError> {
    m.auth
        .resolve(headers)
        .await
        .ok_or_else(|| AuthError::unauthenticated("authentication required"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn worker(
        id: &str,
        backend: &str,
        capacity: i64,
        ready: bool,
        drained: bool,
        online: bool,
        environment: Value,
    ) -> ObservedWorker {
        let reg: WorkerRegistration = serde_json::from_value(json!({
            "worker_id": id,
            "board_id": "board",
            "instance_id": "i",
            "backend": backend,
            "kinds": ["func", "performance"],
            "delivery": "pull",
            "url": "http://127.0.0.1:1",
            "capacity": capacity,
            "direct_active": 0,
            "ready": ready,
            "environment": environment,
            "protocol_version": "v0.1.0-alpha.0"
        }))
        .unwrap();
        ObservedWorker {
            worker: reg,
            last_seen: 999_997.,
            online,
            drained,
            pending_ack: 0,
            acknowledged: 0,
            uncertain: 0,
        }
    }

    /// One `runtimes[]` declaration on the target runtime-id axis.
    fn runtime_decl(id: &str, ready: bool, dtypes: &[&str]) -> Value {
        json!({
            "id": id,
            "version": "0.3.0",
            "source_kinds": ["python", "triton"],
            "entry": {"symbol": "candidate", "abi": "triton"},
            "ops": ["add"],
            "dtypes": dtypes,
            "ready": ready,
        })
    }

    fn with_runtimes(mut w: ObservedWorker, declarations: Value) -> ObservedWorker {
        w.worker.runtimes = Some(serde_json::from_value(declarations).unwrap());
        w
    }

    #[test]
    fn facilities_counts_by_backend_and_excludes_drained_and_revoked() {
        let now = 1_000_000.;
        let mut a = worker(
            "w-a",
            "k3",
            2,
            true,
            false,
            true,
            json!({"ops":["add"],"dtypes":["float32"]}),
        );
        let mut b = worker(
            "w-b",
            "k3",
            1,
            true,
            true,
            true,
            json!({"ops":["add"],"dtypes":["float32"]}),
        );
        // One live acknowledged lease each; the expired unacked lease on w-a is
        // "uncertain" and never counts as occupied (Console::workers semantics).
        a.acknowledged = 1;
        b.acknowledged = 1;
        let c = worker(
            "w-c",
            "k1",
            2,
            true,
            false,
            true,
            json!({"ops":["add"],"dtypes":["float32"]}),
        );
        let d = worker(
            "w-d",
            "k1",
            4,
            true,
            false,
            true,
            json!({"ops":["add"],"dtypes":["float32"]}),
        );
        let leases = vec![
            LeaseView {
                worker: "w-a".into(),
                acknowledged: true,
                deadline: now + 22.5,
            },
            LeaseView {
                worker: "w-a".into(),
                acknowledged: false,
                deadline: now - 5.,
            },
            LeaseView {
                worker: "w-b".into(),
                acknowledged: true,
                deadline: now + 40.,
            },
        ];
        let rows = facilities_rows(
            &[a, b, c, d],
            &leases,
            &BTreeSet::from(["w-d".to_string()]),
            now,
        );
        let rows = rows.as_array().unwrap();
        assert_eq!(rows.len(), 2, "one row per backend with registered workers");
        let k3 = rows.iter().find(|r| r["backend"] == "k3").unwrap();
        assert_eq!(k3["known"], true, "k3 is a known board card");
        assert_eq!(k3["label"], "k3", "known backends render verbatim");
        assert_eq!(k3["online"], 2);
        assert_eq!(k3["ready"], 1, "w-a ready, drained w-b is not");
        assert_eq!(k3["capacity"], 3);
        assert_eq!(k3["occupied"], 2, "w-a and w-b hold live leases");
        assert_eq!(
            k3["min_lease_seconds"], 23,
            "ceil(22.5), the dead lease is ignored"
        );
        assert_eq!(k3["last_seen"], auth::iso(999_997.));
        let k1 = rows.iter().find(|r| r["backend"] == "k1").unwrap();
        assert_eq!(k1["online"], 1, "revoked w-d does not count as online");
        assert_eq!(k1["capacity"], 2, "capacity sums online workers only");
        assert_eq!(k1["occupied"], 0);
        assert!(k1["min_lease_seconds"].is_null());
    }

    #[test]
    fn capabilities_reflect_declared_runtime_ids() {
        let k3 = with_runtimes(
            worker(
                "w-k3",
                "k3",
                1,
                true,
                false,
                true,
                json!({"ops":["add"],"dtypes":["float32"]}),
            ),
            json!([runtime_decl("triton", true, &["float32"])]),
        );
        let k1 = with_runtimes(
            worker(
                "w-k1",
                "k1",
                1,
                true,
                false,
                true,
                json!({"ops":["add"],"dtypes":["float32"]}),
            ),
            json!([runtime_decl("llvm", true, &["float32", "float16"])]),
        );
        // Pre-runtime data declares nothing: C4 removed the implementation map
        // and the console no longer guesses a runtime from the backend string.
        let legacy = worker(
            "w-legacy",
            "k1",
            1,
            true,
            false,
            true,
            json!({"ops":["add"],"dtypes":["float32"]}),
        );
        let view = capabilities_view(&[k3, k1, legacy], &BTreeSet::new(), true);
        assert_eq!(view["worker_auth"], "token");
        let items = view["items"].as_array().unwrap();
        assert_eq!(items.len(), 4, "2 runtime ids x 2 backends");
        let find = |runtime: &str, backend: &str| {
            items
                .iter()
                .find(|i| i["runtime"] == runtime && i["backend"] == backend)
                .unwrap()
                .clone()
        };
        // Declared by id: triton only on k3, llvm only on k1.
        let t = find("triton", "k3");
        assert_eq!(t["available"], true);
        assert_eq!(t["dtypes"], json!(["float32"]));
        assert_eq!(t["kinds"], json!(["func", "performance"]));
        assert!(t["reason"].is_null());
        assert_eq!(find("llvm", "k3")["available"], false);
        let n = find("llvm", "k1");
        assert_eq!(n["available"], true);
        assert_eq!(n["dtypes"], json!(["float16", "float32"]));
        assert_eq!(find("triton", "k1")["reason"], "无在线 worker 声明该运行时");
        // Every cell keeps the verbatim wire values plus display markers.
        for item in items {
            assert_eq!(item["known"], true);
            assert_eq!(item["label"], item["backend"]);
            assert_eq!(item["runtime_known"], true);
            assert_eq!(item["runtime_label"], item["runtime"]);
        }
        assert_eq!(
            capabilities_view(&[], &BTreeSet::new(), false)["worker_auth"],
            "open"
        );
    }

    #[test]
    fn capabilities_show_the_worst_declared_toolchain_status() {
        // `toolchain.status` is display metadata (FINAL §2.4): the cell carries
        // the worst status among online declarations and never changes how many
        // dtypes/kinds the cell advertises.
        let mut stable = runtime_decl("triton", true, &["float32"]);
        stable["toolchain"] = json!({"status": "stable"});
        let mut dev = runtime_decl("triton", true, &["float16"]);
        dev["toolchain"] = json!({"status": "dev"});
        let down = with_runtimes(
            worker(
                "w-down",
                "k3",
                1,
                true,
                false,
                true,
                json!({"ops":["add"],"dtypes":["float32"]}),
            ),
            json!([stable, dev]),
        );
        let view = capabilities_view(&[down], &BTreeSet::new(), false);
        let cell = view["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["runtime"] == "triton" && item["backend"] == "k3")
            .unwrap();
        assert_eq!(cell["status"], "dev", "worst declared status wins");
        assert_eq!(
            cell["dtypes"],
            json!(["float16", "float32"]),
            "duplicate declarations still merge capability sets"
        );
        // A registration without toolchain.status stays null (legacy data).
        let plain = with_runtimes(
            worker(
                "w-plain",
                "k3",
                1,
                true,
                false,
                true,
                json!({"ops":["add"],"dtypes":["float32"]}),
            ),
            json!([runtime_decl("triton", true, &["float32"])]),
        );
        let view = capabilities_view(&[plain], &BTreeSet::new(), false);
        let cell = view["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["runtime"] == "triton" && item["backend"] == "k3")
            .unwrap();
        assert!(cell["status"].is_null());
    }

    #[test]
    fn capabilities_append_unknown_runtime_ids_verbatim() {
        // A pre-C1 worker still reporting `spacemit-triton` must be rendered,
        // not aliased: its own column appears, the target `triton` column stays
        // dark, and the display carries an unknown marker without panicking
        // (PLAN §9.2 D4 / §9.1 方案 B).
        let old = with_runtimes(
            worker(
                "w-old",
                "k3",
                1,
                true,
                false,
                true,
                json!({"ops":["add"],"dtypes":["float32"]}),
            ),
            json!([runtime_decl("spacemit-triton", true, &["float16"])]),
        );
        let view = capabilities_view(&[old], &BTreeSet::new(), false);
        let items = view["items"].as_array().unwrap();
        assert_eq!(items.len(), 6, "2 backends x 3 runtime columns");
        let find = |runtime: &str, backend: &str| {
            items
                .iter()
                .find(|i| i["runtime"] == runtime && i["backend"] == backend)
                .unwrap()
                .clone()
        };
        let cell = find("spacemit-triton", "k3");
        assert_eq!(cell["available"], true);
        assert_eq!(cell["runtime_known"], false);
        assert_eq!(cell["runtime_label"], "spacemit-triton（未知运行时）");
        assert_eq!(cell["dtypes"], json!(["float16"]));
        assert_eq!(
            find("triton", "k3")["available"],
            false,
            "no alias: the old id must not light the target column"
        );
        assert_eq!(find("spacemit-triton", "k1")["available"], false);
        assert_eq!(
            find("spacemit-triton", "k1")["reason"],
            "该后端暂无在线 worker"
        );
    }

    #[test]
    fn capabilities_report_backend_without_online_workers() {
        let offline = worker(
            "w-off",
            "k1",
            1,
            true,
            false,
            false,
            json!({"ops":["add"],"dtypes":["float32"]}),
        );
        let view = capabilities_view(&[offline], &BTreeSet::new(), false);
        let item = &view["items"][0];
        assert_eq!(item["runtime"], "llvm");
        assert_eq!(item["runtime_known"], true);
        assert_eq!(item["runtime_label"], "llvm");
        assert_eq!(item["backend"], "k1");
        assert_eq!(item["known"], true);
        assert_eq!(item["available"], false);
        assert_eq!(item["reason"], "该后端暂无在线 worker");
        assert_eq!(item["dtypes"], json!([]));
    }

    #[test]
    fn backend_columns_are_data_driven_and_unknown_values_are_marked() {
        // The known display seed still renders the familiar grid with no data.
        assert_eq!(
            backend_columns(std::iter::empty::<&str>()),
            vec!["k1".to_string(), "k3".to_string()]
        );
        // A backend that registered later is appended verbatim (deduped) with
        // no code change and no panic, instead of being filtered by a whitelist.
        assert_eq!(
            backend_columns(["k1", "zhihe-a210", "k3", "zhihe-a210"].into_iter()),
            vec!["k1".to_string(), "k3".to_string(), "zhihe-a210".to_string()]
        );
        // Display: raw value + marker for an unknown chip, clean for k1/k3.
        assert!(backend_known("k1") && backend_known("k3"));
        assert_eq!(backend_label("k3"), "k3");
        assert!(!backend_known("zhihe-a210"));
        assert_eq!(backend_label("zhihe-a210"), "zhihe-a210（未知芯片）");
        assert_eq!(backend_label("sophgo-sg2044"), "sophgo-sg2044（未知芯片）");
    }

    #[test]
    fn runtime_axis_is_exact_and_seeded_for_display() {
        // The target ids are known display columns; anything else is unknown
        // but still rendered verbatim — no alias table, no panic.
        assert!(runtime_known("llvm") && runtime_known("triton"));
        assert!(!runtime_known("spacemit-triton"));
        assert!(!runtime_known("native-c"));
        assert_eq!(runtime_label("triton"), "triton");
        assert_eq!(
            runtime_label("spacemit-triton"),
            "spacemit-triton（未知运行时）"
        );
        assert_eq!(runtime_label(""), "（未知运行时）", "empty ids never panic");
        // Columns: display seed first, then every declared id, deduped.
        assert_eq!(
            runtime_columns(std::iter::empty()),
            vec!["llvm".to_string(), "triton".to_string()]
        );
        assert_eq!(
            runtime_columns([
                "llvm".to_string(),
                "spacemit-triton".to_string(),
                "triton".to_string(),
                "spacemit-triton".to_string(),
            ]),
            vec![
                "llvm".to_string(),
                "triton".to_string(),
                "spacemit-triton".to_string()
            ]
        );
    }

    #[test]
    fn runtime_dtypes_come_only_from_declared_runtime_ids() {
        // Wire runtimes[]: matched by exact runtime id, with no canonical alias.
        let modern = with_runtimes(
            worker(
                "w-modern",
                "k3",
                1,
                true,
                false,
                true,
                json!({"ops":["add"],"dtypes":["float32"]}),
            ),
            json!([runtime_decl("triton", true, &["float16"])]),
        );
        assert_eq!(
            runtime_dtypes(&modern, "triton"),
            Some(vec!["float16".to_string()])
        );
        assert_eq!(runtime_dtypes(&modern, "spacemit-triton"), None);
        assert_eq!(runtime_dtypes(&modern, "llvm"), None);

        // The environment.runtimes mirror carries the same declarations when the
        // top-level field is absent (old manager shape the worker engine writes).
        let mut mirror = worker(
            "w-mirror",
            "k1",
            1,
            true,
            false,
            true,
            json!({"ops":["add"],"dtypes":["float32"]}),
        );
        mirror.worker.environment = serde_json::from_value(json!({
            "runtimes": [runtime_decl("llvm", true, &["float32"])]
        }))
        .unwrap();
        assert_eq!(
            runtime_dtypes(&mirror, "llvm"),
            Some(vec!["float32".to_string()])
        );
        assert_eq!(runtime_dtypes(&mirror, "triton"), None);

        // The deleted environment.implementations axis is never consulted.
        let deleted = worker(
            "w-deleted",
            "k1",
            1,
            true,
            false,
            true,
            json!({"implementations":{
                "native-c": {"ready": true, "dtypes": ["float32"]}
            }}),
        );
        assert_eq!(runtime_dtypes(&deleted, "llvm"), None);
        assert_eq!(runtime_dtypes(&deleted, "triton"), None);

        // A declaration that is not ready keeps its catalogue row but never
        // contributes capabilities.
        let down = with_runtimes(
            worker(
                "w-down",
                "k3",
                1,
                true,
                false,
                true,
                json!({"ops":["add"],"dtypes":["float32"]}),
            ),
            json!([runtime_decl("triton", false, &["float32"])]),
        );
        assert_eq!(runtime_dtypes(&down, "triton"), None);
    }

    #[test]
    fn recent_rows_render_the_runtime_id_or_a_dash() {
        let entry = |id: &str, runtime: Option<RuntimeStamp>| {
            let mut value = json!({
                "backend": "k3",
                "board_id": "board",
                "compilation_status": "passed",
                "dtype": "float32",
                "evaluation_status": "passed",
                "job_id": id,
                "kind": "correctness",
                "op": "add",
                "shape": [64, 64],
                "source_sha256": "a".repeat(64),
                "state": "done",
                "submitted_at": "2026-01-01T00:00:00Z",
                "worker_id": "w",
            });
            if let Some(runtime) = runtime {
                value["runtime"] = serde_json::to_value(runtime).unwrap();
            }
            serde_json::from_value::<ResultEntry>(value).unwrap()
        };
        let stamp = |id: &str| RuntimeStamp {
            id: id.into(),
            version: None,
        };
        let rows = recent_rows(&[
            entry("a", Some(stamp("triton"))),
            entry("b", None),
            entry("c", Some(stamp("llvm"))),
        ]);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["runtime"], "triton");
        assert_eq!(
            rows[1]["runtime"], "—",
            "pre-runtime records render an em dash, never panic"
        );
        assert_eq!(rows[2]["runtime"], "llvm");
        assert_eq!(rows[0]["job_id"], "a");
    }

    #[test]
    fn nav_catalog_is_wellformed() {
        assert_eq!(NAV.len(), 12);
        let mut keys = BTreeSet::new();
        for n in NAV {
            assert!(!n.key.is_empty() && !n.group.is_empty() && !n.label.is_empty());
            assert!(keys.insert(n.key), "duplicate nav key {}", n.key);
            if let Some(p) = n.permission {
                assert!(p.contains(':'), "permission bit expected, got {p}");
            }
        }
        let groups: BTreeSet<_> = NAV.iter().map(|n| n.group).collect();
        assert_eq!(groups, BTreeSet::from(["工作台", "控制台", "设施"]));
    }

    #[test]
    fn features_catalog_is_wellformed() {
        assert_eq!(FEATURES.len(), 12);
        let mut keys = BTreeSet::new();
        for f in FEATURES {
            assert!(keys.insert(f.key), "duplicate feature key {}", f.key);
            assert!(["ga", "beta", "planned", "off"].contains(&f.status));
            assert!(!f.note.is_empty());
            assert!(
                f.doc.is_empty() || (f.doc.starts_with('/') && !f.doc[1..].starts_with('/')),
                "doc must be a relative path or empty, got {}",
                f.doc
            );
        }
    }

    #[test]
    fn etag_is_stable_and_user_scoped() {
        let g = json!({"kpi": {"queued": 1}, "facilities": [], "recent": [], "capabilities": {}, "features": []});
        let a1 = etag_for("github:1", &g);
        assert_eq!(a1, etag_for("github:1", &g));
        assert_ne!(a1, etag_for("github:2", &g), "304 must be user-scoped");
        assert_ne!(a1, etag_for("github:1", &json!({"kpi": {"queued": 2}})));
        assert_eq!(a1.len(), 20, "W/\"\" + 16 hex chars");
        assert!(a1.starts_with("W/\"") && a1.ends_with('"'));
        assert!(a1[3..19].bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn bootstrap_body_has_exactly_the_contract_keys() {
        let p = Principal {
            sub: "github:1".into(),
            login: "alice".into(),
            name: Some("Alice".into()),
            email: None,
            avatar_url: None,
            provider: "static".into(),
            roles: vec![],
            permissions: vec![],
            roles_stale: false,
            is_admin: false,
            session_kind: "web".into(),
            session_expires_at: 0.,
            session_sha256: String::new(),
            first_seen: 0.,
            last_seen: 0.,
        };
        let global = json!({
            "kpi": {"queued": 0, "running": 0, "done_today": 0, "artifacts": 0},
            "facilities": [],
            "recent": [],
            "capabilities": {"worker_auth": "open", "items": []},
            "features": [],
        });
        let body = bootstrap_body(&p, &global);
        let mut keys: Vec<String> = body.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "capabilities",
                "facilities",
                "features",
                "generated_at",
                "kpi",
                "me",
                "nav",
                "recent",
            ]
        );
        assert_eq!(body["me"]["sub"], "github:1");
        assert_eq!(body["capabilities"]["worker_auth"], "open");
        assert_eq!(body["nav"].as_array().unwrap().len(), 12);
    }
}
