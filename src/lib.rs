//! Durable unified submission and scheduling. Push and pull call the same transaction.
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Extension, Path, Query, State},
    http::StatusCode,
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post},
};
use rvbench_protocol::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
pub mod auth;
pub mod feedback_api;
pub mod feedback_ingest;
pub mod feedback_store;
// Declared as console_api (file src/console.rs): a plain `pub mod console;`
// would shadow the glob-imported rvbench_protocol::console module that lib.rs
// and observability.rs reference as `console::…`.
#[path = "console.rs"]
pub mod console_api;
pub mod mcp;
pub mod observability;
pub mod runtimes;
pub mod workers;
use auth::Principal;
use rvbench_protocol::console::{Console, LeaseView};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: String,
    pub data_dir: PathBuf,
    #[serde(default)]
    pub victoriametrics: Option<String>,
    #[serde(default)]
    pub auth: Option<auth::AuthConfig>,
    #[serde(default)]
    pub worker_tokens: Vec<workers::BootstrapWorkerToken>,
}
#[derive(Default, Serialize, Deserialize)]
pub struct ManagerData {
    epoch: String,
    jobs: BTreeMap<String, JobRecord>,
    workers: BTreeMap<String, Node>,
    assignments: BTreeMap<String, Grant>,
    claims: BTreeMap<String, (String, Option<String>)>,
    #[serde(default)]
    claim_times: BTreeMap<String, f64>,
    events: BTreeMap<String, String>,
    /// job_id -> owner sub, written in the same transaction as the job (design §2).
    #[serde(default)]
    owners: BTreeMap<String, String>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Node {
    info: WorkerRegistration,
    last_seen: f64,
    drained: bool,
}
#[derive(Clone, Serialize, Deserialize)]
struct Grant {
    assignment: Assignment,
    acknowledged: bool,
    lease_until: f64,
}
pub struct Manager {
    pub console: Arc<Console>,
    pub console_cache: console_api::GlobalCache,
    pub collection: std::sync::RwLock<CollectionHealth>,
    pub query_limit: tokio::sync::Semaphore,
    pub config: Config,
    pub auth: Arc<auth::AuthState>,
    /// 四级反馈关系库（L1/L2/L3）。L4 trace 刻意不在这里。
    pub feedback: feedback_store::FeedbackStore,
    store: Store<ManagerData>,
    client: reqwest::Client,
    _lock: std::fs::File,
}
impl Manager {
    pub async fn open(config: Config) -> anyhow::Result<Arc<Self>> {
        std::fs::create_dir_all(&config.data_dir)?;
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(config.data_dir.join("manager.lock"))?;
        fs2::FileExt::try_lock_exclusive(&lock)?;
        let console = Console::new("manager", None);
        let project = console.clone();
        let store = Store::<ManagerData>::open(&config.data_dir.join("manager.sqlite"))?.with_observer(move |s| {
            let ws=s.workers.values().map(|n|serde_json::from_value(json!({"worker":n.info,"last_seen":n.last_seen,"online":true,"drained":n.drained,"pending_ack":0,"acknowledged":0,"uncertain":0})).unwrap()).collect();
            let leases=s.assignments.values().filter(|g|!terminal(&s.jobs[&g.assignment.job_id].state)).map(|g|LeaseView{worker:g.assignment.worker_id.clone(),acknowledged:g.acknowledged,deadline:if g.acknowledged{g.lease_until}else{g.assignment.expires_at}}).collect();
            project.update(s.jobs.values().map(|j|(j,"managed")).collect(),ws,leases,0,0.);
        })?;
        store
            .tx(|s| {
                if s.epoch.is_empty() {
                    s.epoch = id();
                }
                Ok(())
            })
            .await
            .map_err(|e| anyhow::anyhow!(e.1))?;
        for t in &config.worker_tokens {
            anyhow::ensure!(
                t.sha256.len() == 64
                    && t.sha256
                        .bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')),
                "worker_tokens[{}].sha256 must be 64 lowercase hex chars",
                t.id
            );
        }
        let bootstrap = config
            .worker_tokens
            .iter()
            .map(|t| workers::migrate::BootstrapToken {
                id: t.id.clone(),
                sha256: t.sha256.clone(),
            })
            .collect();
        // One AuthState either way: the worker channel is independent of
        // auth.mode (design §2), so the registry must load even when the user
        // system is off. Default config = mode off = login endpoints disabled.
        let auth = auth::AuthState::open(
            config.auth.clone().unwrap_or_default(),
            &config.data_dir,
            bootstrap,
        )
        .await?;
        let feedback =
            feedback_store::FeedbackStore::open(&config.data_dir.join("feedback.sqlite"))
                .map_err(|e| anyhow::anyhow!("cannot open feedback.sqlite: {e}"))?;
        // 缺表必须立刻炸：反馈端点在缺表时退化成 404，看起来像"这个作业没报告"，
        // 实际是库没建起来——这种错在半夜排查最费时间。
        feedback
            .self_check()
            .map_err(|e| anyhow::anyhow!("feedback.sqlite self-check failed: {e}"))?;
        Ok(Arc::new(Self {
            console,
            console_cache: console_api::GlobalCache::default(),
            collection: std::sync::RwLock::new(serde_json::from_value(json!({"status":"unavailable","errors":["Waiting for VictoriaMetrics health check"]})).unwrap()),
            query_limit: tokio::sync::Semaphore::new(4),
            config,
            auth,
            feedback,
            store,
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(3))
                .build()?,
            _lock: lock,
        }))
    }
    pub fn start(self: &Arc<Self>) {
        let health = self.clone();
        tokio::spawn(async move {
            loop {
                health.update_collection().await;
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });
        let auth = self.auth.clone();
        tokio::spawn(async move {
            loop {
                let now = seconds();
                let _ = auth
                    .db
                    .call(move |c| {
                        let _ = auth::store::cleanup_expired_states(c, now);
                        Ok(())
                    })
                    .await;
                tokio::time::sleep(Duration::from_secs(3600)).await;
            }
        });
        // Aggregated worker heartbeats: memory on every register, disk every 10s
        // (design §4.3), plus claim expiry/cleanup sweeps.
        let auth = self.auth.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(10)).await;
                let dirty: Vec<_> = {
                    let mut map = auth.heartbeats.lock().unwrap();
                    std::mem::take(&mut *map).into_iter().collect()
                };
                if !dirty.is_empty() {
                    let _ = auth
                        .db
                        .call(move |c| {
                            workers::store::flush_last_seen(c, &dirty)
                                .map_err(|e| auth::AuthError::internal(e.to_string()))
                        })
                        .await;
                }
                let now = seconds();
                let _ = auth
                    .db
                    .call(move |c| {
                        workers::store::expire_claims(c, now)
                            .and_then(|_| workers::store::cleanup_claims(c, now))
                            .map_err(|e| auth::AuthError::internal(e.to_string()))
                    })
                    .await;
            }
        });
        let manager = self.clone();
        tokio::spawn(async move {
            loop {
                if let Err(e) = manager.push_tick().await {
                    eprintln!("push: {}", e.1);
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        // 反馈补偿：worker 重启或终态事件丢包时，L2/L3 可能没拉到。
        // 每轮补拉一次；拉不到就下一轮再来，绝不影响任何作业状态。
        let manager = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(feedback_ingest::BACKFILL_INTERVAL).await;
                feedback_ingest::backfill_once(&manager).await;
            }
        });
        // L2/L3 的 TTL 裁剪：每小时一次。L1 永不裁剪（不可变存证）。
        let manager = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                if let Err(error) = manager.feedback.prune(&now()) {
                    eprintln!("feedback prune: {error}");
                }
            }
        });
    }
    async fn push_tick(&self) -> Result<(), ApiError> {
        let workers = self
            .store
            .tx(|s| {
                Ok(s.workers
                    .values()
                    .filter(|n| n.info.delivery == DeliveryMode::Push)
                    .map(|n| n.info.clone())
                    .collect::<Vec<_>>())
            })
            .await?;
        for w in workers {
            let wid = w.worker_id.clone();
            let instance = w.instance_id.clone();
            let ownership = self.auth.workers.ownership();
            let assignment = self
                .store
                .tx(move |s| {
                    let pending = s
                        .assignments
                        .values()
                        .find(|g| {
                            g.assignment.worker_id == wid
                                && g.assignment.instance_id == instance
                                && !g.acknowledged
                                && !terminal(&s.jobs[&g.assignment.job_id].state)
                                // An expired grant is undeliverable; re-allocate instead of
                                // retrying it forever.
                                && g.assignment.expires_at > seconds()
                        })
                        .map(|g| g.assignment.clone());
                    if pending.is_some() {
                        return Ok(pending);
                    }
                    allocate(s, &wid, &instance, &ownership)
                })
                .await?;
            if let Some(a) = assignment {
                // A lost response never frees ownership or creates a new attempt. Retry the
                // exact assignment. The worker's persistent attempt index deduplicates it.
                if a.expires_at >= seconds() {
                    let response = self
                        .client
                        .post(format!("{}/jobs", w.url.trim_end_matches('/')))
                        .json(&WorkerSubmission {
                            request: a.request.clone(),
                            assignment: Some(a),
                        })
                        .send()
                        .await;
                    match response {
                        Ok(resp) if !resp.status().is_success() => {
                            eprintln!(
                                "push {}: worker returned HTTP {}",
                                w.worker_id,
                                resp.status()
                            );
                        }
                        Ok(_) => {}
                        Err(e) => eprintln!("push {}: {e}", w.worker_id),
                    }
                }
            }
        }
        Ok(())
    }
    pub async fn submit(
        &self,
        request: JobRequest,
        sub: Option<String>,
    ) -> Result<JobRecord, ApiError> {
        validate_request(&request).map_err(ApiError::bad)?;
        self.store
            .tx(move |s| {
                if let Some(key) = &request.client_request_id
                    && let Some(old) = s
                        .jobs
                        .values()
                        .find(|j| j.request.client_request_id.as_ref() == Some(key))
                {
                    if digest(&old.request) != digest(&request) {
                        return Err(ApiError::conflict("client_request_id digest mismatch"));
                    }
                    return Ok(old.clone());
                }
                if s.jobs.values().filter(|j| !terminal(&j.state)).count() >= 1000 {
                    return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "queue full".into()));
                }
                let r = record(request);
                if let Some(sub) = &sub {
                    s.owners.insert(r.job_id.clone(), sub.clone());
                }
                s.jobs.insert(r.job_id.clone(), r.clone());
                Ok(r)
            })
            .await
    }

    /// 带权限判定的提交入口：普通多租户用户**不能**开 ROI 门控。
    ///
    /// ROI 门控会在 worker 上跑 perf 并落 L4 trace 包，成本高且会暴露进程级计数；
    /// 只有 admin 或作业跑在自己私有 worker 上的用户可以透传。
    /// 匿名（auth=off / warn）保持既有行为，否则本地联调与 `rvb run --roi-trace` 全废。
    pub async fn submit_guarded(
        &self,
        request: JobRequest,
        principal: Option<&Principal>,
    ) -> Result<JobRecord, ApiError> {
        if wants_roi_trace(&request)
            && let Some(p) = principal
            && !p.is_admin
            && self.auth.config.mode == auth::AuthMode::Enforce
            && !self.owns_private_worker(p).await
        {
            return Err(ApiError(
                StatusCode::FORBIDDEN,
                "roi_trace requires admin or a private worker you own; \
                 drop --roi-trace, or run on your own worker"
                    .into(),
            ));
        }
        let sub = principal.map(|p| p.sub.clone());
        self.submit(request, sub).await
    }

    /// 该用户是否拥有至少一台私有 worker（有私有 worker 就能开 ROI 门控）。
    async fn owns_private_worker(&self, principal: &Principal) -> bool {
        let sub = principal.sub.clone();
        self.auth
            .workers
            .ownership()
            .values()
            .any(|(owner, public)| !*public && *owner == sub)
    }
    /// 读一条作业记录（不含权限检查；调用方负责 `guard_owner`）。
    pub(crate) async fn record_for(&self, id: &str) -> Result<JobRecord, ApiError> {
        let key = id.to_string();
        self.store
            .tx(move |s| s.jobs.get(&key).cloned().ok_or_else(ApiError::missing))
            .await
    }

    /// `exact` 回放的环境可用性：集群里是否还有同 board_id 且声明了该 runtime 的在线 worker。
    ///
    /// 只做静态匹配（board + runtime id），不预判容量——容量由调度在提交时决定。
    pub(crate) async fn environment_available(
        &self,
        board_id: &str,
        runtime: Option<&str>,
    ) -> Result<bool, ApiError> {
        let board = board_id.to_string();
        let runtime =
            runtime.map(|reference| reference.split('@').next().unwrap_or(reference).to_string());
        self.store
            .tx(move |s| {
                let matched = s.workers.values().any(|node| {
                    if node.drained || node.info.board_id != board {
                        return false;
                    }
                    match &runtime {
                        Some(runtime) => node
                            .info
                            .runtimes
                            .as_ref()
                            .is_some_and(|runtimes| runtimes.iter().any(|r| r.id == *runtime)),
                        None => true,
                    }
                });
                Ok(matched)
            })
            .await
    }

    /// 提交一次回放请求（复用既有提交路径，保证幂等与租约语义不变）。
    ///
    /// 回放必须生成**新** job_id，所以显式清掉 client_request_id：
    /// 否则同一份请求摘要会被幂等索引命中、返回旧作业，回放就成了空操作。
    pub(crate) async fn submit_replay(
        &self,
        mut request: JobRequest,
        principal: Option<&Principal>,
    ) -> Result<JobRecord, ApiError> {
        request.client_request_id = None;
        self.submit_guarded(request, principal).await
    }
    pub async fn register(&self, info: WorkerRegistration) -> Result<Value, ApiError> {
        validate(
            "WorkerRegistration",
            &serde_json::to_value(&info).map_err(anyhow::Error::from)?,
        )
        .map_err(ApiError::bad)?;
        if info.delivery != DeliveryMode::Pull {
            let url = reqwest::Url::parse(&info.url).map_err(ApiError::bad)?;
            if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
                return Err(ApiError::bad("push URL must be http(s)"));
            }
        }
        self.store
            .tx(move |s| {
                let drained = s.workers.get(&info.worker_id).is_some_and(|n| n.drained);
                if let Some(old) = s.workers.get(&info.worker_id) {
                    if old.info.instance_id != info.instance_id && seconds() - old.last_seen < 30.0
                    {
                        return Err(ApiError::conflict(
                            "worker_id has a live different instance",
                        ));
                    }
                    if old.info.instance_id == info.instance_id
                        && (old.info.board_id != info.board_id
                            || old.info.backend != info.backend
                            || old.info.kinds != info.kinds
                            || old.info.delivery != info.delivery
                            || old.info.capacity != info.capacity
                            || old.info.url != info.url)
                    {
                        return Err(ApiError::conflict("instance capability identity changed"));
                    }
                }
                s.workers.insert(
                    info.worker_id.clone(),
                    Node {
                        info,
                        last_seen: seconds(),
                        drained,
                    },
                );
                Ok(json!({"registered":true,"manager_epoch":s.epoch,"heartbeat_s":2,"ttl_s":30}))
            })
            .await
    }
    pub async fn claim(&self, c: ClaimRequest) -> Result<Option<Assignment>, ApiError> {
        let deadline = Instant::now() + Duration::from_secs(c.wait_s as u64);
        let ownership = self.auth.workers.ownership();
        loop {
            let request = c.clone();
            let result = self
                .store
                .tx({
                    let ownership = ownership.clone();
                    move |s| {
                        s.claims.retain(|id, (_, grant)| {
                            grant.is_some()
                                || s.claim_times.get(id).is_some_and(|t| seconds() - t < 300.0)
                        });
                        s.claim_times.retain(|id, _| s.claims.contains_key(id));
                        let fingerprint = digest(&request);
                        if let Some((hash, grant)) = s.claims.get(&request.request_id) {
                            if *hash != fingerprint {
                                return Err(ApiError::conflict("claim request_id digest mismatch"));
                            }
                            return Ok(grant
                                .as_ref()
                                .map(|id| s.assignments[id].assignment.clone()));
                        }
                        let node = s
                            .workers
                            .get(&request.worker_id)
                            .ok_or_else(ApiError::missing)?;
                        if node.info.instance_id != request.instance_id {
                            return Err(ApiError::conflict("claim instance mismatch"));
                        }
                        if node.info.delivery == DeliveryMode::Push {
                            return Err(ApiError::conflict("worker is push-only"));
                        }
                        let a = allocate(s, &request.worker_id, &request.instance_id, &ownership)?;
                        // Empty receipts are recorded only once the long poll actually finishes.
                        if let Some(a) = &a {
                            s.claims.insert(
                                request.request_id,
                                (fingerprint, Some(a.assignment_id.clone())),
                            );
                        }
                        Ok(a)
                    }
                })
                .await?;
            if result.is_some() {
                return Ok(result);
            }
            if Instant::now() >= deadline {
                let key = c.request_id.clone();
                let hash = digest(&c);
                return self
                    .store
                    .tx(move |s| {
                        if let Some((old, a)) = s.claims.get(&key) {
                            if *old != hash {
                                return Err(ApiError::conflict("claim request_id digest mismatch"));
                            }
                            return Ok(a.as_ref().map(|id| s.assignments[id].assignment.clone()));
                        }
                        s.claim_times.insert(key.clone(), seconds());
                        s.claims.insert(key, (hash, None));
                        Ok(None)
                    })
                    .await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    pub async fn acknowledge(&self, key: String, ack: Ack, renew: bool) -> Result<Value, ApiError> {
        self.store
            .tx(move |s| {
                let grant = if renew {
                    s.assignments
                        .values_mut()
                        .find(|g| g.assignment.lease_id == key)
                } else {
                    s.assignments.get_mut(&key)
                }
                .ok_or_else(ApiError::missing)?;
                let a = &grant.assignment;
                if a.worker_id != ack.worker_id
                    || a.instance_id != ack.instance_id
                    || a.lease_id != ack.lease_id
                    || a.job_id != ack.worker_job_id
                {
                    return Err(ApiError::conflict("lease/job ownership mismatch"));
                }
                if renew && !grant.acknowledged {
                    return Err(ApiError::conflict("assignment not acknowledged"));
                }
                let r = s.jobs.get_mut(&a.job_id).ok_or_else(ApiError::missing)?;
                if r.assignment_id.as_deref() != Some(a.assignment_id.as_str()) {
                    return Err(ApiError::conflict("assignment superseded"));
                }
                grant.acknowledged = true;
                grant.lease_until = seconds() + 30.0;
                if !terminal(&r.state) {
                    r.state = JobState::Running;
                    if r.started_at.is_none() {
                        r.started_at = Some(now());
                    }
                }
                Ok(json!({"accepted":true,"lease_until":grant.lease_until}))
            })
            .await
    }
    pub async fn receive(&self, key: String, e: JobEvent) -> Result<Value, ApiError> {
        self.store
            .tx(move |s| {
                // grant 被回收（租约过期 / 已重派）后，worker 的终态事件仍必须被接受：
                // 作业真的跑完了，Manager 却因为找不到 grant 而把它永远留在 queued，
                // 于是又派新 attempt，worker 侧撞 job_id collision——整个链路死锁。
                // 判据只看事件自身的一致性 + 该作业当前仍未终态，不依赖 grant 还在。
                let recycled = !s.assignments.contains_key(&key);
                let a = if recycled {
                    e.assignment.clone()
                } else {
                    s.assignments[&key].assignment.clone()
                };
                let r = &e.record;
                if digest(&a) != digest(&e.assignment)
                    || key != e.assignment.assignment_id
                    || r.job_id != a.job_id
                    || r.worker_id != a.worker_id
                    || r.instance_id != a.instance_id
                    || r.attempt_id.as_ref() != Some(&a.attempt_id)
                    || r.assignment_id.as_ref() != Some(&a.assignment_id)
                    || r.lease_id.as_ref() != Some(&a.lease_id)
                    || digest(&r.request) != a.request_sha256
                {
                    return Err(ApiError::conflict("event ownership/digest mismatch"));
                }
                if recycled {
                    // grant 不在时不能只信事件自述：必须确认这个 worker_id/instance_id
                    // 确实是当前注册在线的那台，否则任何人都能伪造终态。
                    let known = s.workers.get(&a.worker_id).is_some_and(|node| {
                        node.info.instance_id == a.instance_id && node.info.board_id == r.board_id
                    });
                    if !known {
                        return Err(ApiError::conflict(
                            "recycled grant event from an unknown worker instance",
                        ));
                    }
                    let existing = s.jobs.get(&a.job_id).ok_or_else(ApiError::missing)?;
                    if terminal(&existing.state) {
                        // 作业已有终态：重复上报，幂等接受即可，不要回退状态。
                        let hash = digest(&e);
                        s.events.insert(e.event_id, hash);
                        return Ok(json!({"accepted":true,"duplicate":true}));
                    }
                    if existing
                        .attempt_id
                        .as_ref()
                        .is_some_and(|cur| cur != &a.attempt_id)
                    {
                        return Err(ApiError::conflict(
                            "recycled grant superseded by a newer attempt",
                        ));
                    }
                }
                let existing_job = s.jobs.get(&a.job_id).ok_or_else(ApiError::missing)?;
                if r.board_id != existing_job.board_id
                    || !terminal(&r.state)
                    || e.event_seq != 1
                    || e.event_id != format!("{}:terminal", a.attempt_id)
                {
                    return Err(ApiError::conflict("invalid terminal event"));
                }
                if r.state == JobState::Done
                    && (!r.compilation.as_ref().is_some_and(|p| {
                        p.status == PhaseStatus::Passed && !p.artifacts.is_empty()
                    }) || (r.request.kind != JobKind::Func
                        && !r.evaluation.as_ref().is_some_and(|p| {
                            p.status == PhaseStatus::Passed && !p.artifacts.is_empty()
                        })))
                {
                    return Err(ApiError::bad(
                        "done requires compiler and evaluator evidence",
                    ));
                }
                let hash = digest(&e);
                if let Some(old) = s.events.get(&e.event_id) {
                    if old != &hash {
                        return Err(ApiError::conflict("event replay changed content"));
                    }
                    return Ok(json!({"accepted":true,"duplicate":true}));
                }
                let mut completed = e.record;
                completed.submitted_at = s.jobs[&a.job_id].submitted_at.clone();
                s.jobs.insert(a.job_id.clone(), completed.clone());
                s.events.insert(e.event_id, hash);
                // 反馈采集在事务**外**做：它是旁路，不能让一次网络往返把终态事件卡住，
                // 更不能让采集失败把已经完成的作业回滚掉。
                Ok(json!({"accepted":true,"duplicate":false,"record":completed}))
            })
            .await
    }

    /// 终态事件已落库后，把这次 attempt 的 L1/L2/L3 投影进 `feedback.sqlite`。
    ///
    /// 由 `events` handler 在 `receive` 成功后调用；失败只留 stderr。
    pub(crate) async fn ingest_terminal(self: &Arc<Self>, record: &JobRecord) {
        if !terminal(&record.state) {
            return;
        }
        let seq = feedback_ingest::next_attempt_seq(self, &record.job_id);
        feedback_ingest::collect(self, record, seq).await;
    }
}
/// Scheduling decision is `worker_supports_request`. Contract 1.5.0 removed its legacy
/// fallback: a worker that does not declare `runtimes[]` is never scheduled (it must be
/// upgraded), and a request must name its runtime. A rejection only adds a debug line so
/// an empty queue is explainable.
fn supports(worker: &WorkerRegistration, request: &JobRequest) -> bool {
    let accepted = worker_supports_request(worker, request);
    #[cfg(debug_assertions)]
    if !accepted && let Err(reason) = admit(worker, request) {
        reject_log(worker, request, reason);
    }
    accepted
}
#[cfg(debug_assertions)]
fn reject_log(worker: &WorkerRegistration, request: &JobRequest, reason: RejectReason) {
    eprintln!(
        "allocate: worker {} rejected {} on {}: {}",
        worker.worker_id, request.op, request.backend, reason
    );
}
/// `exact` 回放钉住的 board_id（写在 `attributes.board_id`）。
///
/// 只在 `exact` 回放时写入；普通提交没有这个键，调度不受影响。
fn pinned_board(request: &JobRequest) -> Option<&str> {
    request
        .attributes
        .as_ref()
        .and_then(|attributes| attributes.additional_properties.get("board_id"))
        .and_then(Value::as_str)
}

/// 请求是否显式要求 ROI 门控（worker 侧 AND 门控的另一半）。
fn wants_roi_trace(request: &JobRequest) -> bool {
    request
        .attributes
        .as_ref()
        .and_then(|attributes| attributes.additional_properties.get("roi_trace"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}
fn allocate(
    s: &mut ManagerData,
    worker: &str,
    instance: &str,
    ownership: &BTreeMap<String, (String, bool)>,
) -> Result<Option<Assignment>, ApiError> {
    let node = s.workers.get(worker).ok_or_else(ApiError::missing)?;
    if node.info.instance_id != instance {
        return Err(ApiError::conflict("instance mismatch"));
    }
    if node.drained || !node.info.ready || seconds() - node.last_seen > 30.0 {
        return Ok(None);
    }
    // A grant holds a slot only while its deadline is live. An un-acknowledged
    // grant expires out of delivery (push never reached the worker, or the worker
    // never took it), and an acknowledged grant expires once the worker stops
    // renewing. Counting dead grants pinned capacity=1 workers forever — even
    // across a restart with a fresh instance_id — so the slot never came back.
    let now = seconds();
    // Recycle dead grants first: the job goes back to Queued so it can be leased
    // again, and the dead grant stops counting as held work.
    let stale: Vec<(String, String)> = s
        .assignments
        .iter()
        .filter(|(_, g)| {
            !terminal(&s.jobs[&g.assignment.job_id].state)
                && if g.acknowledged {
                    g.lease_until
                } else {
                    g.assignment.expires_at
                } <= now
        })
        .map(|(id, g)| (id.clone(), g.assignment.job_id.clone()))
        .collect();
    for (assignment_id, job_id) in stale {
        let Some(job) = s.jobs.get_mut(&job_id) else {
            continue;
        };
        if job.assignment_id.as_deref() != Some(assignment_id.as_str()) {
            continue;
        }
        job.state = JobState::Queued;
        job.assignment_id = None;
        job.attempt_id = None;
        job.lease_id = None;
    }
    let live: BTreeSet<String> = s
        .assignments
        .iter()
        .filter(|(_, g)| {
            !terminal(&s.jobs[&g.assignment.job_id].state)
                && if g.acknowledged {
                    g.lease_until > now
                } else {
                    g.assignment.expires_at > now
                }
        })
        .map(|(id, _)| id.clone())
        .collect();
    let held = s
        .assignments
        .values()
        .filter(|g| g.assignment.worker_id == worker && live.contains(&g.assignment.assignment_id))
        .count() as i64;
    if held + node.info.direct_active >= node.info.capacity {
        return Ok(None);
    }
    // Private workers only serve their owner's jobs; ownerless (pre-upgrade)
    // jobs only go to public workers (design §2 safe default).
    let (worker_owner, worker_public) = ownership
        .get(worker)
        .map(|(owner, public)| (Some(owner.clone()), *public))
        .unwrap_or((None, true));
    let next = s
        .jobs
        .values()
        .filter(|j| {
            j.state == JobState::Queued
                && j.assignment_id.as_ref().is_none_or(|id| !live.contains(id))
                && supports(&node.info, &j.request)
                // `exact` 回放把原 board_id 钉在 attributes 里（契约里 attributes 是
                // opaque metadata，不参与准入）；调度侧必须真的认它，否则"环境没漂移"
                // 的回放会被派到另一块板子上，那就不叫 exact 了。
                && pinned_board(&j.request).is_none_or(|board| board == node.info.board_id)
                && match (worker_public, s.owners.get(&j.job_id)) {
                    (true, _) => true,
                    (false, Some(owner)) => Some(owner) == worker_owner.as_ref(),
                    (false, None) => false,
                }
        })
        .min_by_key(|j| j.submitted_at.clone())
        .map(|j| j.job_id.clone());
    let Some(job_id) = next else { return Ok(None) };
    let r = s.jobs.get_mut(&job_id).unwrap();
    let a = Assignment {
        assignment_id: id(),
        attempt_id: id(),
        lease_id: id(),
        job_id: job_id.clone(),
        worker_id: worker.into(),
        instance_id: instance.into(),
        manager_epoch: s.epoch.clone(),
        request_sha256: digest(&r.request),
        expires_at: seconds() + 30.0,
        request: r.request.clone(),
    };
    r.assignment_id = Some(a.assignment_id.clone());
    r.attempt_id = Some(a.attempt_id.clone());
    r.lease_id = Some(a.lease_id.clone());
    r.worker_id = worker.into();
    r.instance_id = instance.into();
    r.board_id = node.info.board_id.clone();
    s.assignments.insert(
        a.assignment_id.clone(),
        Grant {
            assignment: a.clone(),
            acknowledged: false,
            lease_until: 0.0,
        },
    );
    Ok(Some(a))
}
pub fn router(manager: Arc<Manager>) -> Router {
    let metrics = manager.console.clone();
    // Per-route permission binding (design D8): every business route carries an
    // explicit require(); resource-level ownership is checked inside handlers.
    macro_rules! require {
        ($p:expr) => {{
            let m = manager.clone();
            axum::middleware::from_fn(
                move |req: axum::extract::Request, next: axum::middleware::Next| {
                    let m = m.clone();
                    async move { auth::guard(&m, req, next, $p).await }
                },
            )
        }};
    }
    let require_user = {
        let m = manager.clone();
        axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let m = m.clone();
                async move { auth::guard_user(&m, req, next).await }
            },
        )
    };
    let jobs_write = post(submit).route_layer(require!(auth::Permission::JobSubmit));
    let jobs_read = get(list).route_layer(require!(auth::Permission::JobReadSelf));
    let job_read = get(job).route_layer(require!(auth::Permission::JobReadSelf));
    let job_hw =
        get(observability::hw_metrics).route_layer(require!(auth::Permission::JobReadSelf));
    let job_cancel = delete(cancel).route_layer(require!(auth::Permission::JobCancelSelf));
    // 四级反馈的读端点同样要过权限门：没有 `auth::guard` 就没有 `Extension<Principal>`，
    // `guard_owner` 见到 None 直接放行——等于在 Enforce 模式下把鉴权整个绕过去。
    let feedback_read =
        get(feedback_api::job_result).route_layer(require!(auth::Permission::JobReadSelf));
    let feedback_attempts =
        get(feedback_api::job_attempts).route_layer(require!(auth::Permission::JobReadSelf));
    let feedback_report =
        get(feedback_api::job_report).route_layer(require!(auth::Permission::JobReadSelf));
    let feedback_logs =
        get(feedback_api::job_logs).route_layer(require!(auth::Permission::JobReadSelf));
    // 回放会**新建作业**，因此要 JobSubmit 而不是 JobReadSelf。
    let feedback_replay =
        post(feedback_api::job_replay).route_layer(require!(auth::Permission::JobSubmit));
    let feedback_compare =
        get(feedback_api::compare).route_layer(require!(auth::Permission::JobReadSelf));
    let cluster_register = post(register).route_layer(require!(auth::Permission::WorkerRegister));
    let cluster_claim = post(claim).route_layer(require!(auth::Permission::WorkerExecute));
    let cluster_ack = post(ack).route_layer(require!(auth::Permission::WorkerExecute));
    let cluster_events = post(events).route_layer(require!(auth::Permission::WorkerExecute));
    let cluster_renew = post(renew).route_layer(require!(auth::Permission::WorkerExecute));
    let workers_write = post(workers::routes::create).route_layer(require_user.clone());
    let workers_list = get(workers::routes::list).route_layer(require_user.clone());
    let worker_rotate = post(workers::routes::rotate).route_layer(require_user.clone());
    let worker_delete = delete(workers::routes::delete).route_layer(require_user.clone());
    let claims_list = get(workers::claim::list_claims).route_layer(require_user.clone());
    let claim_approve = post(workers::claim::approve).route_layer(require_user.clone());
    let claim_deny = post(workers::claim::deny).route_layer(require_user.clone());
    Router::new()
        .route("/jobs", jobs_write.merge(jobs_read))
        .route("/jobs/{id}", job_read.merge(job_cancel))
        .route("/jobs/{id}/hw-metrics", job_hw)
        // 四级反馈（M5-2）。刻意没有 /trace：L4 只留 worker 本地。
        .route("/jobs/{id}/result", feedback_read)
        .route("/jobs/{id}/attempts", feedback_attempts)
        .route("/jobs/{id}/report", feedback_report)
        .route("/jobs/{id}/logs", feedback_logs)
        .route("/jobs/{id}/replay", feedback_replay)
        .route("/compare", feedback_compare)
        .merge(auth::routes::router())
        .route("/workers", workers_write.merge(workers_list))
        .route("/workers/{id}/tokens", worker_rotate)
        .route(
            "/workers/{id}",
            get(workers::routes::get_one).delete(worker_delete),
        )
        .route("/cluster/workers/claim", post(workers::claim::begin))
        .route(
            "/cluster/workers/claim/{device_code}",
            get(workers::claim::poll),
        )
        .route("/claims", claims_list)
        .route("/claims/{code}/approve", claim_approve)
        .route("/claims/{code}/deny", claim_deny)
        .route("/claim", get(claim_page))
        .route("/metrics", get(observability::metrics))
        .route("/observability/summary", get(observability::summary))
        .route("/observability/targets", get(observability::targets))
        .route("/observability/range", get(observability::range))
        .route("/results", get(observability::results))
        .route("/leaderboard", get(observability::leaderboard))
        .route("/console/bootstrap", get(console_api::bootstrap))
        .route("/console/facilities", get(console_api::facilities))
        .route("/console/capabilities", get(console_api::capabilities))
        .route("/console/features", get(console_api::features))
        .route("/console/instance", get(console_api::instance))
        .route(
            "/healthz",
            get(|| async {
                Json(json!({
                    "ok": true,
                    "service": "rvbench-manager",
                    "protocol_version": rvbench_protocol::protocol_version()
                }))
            }),
        )
        .route("/cluster/workers", get(workers))
        .route("/mcp", post(mcp::handle).get(mcp::no_sse))
        .route("/runtimes", get(runtimes::list))
        .route("/runtimes/{id}", get(runtimes::get_one))
        .route("/cluster/workers/register", cluster_register)
        .route(
            "/cluster/workers/{id}/drain",
            post(drain).route_layer(require_user.clone()),
        )
        .route("/cluster/assignments/claim", cluster_claim)
        .route("/cluster/assignments/{id}/ack", cluster_ack)
        .route("/cluster/assignments/{id}/events", cluster_events)
        .route("/cluster/leases/{id}/renew", cluster_renew)
        .route(
            "/ui",
            get(|| async { Html(rvbench_worker_webui::CONSOLE_HTML) }),
        )
        .layer(DefaultBodyLimit::max(8 * 1024 * 1024))
        .layer(axum::middleware::from_fn_with_state(
            metrics,
            console::http_metrics,
        ))
        .with_state(manager)
}
async fn submit(
    State(m): State<Arc<Manager>>,
    principal: Option<Extension<Principal>>,
    RawJson(v): RawJson,
) -> Result<impl IntoResponse, ApiError> {
    let principal = principal.map(|Extension(p)| p);
    let r = m
        .submit_guarded(decode("JobRequest", v)?, principal.as_ref())
        .await?;
    if let Some(p) = &principal {
        auth::audit::record(
            &m.auth,
            Some(&p.sub),
            Some(&p.login),
            "job.submit",
            Some(&r.job_id),
            "ok",
            None,
        )
        .await;
    }
    Ok((StatusCode::ACCEPTED, Json(r)))
}
async fn claim_page() -> impl IntoResponse {
    Html(workers::CLAIM_HTML)
}
async fn register(
    State(m): State<Arc<Manager>>,
    principal: Option<Extension<Principal>>,
    RawJson(v): RawJson,
) -> Result<Json<Value>, ApiError> {
    let info: WorkerRegistration = decode("WorkerRegistration", v)?;
    if let Some(Extension(p)) = &principal
        && p.is_worker()
        && p.sub != format!("worker:{}", info.worker_id)
    {
        // A worker token registers exactly its own id (design §2).
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "worker_id does not match the token".into(),
        ));
    }
    if m.auth.workers.get(&info.worker_id).is_some() {
        let now = seconds();
        m.auth.workers.set_last_seen(&info.worker_id, now);
        m.auth
            .heartbeats
            .lock()
            .unwrap()
            .insert(info.worker_id.clone(), now);
    }
    Ok(Json(m.register(info).await?))
}
fn check_worker_identity(
    principal: &Option<Extension<Principal>>,
    worker_id: &str,
) -> Result<(), ApiError> {
    if let Some(Extension(p)) = principal
        && p.is_worker()
        && p.sub != format!("worker:{worker_id}")
    {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "worker_id does not match the token".into(),
        ));
    }
    Ok(())
}
async fn claim(
    State(m): State<Arc<Manager>>,
    principal: Option<Extension<Principal>>,
    RawJson(v): RawJson,
) -> Result<Response, ApiError> {
    let req: ClaimRequest = decode("ClaimRequest", v)?;
    check_worker_identity(&principal, &req.worker_id)?;
    match m.claim(req).await? {
        Some(a) => Ok(Json(a).into_response()),
        None => Ok(StatusCode::NO_CONTENT.into_response()),
    }
}
async fn ack(
    State(m): State<Arc<Manager>>,
    Path(id): Path<String>,
    principal: Option<Extension<Principal>>,
    RawJson(v): RawJson,
) -> Result<Json<Value>, ApiError> {
    let ack: Ack = decode("Ack", v)?;
    check_worker_identity(&principal, &ack.worker_id)?;
    Ok(Json(m.acknowledge(id, ack, false).await?))
}
async fn renew(
    State(m): State<Arc<Manager>>,
    Path(id): Path<String>,
    principal: Option<Extension<Principal>>,
    RawJson(v): RawJson,
) -> Result<Json<Value>, ApiError> {
    let ack: Ack = decode("Ack", v)?;
    check_worker_identity(&principal, &ack.worker_id)?;
    Ok(Json(m.acknowledge(id, ack, true).await?))
}
async fn events(
    State(m): State<Arc<Manager>>,
    Path(id): Path<String>,
    principal: Option<Extension<Principal>>,
    RawJson(v): RawJson,
) -> Result<Json<Value>, ApiError> {
    let event: JobEvent = decode("JobEvent", drop_invalid_hardware(v))?;
    check_worker_identity(&principal, &event.assignment.worker_id)?;
    check_worker_identity(&principal, &event.record.worker_id)?;
    let mut outcome = m.receive(id, event).await?;
    // 只有新落库的终态需要采集；重复事件（duplicate）不重复拉。
    // 采集要向 worker 发十几次 HTTP，**不能挡住事件回执**：worker 的 outbox
    // 靠 flush 成功才删，挡住就等于让 worker 反复重放终态事件。
    if outcome["duplicate"] == json!(false)
        && let Some(record) = outcome
            .get("record")
            .and_then(|value| serde_json::from_value::<JobRecord>(value.clone()).ok())
    {
        tokio::spawn(async move { m.ingest_terminal(&record).await });
    }
    // `record` 只在事务内用于采集，不进响应体：worker 的回执契约没有这个字段。
    if let Some(object) = outcome.as_object_mut() {
        object.remove("record");
    }
    Ok(Json(outcome))
}
/// A worker whose `hardware` block drifted must not wedge the job: the event is
/// the only way a terminal record ever lands, and a rejected event would be
/// retried forever. Drop the block to `null`, keep the rest of the evidence, and
/// leave a warning so field drift is visible instead of silent.
fn drop_invalid_hardware(mut event: Value) -> Value {
    for phase in ["compilation", "evaluation"] {
        let Some(hardware) = event["record"][phase].get("hardware").cloned() else {
            continue;
        };
        if hardware.is_null() {
            continue;
        }
        if let Err(error) = validate("HardwareMetrics", &hardware) {
            eprintln!(
                "warn: {} dropped an invalid hardware block for job {}: {error}",
                event["record"]["worker_id"].as_str().unwrap_or("?"),
                event["record"]["job_id"].as_str().unwrap_or("?"),
            );
            event["record"][phase]["hardware"] = Value::Null;
        }
    }
    event
}
pub(crate) async fn workers(
    State(m): State<Arc<Manager>>,
    principal: Option<Extension<Principal>>,
    Query(q): Query<Full>,
) -> Result<Json<Value>, ApiError> {
    // Anonymous sees public runtime state; a login adds own private workers; admin
    // can request the unredacted view (design §2).
    let viewer = principal.map(|Extension(p)| p);
    let is_admin = viewer.as_ref().is_some_and(|p| p.is_admin);
    let full = is_admin && q.full.unwrap_or(false);
    let viewer_sub = viewer.as_ref().map(|p| p.sub.clone());
    let registry = m.auth.workers.clone();
    Ok(Json(m.store.tx(move |s|Ok(json!(s.workers.values().filter(|n| {
        let record = registry.get(&n.info.worker_id);
        let public = record.as_ref().is_none_or(|r| r.is_public());
        let owner_sub = record.as_ref().map(|r| r.owner_sub.clone());
        public || is_admin || match (&viewer_sub, &owner_sub) {
            (Some(v), Some(o)) => v == o,
            (Some(v), None) => v == "org:rvbench",
            _ => false,
        }
    }).map(|n| {
    let grants:Vec<_>=s.assignments.values().filter(|g|g.assignment.worker_id==n.info.worker_id&&!terminal(&s.jobs[&g.assignment.job_id].state)).map(|g|json!({"assignment":g.assignment,"acknowledged":g.acknowledged,"lease_until":g.lease_until,"uncertain":if g.acknowledged {g.lease_until<seconds()} else {g.assignment.expires_at<seconds()}})).collect();
    let mut info=serde_json::to_value(&n.info).unwrap();
    if !full { info["url"]=json!(""); info["observability"]=Value::Null; }
    let owner=registry.get(&n.info.worker_id).map(|r|json!({"sub":r.owner_sub,"login":r.owner_login})).unwrap_or(json!({"sub":"org:rvbench","login":"rvbench"}));
    json!({"worker":info,"owner":owner,"last_seen":n.last_seen,"online":seconds()-n.last_seen<=30.0,"drained":n.drained,"assignments":grants})
}).collect::<Vec<_>>()))).await?))
}
#[derive(Deserialize, Default)]
pub(crate) struct Full {
    pub(crate) full: Option<bool>,
}
async fn drain(
    State(m): State<Arc<Manager>>,
    Path(id): Path<String>,
    principal: Option<Extension<Principal>>,
) -> Result<Json<Value>, ApiError> {
    // owner (worker:manage:self), admin (worker:manage:all), or the worker itself;
    // a foreign private worker drains into 404 (design §2). Public workers stay
    // manageable only by their org owner (admin) or the worker itself: being able
    // to submit to a shared worker does not grant the right to drain it.
    if let Some(Extension(p)) = &principal {
        let allowed = p.is_admin
            || p.sub == format!("worker:{id}")
            || m.auth
                .workers
                .get(&id)
                .is_some_and(|r| r.owner_sub == p.sub);
        if !allowed {
            return Err(ApiError::missing());
        }
    }
    Ok(Json(
        m.store
            .tx(move |s| {
                let n = s.workers.get_mut(&id).ok_or_else(ApiError::missing)?;
                n.drained = true;
                Ok(json!({"drained":true}))
            })
            .await?,
    ))
}
async fn list(
    State(m): State<Arc<Manager>>,
    principal: Option<Extension<Principal>>,
) -> Result<Json<Vec<JobRecord>>, ApiError> {
    // Logged-in users see only their own jobs; admin sees everything (design §2).
    // Anonymous (mode=off/warn) keeps the pre-auth behavior.
    let (sub, all) = match principal {
        Some(Extension(p)) => (Some(p.sub), p.is_admin),
        None => (None, true),
    };
    Ok(Json(
        m.store
            .tx(move |s| {
                let mut refs: Vec<&JobRecord> = s
                    .jobs
                    .values()
                    .filter(|j| {
                        all || s
                            .owners
                            .get(&j.job_id)
                            .is_some_and(|o| Some(o) == sub.as_ref())
                    })
                    .collect();
                refs.sort_by(|a, b| b.submitted_at.cmp(&a.submitted_at));
                refs.truncate(100);
                Ok(refs.into_iter().cloned().collect())
            })
            .await?,
    ))
}
#[derive(Deserialize, Default)]
pub(crate) struct Wait {
    pub(crate) wait: Option<u64>,
}
pub(crate) async fn job(
    State(m): State<Arc<Manager>>,
    Path(id): Path<String>,
    Query(q): Query<Wait>,
    principal: Option<Extension<Principal>>,
) -> Result<Json<JobRecord>, ApiError> {
    // Owner or admin; anyone else gets 404 so job ids cannot be enumerated (design §2).
    guard_owner(&m, &id, principal.as_ref()).await?;
    let until = Instant::now() + Duration::from_secs(q.wait.unwrap_or(0).min(25));
    loop {
        let id = id.clone();
        let r = m
            .store
            .tx(move |s| s.jobs.get(&id).cloned().ok_or_else(ApiError::missing))
            .await?;
        if terminal(&r.state) || Instant::now() >= until {
            return Ok(Json(r));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
/// Owner check shared by every per-job read. Unknown and foreign ids collapse to
/// 404 so a job id cannot be probed for existence.
pub(crate) async fn guard_owner(
    m: &Arc<Manager>,
    id: &str,
    principal: Option<&Extension<Principal>>,
) -> Result<(), ApiError> {
    let Some(Extension(p)) = principal else {
        return Ok(());
    };
    if p.is_admin || m.auth.config.mode != auth::AuthMode::Enforce {
        return Ok(());
    }
    let key = id.to_string();
    let owner = m.store.tx(move |s| Ok(s.owners.get(&key).cloned())).await?;
    if owner.as_deref() == Some(p.sub.as_str()) {
        Ok(())
    } else {
        Err(ApiError::missing())
    }
}

pub(crate) async fn cancel(
    State(m): State<Arc<Manager>>,
    Path(id): Path<String>,
    principal: Option<Extension<Principal>>,
) -> Result<Json<JobRecord>, ApiError> {
    guard_owner(&m, &id, principal.as_ref()).await?;
    let r = m
        .store
        .tx(move |s| {
            let r = s.jobs.get_mut(&id).ok_or_else(ApiError::missing)?;
            if r.state != JobState::Queued || r.assignment_id.is_some() {
                return Err(ApiError::conflict(
                    "only unassigned queued jobs can be canceled",
                ));
            }
            r.state = JobState::Canceled;
            r.finished_at = Some(now());
            Ok(r.clone())
        })
        .await?;
    if let Some(Extension(p)) = &principal {
        auth::audit::record(
            &m.auth,
            Some(&p.sub),
            Some(&p.login),
            "job.cancel",
            Some(&r.job_id),
            "ok",
            None,
        )
        .await;
    }
    Ok(Json(r))
}

#[cfg(test)]
mod tests {
    use super::*;
    /// 契约 1.5.0：可调度的 worker 必须声明 `runtimes[]`（没有隐式默认 runtime）。
    /// 这里声明与 `EXAMPLE_JOB`（backend k3 / runtime triton / op add / float32）匹配的一份。
    fn registration(
        worker_id: &str,
        instance: String,
        delivery: &str,
        url: &str,
    ) -> WorkerRegistration {
        serde_json::from_value(json!({
            "worker_id": worker_id,
            "board_id": "board",
            "instance_id": instance,
            "backend": "k3",
            "kinds": ["correctness"],
            "delivery": delivery,
            "url": url,
            "capacity": 1,
            "direct_active": 0,
            "ready": true,
            "environment": {"ops": ["add"], "dtypes": ["float32"]},
            "protocol_version": "v0.1.0-alpha.0",
            "runtimes": [{
                "id": "triton",
                "version": "0.3.0",
                "source_kinds": ["python", "triton"],
                "entry": {"symbol": "candidate", "abi": "python"},
                "ops": ["add"],
                "dtypes": ["float32"],
                "ready": true
            }]
        }))
        .unwrap()
    }
    fn claim_for(w: &WorkerRegistration) -> ClaimRequest {
        ClaimRequest {
            worker_id: w.worker_id.clone(),
            instance_id: w.instance_id.clone(),
            request_id: id(),
            wait_s: 0,
        }
    }
    #[tokio::test]
    async fn push_worker_retries_the_same_attempt_and_never_claims() {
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
        let delivered = Arc::new(std::sync::Mutex::new(Vec::<WorkerSubmission>::new()));
        let capture = delivered.clone();
        let app = Router::new().route(
            "/jobs",
            post(move |Json(s): Json<WorkerSubmission>| {
                let capture = capture.clone();
                async move {
                    capture.lock().unwrap().push(s);
                    StatusCode::ACCEPTED
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(axum::serve(listener, app).into_future());
        let worker = registration("push-1", id(), "push", &url);
        m.register(worker.clone()).await.unwrap();
        let request: JobRequest = serde_json::from_str(rvbench_protocol::EXAMPLE_JOB).unwrap();
        m.submit(request, None).await.unwrap();
        m.push_tick().await.unwrap();
        m.push_tick().await.unwrap();
        let seen = delivered.lock().unwrap().clone();
        assert_eq!(
            seen.len(),
            2,
            "an un-acked grant is re-delivered every tick"
        );
        let first = seen[0].assignment.as_ref().unwrap().attempt_id.clone();
        assert!(
            seen.iter()
                .all(|s| s.assignment.as_ref().unwrap().attempt_id == first),
            "a retry must reuse the attempt, not mint a new one"
        );
        // A push-only registration has no claim channel.
        assert!(
            m.claim(claim_for(&worker)).await.is_err(),
            "push-only workers are refused on the claim path"
        );
        server.abort();
    }
    #[tokio::test]
    async fn expired_lease_frees_the_slot_and_reissues_a_new_attempt() {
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
        let worker = registration("pull-1", id(), "pull", "http://127.0.0.1:1");
        m.register(worker.clone()).await.unwrap();
        let request: JobRequest = serde_json::from_str(rvbench_protocol::EXAMPLE_JOB).unwrap();
        m.submit(request, None).await.unwrap();
        let first = m
            .claim(claim_for(&worker))
            .await
            .unwrap()
            .expect("first grant");
        let ack = Ack {
            worker_id: worker.worker_id.clone(),
            instance_id: worker.instance_id.clone(),
            lease_id: first.lease_id.clone(),
            worker_job_id: first.job_id.clone(),
        };
        m.acknowledge(first.assignment_id.clone(), ack, false)
            .await
            .unwrap();
        assert!(
            m.claim(claim_for(&worker)).await.unwrap().is_none(),
            "a live lease keeps capacity=1 occupied"
        );
        let assignment_id = first.assignment_id.clone();
        m.store
            .tx(move |s| {
                s.assignments.get_mut(&assignment_id).unwrap().lease_until = seconds() - 60.0;
                Ok(())
            })
            .await
            .unwrap();
        let second = m
            .claim(claim_for(&worker))
            .await
            .unwrap()
            .expect("an expired lease must release the slot");
        assert_ne!(
            second.attempt_id, first.attempt_id,
            "re-leasing the job is a new attempt"
        );
        assert_eq!(second.job_id, first.job_id, "the same job is retried");
    }

    /// grant 被回收后，worker 的终态事件仍必须被接受。
    ///
    /// 真实故障：worker 跑完作业后上报终态，但 Manager 已因租约过期回收了 grant，
    /// `receive` 按 assignment_id 找不到 grant 就 404 —— 作业永远停在 queued，
    /// Manager 于是又派新 attempt，worker 侧撞 `job_id collision`，整条链路死锁。
    #[tokio::test]
    async fn a_terminal_event_survives_a_recycled_grant_but_forged_ones_do_not() {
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
        let worker = registration("pull-1", id(), "pull", "http://127.0.0.1:1");
        m.register(worker.clone()).await.unwrap();
        let request: JobRequest = serde_json::from_str(rvbench_protocol::EXAMPLE_JOB).unwrap();
        m.submit(request.clone(), None).await.unwrap();
        let assignment = m
            .claim(claim_for(&worker))
            .await
            .unwrap()
            .expect("first grant");

        // worker 跑完：构造一条合法的终态事件。
        let mut done = record(request.clone());
        done.job_id = assignment.job_id.clone();
        done.worker_id = assignment.worker_id.clone();
        done.instance_id = assignment.instance_id.clone();
        done.board_id = worker.board_id.clone();
        done.attempt_id = Some(assignment.attempt_id.clone());
        done.assignment_id = Some(assignment.assignment_id.clone());
        done.lease_id = Some(assignment.lease_id.clone());
        done.state = JobState::Done;
        done.finished_at = Some(now());
        done.compilation = Some(PhaseResult {
            status: PhaseStatus::Passed,
            details: Default::default(),
            artifacts: vec![
                serde_json::from_value(json!({"name": "candidate", "path": "candidate", "sha256": "a".repeat(64), "size_bytes": 1}))
                    .unwrap(),
            ],
            hardware: None,
        });
        done.evaluation = Some(PhaseResult {
            status: PhaseStatus::Passed,
            details: serde_json::from_value(json!({"correct": true})).unwrap(),
            artifacts: vec![
                serde_json::from_value(json!({"name": "result", "path": "result.json", "sha256": "b".repeat(64), "size_bytes": 1}))
                    .unwrap(),
            ],
            hardware: None,
        });
        let event = JobEvent {
            assignment: assignment.clone(),
            event_id: format!("{}:terminal", assignment.attempt_id),
            event_seq: 1,
            record: done.clone(),
        };

        // 回收 grant：Manager 侧把 assignment 删掉，模拟租约过期被清理。
        let key = assignment.assignment_id.clone();
        m.store
            .tx(move |s| {
                s.assignments.remove(&key);
                Ok(())
            })
            .await
            .unwrap();

        // 回收后仍必须接受，否则作业永远停在 queued。
        let outcome = m
            .receive(assignment.assignment_id.clone(), event.clone())
            .await
            .expect("a terminal event must survive a recycled grant");
        assert_eq!(outcome["accepted"], json!(true));
        let stored = m.record_for(&assignment.job_id).await.unwrap();
        assert_eq!(
            stored.state,
            JobState::Done,
            "作业必须落到终态，而不是永远 queued"
        );

        // 同一事件重放：幂等接受，不回退。
        let replay = m
            .receive(assignment.assignment_id.clone(), event)
            .await
            .expect("replay must be idempotent");
        assert_eq!(replay["duplicate"], json!(true));

        // 伪造：未注册的 worker_id 必须被拒。
        let mut forged = record(request);
        forged.job_id = assignment.job_id.clone();
        forged.worker_id = "not-registered".into();
        forged.instance_id = assignment.instance_id.clone();
        forged.board_id = worker.board_id.clone();
        forged.attempt_id = Some(assignment.attempt_id.clone());
        forged.assignment_id = Some(assignment.assignment_id.clone());
        forged.lease_id = Some(assignment.lease_id.clone());
        forged.state = JobState::Done;
        forged.finished_at = Some(now());
        forged.compilation = done.compilation.clone();
        forged.evaluation = done.evaluation.clone();
        let forged_event = JobEvent {
            assignment: assignment.clone(),
            event_id: format!("{}:terminal", assignment.attempt_id),
            event_seq: 1,
            record: forged,
        };
        let error = m
            .receive(assignment.assignment_id.clone(), forged_event)
            .await
            .expect_err("a forged worker must be refused");
        assert_eq!(error.0, StatusCode::CONFLICT);
    }

    /// 六条反馈端点在 `AuthMode::Enforce` 下必须拒绝匿名。
    ///
    /// 没有这条测试，`route_layer(require!(...))` 被漏掉时谁也不会发现：
    /// handler 里的 `guard_owner` 见到 `Extension<Principal>` 为 None 直接放行，
    /// 于是匿名可以读任何人的 L1/L2/L3。`AuthMode::Off` 下这些端点必须照常可用，
    /// 否则本地联调全废——所以两种模式都要钉。
    #[tokio::test]
    async fn feedback_routes_are_guarded_in_enforce_mode_and_open_when_auth_is_off() {
        async fn probe(mode: auth::AuthMode) -> Vec<(String, StatusCode)> {
            let temp = tempfile::tempdir().unwrap();
            let m = Manager::open(Config {
                victoriametrics: None,
                auth: Some(auth::AuthConfig {
                    mode,
                    // Enforce 模式启动时要求 public_base_url（OAuth 回调用）。
                    public_base_url: Some("http://127.0.0.1:1".into()),
                    ..Default::default()
                }),
                worker_tokens: Vec::new(),
                listen: "127.0.0.1:0".into(),
                data_dir: temp.path().into(),
            })
            .await
            .unwrap();
            let app = router(m);
            // 用真实 HTTP 打一次：router 挂在真实 listener 上，
            // 免得为了一次 oneshot 给 Cargo.toml 加一个 dev-dependency。
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(axum::serve(listener, app).into_future());
            let client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();
            let mut out = Vec::new();
            for (method, uri) in [
                ("GET", "/jobs/whatever/result".to_string()),
                ("GET", "/jobs/whatever/attempts".to_string()),
                ("GET", "/jobs/whatever/report".to_string()),
                ("GET", "/jobs/whatever/logs".to_string()),
                ("POST", "/jobs/whatever/replay".to_string()),
                ("GET", "/compare?base=a&target=b".to_string()),
            ] {
                let response = client
                    .request(
                        reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
                        format!("http://{addr}{uri}"),
                    )
                    .header("content-type", "application/json")
                    .body("{}")
                    .send()
                    .await
                    .unwrap();
                out.push((format!("{method} {uri}"), response.status()));
            }
            server.abort();
            out
        }

        // Enforce：全部 401。绝不能是 404（作业不存在）或 200。
        for (route, status) in probe(auth::AuthMode::Enforce).await {
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "{route} 在 Enforce 下必须拒绝匿名（拿到 {status}）"
            );
        }
        // Off：路由可达。作业不存在所以是 404，不是 401。
        for (route, status) in probe(auth::AuthMode::Off).await {
            assert_ne!(
                status,
                StatusCode::UNAUTHORIZED,
                "{route} 在 auth=off 下不能要求登录（拿到 {status}）"
            );
        }
    }

    /// ROI 门控的权限边界：普通多租户用户不能开，admin 与 auth=off 可以。
    ///
    /// ROI 门控会在 worker 上跑 perf 并落 L4 trace 包；让它对所有人开放，
    /// 等于给任意用户一个"在共享板上开 perf"的通道。
    #[tokio::test]
    async fn roi_trace_is_admin_or_private_worker_only_in_enforce_mode() {
        async fn submit_with(
            mode: auth::AuthMode,
            admin: bool,
            roi: bool,
        ) -> Result<(), StatusCode> {
            let temp = tempfile::tempdir().unwrap();
            let m = Manager::open(Config {
                victoriametrics: None,
                auth: Some(auth::AuthConfig {
                    mode,
                    public_base_url: Some("http://127.0.0.1:1".into()),
                    ..Default::default()
                }),
                worker_tokens: Vec::new(),
                listen: "127.0.0.1:0".into(),
                data_dir: temp.path().into(),
            })
            .await
            .unwrap();
            let mut request: JobRequest =
                serde_json::from_str(rvbench_protocol::EXAMPLE_JOB).unwrap();
            if roi {
                request.attributes =
                    Some(serde_json::from_value(json!({"roi_trace": true})).expect("attributes"));
            }
            let principal = Principal {
                sub: "user:someone".into(),
                login: "someone".into(),
                name: None,
                email: None,
                avatar_url: None,
                provider: "test".into(),
                roles: Vec::new(),
                permissions: Vec::new(),
                roles_stale: false,
                is_admin: admin,
                session_kind: "test".into(),
                session_expires_at: 0.0,
                session_sha256: String::new(),
                first_seen: 0.0,
                last_seen: 0.0,
            };
            m.submit_guarded(request, Some(&principal))
                .await
                .map(|_| ())
                .map_err(|e| e.0)
        }

        // Enforce + 普通用户 + roi_trace → 403
        assert_eq!(
            submit_with(auth::AuthMode::Enforce, false, true).await,
            Err(StatusCode::FORBIDDEN),
            "Enforce 下普通用户开 roi_trace 必须被拒"
        );
        // Enforce + 普通用户 + 不开 → 通过
        assert_eq!(
            submit_with(auth::AuthMode::Enforce, false, false).await,
            Ok(())
        );
        // Enforce + admin + roi_trace → 通过
        assert_eq!(
            submit_with(auth::AuthMode::Enforce, true, true).await,
            Ok(())
        );
        // Off + 普通用户 + roi_trace → 通过（本地联调不能被误伤）
        assert_eq!(
            submit_with(auth::AuthMode::Off, false, true).await,
            Ok(()),
            "auth=off 下不能拦 roi_trace，否则本地联调全废"
        );
    }
}
