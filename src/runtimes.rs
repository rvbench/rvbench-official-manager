//! Runtime directory (`GET /runtimes`, `GET /runtimes/{id}`).
//!
//! The catalog is a pure aggregate of what workers declared in `runtimes[]`.
//! Workers without that field keep their legacy implicit runtime and are
//! deliberately absent: the directory only lists stacks someone declared.
use super::*;

/// A runtime that could not be attributed to any declaration ends up here in
/// the result/leaderboard stamping rather than being silently dropped.
pub(crate) const UNATTRIBUTED: &str = "unattributed";

/// Runtime status axis (FINAL §2.1/§5.7): observed on evaluation results and
/// declared on registrations as `toolchain.status`. Only `stable` is ranked on
/// the formal leaderboard; `dev` / `not-ready` are display-only.
pub(crate) const STATUS_STABLE: &str = "stable";
pub(crate) const STATUS_DEV: &str = "dev";
pub(crate) const STATUS_NOT_READY: &str = "not-ready";
pub(crate) const STATUS_UNKNOWN: &str = "unknown";

/// The status axis. `Unknown` is the compatibility value for records that
/// predate the status field: they stay rankable (old data must not disappear
/// from the board) but are labelled `unknown` instead of being guessed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Status {
    Stable,
    Dev,
    NotReady,
    Unknown,
}
impl Status {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Stable => STATUS_STABLE,
            Self::Dev => STATUS_DEV,
            Self::NotReady => STATUS_NOT_READY,
            Self::Unknown => STATUS_UNKNOWN,
        }
    }
    /// Wire values are lower-case kebab-case; `not_ready` is accepted as input
    /// because early probe data used it. Unknown spellings stay unknown.
    pub(crate) fn parse(value: &str) -> Self {
        match value {
            STATUS_STABLE => Self::Stable,
            STATUS_DEV => Self::Dev,
            "not_ready" | STATUS_NOT_READY => Self::NotReady,
            _ => Self::Unknown,
        }
    }
    /// Formal boards rank stable results plus legacy (`unknown`) records so an
    /// upgrade never hides history. dev/not-ready are always excluded.
    pub(crate) fn is_formal(self) -> bool {
        matches!(self, Self::Stable | Self::Unknown)
    }
}
/// A qemu backend is always a dev stack (FINAL §5.3: qemu 只能 dev), whatever
/// the result claims. Matched by substring because provider backend strings are
/// open (`qemu`, `generic-qemu`, `spacemit-qemu`, …).
pub(crate) fn is_qemu_backend(backend: &str) -> bool {
    backend.to_ascii_lowercase().contains("qemu")
}
/// Status of one stored result: the evaluation's own `status` field is
/// authoritative (FINAL §5.7; worker validates it). An old record without the
/// field stays `unknown` rather than being guessed from the registration.
pub(crate) fn job_status(job: &JobRecord) -> Status {
    let reported = job
        .evaluation
        .as_ref()
        .and_then(|phase| phase.details.additional_properties.get("status"))
        .and_then(Value::as_str)
        .map(Status::parse)
        .unwrap_or(Status::Unknown);
    if is_qemu_backend(&job.request.backend) {
        Status::Dev
    } else {
        reported
    }
}
/// Status declared by one runtime declaration (`toolchain.status`, INTERFACES
/// §5). `None` means the declaration did not report the axis at all.
pub(crate) fn declaration_status(decl: &RuntimeDecl) -> Option<Status> {
    decl.toolchain
        .as_ref()?
        .additional_properties
        .get("status")
        .map(|value| Status::parse(value))
}
/// Worst status across declarations. The axis only degrades
/// (stable -> dev -> not-ready), so an aggregate must not upgrade anything.
pub(crate) fn aggregate_status<'a>(
    declarations: impl Iterator<Item = &'a RuntimeDecl>,
) -> Option<Status> {
    let statuses: Vec<Status> = declarations.filter_map(declaration_status).collect();
    if statuses.is_empty() {
        return None;
    }
    if statuses.contains(&Status::NotReady) {
        Some(Status::NotReady)
    } else if statuses.contains(&Status::Dev) {
        Some(Status::Dev)
    } else if statuses.contains(&Status::Stable) {
        Some(Status::Stable)
    } else {
        Some(Status::Unknown)
    }
}
/// The `(id, version)` pair committed with one result. `version` is the
/// observed runtime implementation version (`program.json.runtime.version` as
/// echoed by `evaluation.json.runtime_version`); `None` means no observed
/// version was recorded and the row must be bucketed as `unattributed`.
pub(crate) struct Stamp {
    pub id: String,
    pub version: Option<String>,
}
fn non_empty(value: &Value) -> Option<&str> {
    value.as_str().filter(|value| !value.is_empty())
}
fn observed_version(details: &BTreeMap<String, Value>) -> Option<String> {
    details
        .get("runtime_version")
        .and_then(non_empty)
        .map(str::to_string)
}
/// Result fingerprint first (`evaluation.details.runtime`, an object or an
/// `id@version` string), then the evaluation's sibling `runtime_version` field
/// (FINAL §5.7), then the request's runtime ref. A version derived from the
/// request is never claimed as observed, so it stays `null`.
pub(crate) fn stamp(job: &JobRecord) -> Stamp {
    if let Some(observed) = observed_stamp(job) {
        return observed;
    }
    // Fallback: the request tells us the id but not an observed version.
    let reference = runtime_ref(&job.request);
    let (id, _) = split_runtime_ref(&reference);
    Stamp {
        id: if id.is_empty() {
            UNATTRIBUTED.into()
        } else {
            id.into()
        },
        version: None,
    }
}
/// The runtime identity the evaluation observed, if the stored details carry
/// it. Accepts the manager-era object fingerprint and the wire `id[@version]`
/// string, with `runtime_version` as the sibling observed version.
fn observed_stamp(job: &JobRecord) -> Option<Stamp> {
    let details = &job.evaluation.as_ref()?.details.additional_properties;
    let value = details.get("runtime")?;
    if let Some(reference) = value.as_str() {
        let (id, pinned) = split_runtime_ref(reference);
        if !id.is_empty() {
            return Some(Stamp {
                id: id.into(),
                version: pinned
                    .map(str::to_string)
                    .or_else(|| observed_version(details)),
            });
        }
    }
    Some(Stamp {
        id: value.get("id").and_then(non_empty)?.into(),
        version: value
            .get("version")
            .and_then(non_empty)
            .map(str::to_string)
            .or_else(|| observed_version(details)),
    })
}
#[derive(Default)]
struct Aggregate {
    versions: BTreeSet<String>,
    /// `toolchain.status` values declared for this runtime id (normalized).
    statuses: BTreeSet<String>,
    /// Versions declared with `default: true` (per-worker default installation).
    defaults: BTreeSet<String>,
    source_kinds: BTreeSet<String>,
    ops: BTreeSet<String>,
    dtypes: BTreeSet<String>,
    kinds: BTreeSet<String>,
    workers: BTreeSet<String>,
    slots: i64,
    ready: bool,
    /// Ambiguous declarations recorded with a fixed, observable reason.
    declaration_issues: Vec<Value>,
}
/// One worker's duplicate declarations for a single runtime id.
///
/// The wire says a worker serves one implementation per runtime id (FINAL
/// §2.2: 同一 runtime id 两个实现必须启动失败), but a registration is only
/// reported to the manager and must never crash it. The fixed dedupe rule is
/// the same as the catalog merge: versions/capabilities are unioned, `ready` is
/// OR, slots count once per worker. Whatever remains ambiguous (several
/// versions, several `default=true`) is recorded here instead of silently
/// picking the first declaration.
fn declaration_issues(
    worker: &WorkerRegistration,
    runtimes: &[RuntimeDecl],
) -> BTreeMap<String, Vec<Value>> {
    let mut by_id = BTreeMap::<&str, Vec<&RuntimeDecl>>::new();
    for decl in runtimes {
        by_id.entry(decl.id.as_str()).or_default().push(decl);
    }
    let mut issues = BTreeMap::new();
    for (id, declarations) in by_id {
        if declarations.len() < 2 {
            continue;
        }
        let versions: BTreeSet<&str> = declarations.iter().map(|d| d.version.as_str()).collect();
        let default_versions: BTreeSet<&str> = declarations
            .iter()
            .filter(|d| d.default == Some(true))
            .map(|d| d.version.as_str())
            .collect();
        let defaults = declarations
            .iter()
            .filter(|d| d.default == Some(true))
            .count();
        let mut entries = vec![json!({
            "worker_id": worker.worker_id,
            "runtime_id": id,
            "kind": "duplicate-runtime-id",
            "count": declarations.len(),
            "versions": versions,
            "default_versions": default_versions,
            "reason": if versions.len() > 1 {
                format!(
                    "同一 worker 对 runtime id `{id}` 声明了 {} 个版本；目录按并集合并、槽位只计一次，版本歧义不静默选择",
                    versions.len()
                )
            } else {
                format!("同一 worker 对 runtime id `{id}` 重复声明同一版本；目录幂等合并、槽位只计一次")
            },
        })];
        if defaults > 1 {
            entries.push(json!({
                "worker_id": worker.worker_id,
                "runtime_id": id,
                "kind": "multiple-defaults",
                "count": defaults,
                "versions": versions,
                "default_versions": default_versions,
                "reason": format!("同一 runtime id 有 {defaults} 个 default=true 声明；不静默取第一个，全部 default 版本作为候选记录"),
            }));
        }
        issues.insert(id.to_string(), entries);
    }
    issues
}
/// Worst declared status across a set of strings (already normalized).
fn worst_status<'a>(statuses: impl Iterator<Item = &'a String>) -> Option<&'static str> {
    let statuses: Vec<Status> = statuses.map(|status| Status::parse(status)).collect();
    if statuses.is_empty() {
        return None;
    }
    if statuses.contains(&Status::NotReady) {
        Some(STATUS_NOT_READY)
    } else if statuses.contains(&Status::Dev) {
        Some(STATUS_DEV)
    } else if statuses.contains(&Status::Stable) {
        Some(STATUS_STABLE)
    } else {
        Some(STATUS_UNKNOWN)
    }
}
/// Declarations on the runtime-id axis (PLAN §9.2 C3/C4). The authoritative copy
/// is the wire `runtimes[]`; the worker engine also mirrors the same
/// declarations into `environment.runtimes` for managers that only read the
/// environment blob, so that mirror is accepted when the top-level field is
/// absent. Both are keyed by runtime id; the deleted
/// `environment.implementations` axis is never consulted.
pub(crate) fn declarations(worker: &WorkerRegistration) -> Vec<RuntimeDecl> {
    if let Some(runtimes) = worker.runtimes.as_ref().filter(|r| !r.is_empty()) {
        return runtimes.clone();
    }
    worker
        .environment
        .additional_properties
        .get("runtimes")
        .and_then(|mirror| serde_json::from_value::<Vec<RuntimeDecl>>(mirror.clone()).ok())
        .unwrap_or_default()
}

/// Merge every worker's declarations by runtime id: versions dedupe, capability
/// sets union, slots add up, `ready` is true when at least one worker says so.
///
/// Dedupe rule for one worker repeating a runtime id is fixed and idempotent:
/// set-union of versions/statuses/defaults/capabilities, `ready` OR, slots once
/// per (worker, id). Ambiguity is not resolved by "first declaration wins"; it
/// is recorded in the row's `declaration_issues` with a machine-readable kind.
pub(crate) fn catalog<'a>(workers: impl Iterator<Item = &'a WorkerRegistration>) -> Vec<Value> {
    let mut entries = BTreeMap::<String, Aggregate>::new();
    for worker in workers {
        let runtimes = declarations(worker);
        if runtimes.is_empty() {
            continue;
        }
        // `slots` is (worker, context, runtime); one worker lists a runtime at
        // most once here even if it declares several versions of it.
        let mut counted = BTreeSet::new();
        for decl in &runtimes {
            let entry = entries.entry(decl.id.clone()).or_default();
            entry.versions.insert(decl.version.clone());
            if let Some(status) = declaration_status(decl) {
                entry.statuses.insert(status.as_str().to_string());
            }
            if decl.default == Some(true) {
                entry.defaults.insert(decl.version.clone());
            }
            entry.source_kinds.extend(
                decl.source_kinds
                    .iter()
                    .map(|kind| kind.as_str().to_string()),
            );
            entry.ops.extend(decl.ops.iter().cloned());
            entry
                .dtypes
                .extend(decl.dtypes.iter().map(|dtype| dtype.as_str().to_string()));
            // A declaration without `kinds` serves whatever the worker serves.
            match &decl.kinds {
                Some(kinds) => entry
                    .kinds
                    .extend(kinds.iter().map(|kind| kind.as_str().to_string())),
                None => entry
                    .kinds
                    .extend(worker.kinds.iter().map(|kind| kind.as_str().to_string())),
            }
            entry.workers.insert(worker.worker_id.clone());
            entry.ready |= decl.ready;
            if counted.insert(decl.id.clone()) {
                entry.slots += worker
                    .slots
                    .as_ref()
                    .map(|slots| {
                        slots
                            .iter()
                            .filter(|slot| slot.runtime == decl.id)
                            .map(|slot| slot.capacity)
                            .sum::<i64>()
                    })
                    .unwrap_or(0);
            }
        }
        for (id, issues) in declaration_issues(worker, &runtimes) {
            if let Some(entry) = entries.get_mut(&id) {
                entry.declaration_issues.extend(issues);
            }
        }
    }
    entries
        .into_iter()
        .map(|(id, entry)| {
            json!({
                "id": id,
                "versions": entry.versions,
                "status": worst_status(entry.statuses.iter()),
                "statuses": entry.statuses,
                "defaults": entry.defaults,
                "source_kinds": entry.source_kinds,
                "ops": entry.ops,
                "dtypes": entry.dtypes,
                "kinds": entry.kinds,
                "ready": entry.ready,
                "slots": entry.slots,
                "workers": entry.workers,
                "declaration_issues": entry.declaration_issues,
            })
        })
        .collect()
}
/// Same visibility rule as `/cluster/workers`: anonymous sees public workers, a
/// login adds its own, an admin sees everything. A catalog row names workers, so
/// a private fleet must not leak through it.
pub(crate) async fn visible(
    m: &Arc<Manager>,
    viewer: Option<Principal>,
) -> Result<Vec<Value>, ApiError> {
    let registry = m.auth.workers.clone();
    let is_admin = viewer.as_ref().is_some_and(|p| p.is_admin);
    let viewer_sub = viewer.as_ref().map(|p| p.sub.clone());
    let workers = m
        .store
        .tx(|s| {
            Ok(s.workers
                .values()
                .map(|n| n.info.clone())
                .collect::<Vec<_>>())
        })
        .await?;
    Ok(catalog(workers.iter().filter(|w| {
        let record = registry.get(&w.worker_id);
        let public = record.as_ref().is_none_or(|r| r.is_public());
        let owner_sub = record.as_ref().map(|r| r.owner_sub.clone());
        public
            || is_admin
            || match (&viewer_sub, &owner_sub) {
                (Some(v), Some(o)) => v == o,
                (Some(v), None) => v == "org:rvbench",
                _ => false,
            }
    })))
}
pub async fn list(
    State(m): State<Arc<Manager>>,
    principal: Option<Extension<Principal>>,
) -> Result<Json<Value>, ApiError> {
    let items = visible(&m, principal.map(|Extension(p)| p)).await?;
    Ok(Json(json!({"items": items})))
}
pub async fn get_one(
    State(m): State<Arc<Manager>>,
    Path(id): Path<String>,
    principal: Option<Extension<Principal>>,
) -> Result<Json<Value>, ApiError> {
    visible(&m, principal.map(|Extension(p)| p))
        .await?
        .into_iter()
        .find(|item| item["id"] == json!(id))
        .map(Json)
        .ok_or_else(ApiError::missing)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn registration(id: &str, runtimes: Value, slots: Value) -> WorkerRegistration {
        serde_json::from_value(json!({
            "worker_id": id,
            "board_id": "board",
            "instance_id": format!("{id}-instance"),
            "backend": "k3",
            "kinds": ["correctness"],
            "delivery": "pull",
            "url": "http://127.0.0.1:1",
            "capacity": 1,
            "direct_active": 0,
            "ready": true,
            "environment": {},
            "protocol_version": "1.0.0",
            "runtimes": runtimes,
            "slots": slots,
        }))
        .unwrap()
    }
    fn runtime(id: &str, version: &str) -> Value {
        json!({
            "id": id,
            "version": version,
            "ready": true,
            "source_kinds": ["python", "triton"],
            "ops": ["add"],
            "dtypes": ["float32"],
            "entry": {"abi": "py", "symbol": "candidate"},
        })
    }
    #[test]
    fn catalog_dedupes_and_unions_and_skips_legacy_workers() {
        let a = registration(
            "a",
            json!([runtime("triton", "0.3.1")]),
            json!([{"context": "a100", "runtime": "triton", "capacity": 2}]),
        );
        let mut second = runtime("triton", "0.3.1");
        second["ops"] = json!(["abs"]);
        second["dtypes"] = json!(["float16"]);
        second["ready"] = json!(false);
        let b = registration(
            "b",
            json!([second]),
            json!([{"context": "x100", "runtime": "triton", "capacity": 1}]),
        );
        let legacy: WorkerRegistration = serde_json::from_value(json!({
            "worker_id": "legacy",
            "board_id": "board",
            "instance_id": "legacy-instance",
            "backend": "k3",
            "kinds": ["correctness"],
            "delivery": "pull",
            "url": "http://127.0.0.1:1",
            "capacity": 1,
            "direct_active": 0,
            "ready": true,
            "environment": {"ops": ["add"], "dtypes": ["float32"]},
            "protocol_version": "1.0.0",
        }))
        .unwrap();
        let items = catalog([&a, &b, &legacy].into_iter());
        assert_eq!(items.len(), 1, "legacy workers never invent a catalog row");
        let item = &items[0];
        assert_eq!(item["id"], "triton");
        assert_eq!(item["versions"], json!(["0.3.1"]));
        assert_eq!(item["ops"], json!(["abs", "add"]));
        assert_eq!(item["dtypes"], json!(["float16", "float32"]));
        assert_eq!(item["source_kinds"], json!(["python", "triton"]));
        assert_eq!(item["kinds"], json!(["correctness"]));
        assert_eq!(item["ready"], true);
        assert_eq!(item["slots"], 3);
        assert_eq!(item["workers"], json!(["a", "b"]));
    }
    #[test]
    fn catalog_reads_the_environment_runtimes_mirror() {
        // A registration without the top-level runtimes[] may still carry the
        // declarations in the environment mirror (the worker engine writes both
        // for old managers). That is the same runtime-id axis, never the
        // deleted implementation map.
        let mirror: WorkerRegistration = serde_json::from_value(json!({
            "worker_id": "mirror",
            "board_id": "board",
            "instance_id": "mirror-instance",
            "backend": "k1",
            "kinds": ["correctness"],
            "delivery": "pull",
            "url": "http://127.0.0.1:1",
            "capacity": 1,
            "direct_active": 0,
            "ready": true,
            "environment": {"runtimes": [runtime("llvm", "1.0.0")]},
            "protocol_version": "1.0.0",
        }))
        .unwrap();
        let items = catalog([&mirror].into_iter());
        assert_eq!(items.len(), 1, "the environment mirror declares a runtime");
        assert_eq!(items[0]["id"], "llvm");
        assert_eq!(items[0]["versions"], json!(["1.0.0"]));
        assert_eq!(items[0]["workers"], json!(["mirror"]));
    }

    fn evaluated(details: Value) -> JobRecord {
        let mut job =
            record(serde_json::from_str::<JobRequest>(rvbench_protocol::EXAMPLE_JOB).unwrap());
        job.evaluation = Some(
            serde_json::from_value(json!({
                "status": "passed",
                "details": details,
                "artifacts": [],
            }))
            .unwrap(),
        );
        job
    }

    #[test]
    fn stamp_prefers_observation_and_never_invents_a_version() {
        let mut job =
            record(serde_json::from_str::<JobRequest>(rvbench_protocol::EXAMPLE_JOB).unwrap());
        // A request pin is not an observation: the version stays null so the
        // row is bucketed as unattributed instead of claiming what ran.
        job.request.runtime = Some("triton@0.2".into());
        assert_eq!(stamp(&job).id, "triton");
        assert_eq!(stamp(&job).version, None);
        // Object fingerprint (manager-era convention).
        job.evaluation = Some(
            serde_json::from_value(json!({
                "status": "passed",
                "details": {"runtime": {"id": "triton", "version": "0.3.1"}},
                "artifacts": [],
            }))
            .unwrap(),
        );
        assert_eq!(stamp(&job).id, "triton");
        assert_eq!(stamp(&job).version.as_deref(), Some("0.3.1"));
        // String fingerprint with an explicit `id@version` pin.
        job.evaluation
            .as_mut()
            .unwrap()
            .details
            .additional_properties
            .insert("runtime".into(), json!("ruyiai-sdk@1.2.3"));
        assert_eq!(stamp(&job).id, "ruyiai-sdk");
        assert_eq!(stamp(&job).version.as_deref(), Some("1.2.3"));
    }

    #[test]
    fn stamp_reads_the_contract_runtime_version_sibling() {
        // FINAL §5.7 evaluation.json carries `runtime` (id string) and
        // `runtime_version` as separate top-level fields; that observed
        // version is what the boards bucket on.
        let job = evaluated(json!({"runtime": "llvm", "runtime_version": "0.2.0"}));
        let observed = stamp(&job);
        assert_eq!(observed.id, "llvm");
        assert_eq!(observed.version.as_deref(), Some("0.2.0"));
        // Old records without the sibling keep the id but remain unattributed.
        let job = evaluated(json!({"runtime": "llvm"}));
        assert_eq!(stamp(&job).version, None);
        // An object fingerprint with a null version falls back to the sibling.
        let job = evaluated(json!({
            "runtime": {"id": "llvm", "version": null},
            "runtime_version": "0.2.1",
        }));
        assert_eq!(stamp(&job).version.as_deref(), Some("0.2.1"));
        // No evaluation at all: request fallback, never a fabricated version.
        let job =
            record(serde_json::from_str::<JobRequest>(rvbench_protocol::EXAMPLE_JOB).unwrap());
        assert_eq!(stamp(&job).version, None);
    }

    #[test]
    fn status_axis_comes_from_the_evaluation_and_qemu_is_always_dev() {
        let status = |details: Value| job_status(&evaluated(details));
        assert_eq!(status(json!({"status": "stable"})), Status::Stable);
        assert_eq!(status(json!({"status": "dev"})), Status::Dev);
        assert_eq!(
            status(json!({"status": "not-ready"})),
            Status::NotReady,
            "probe-style not-ready is understood"
        );
        assert_eq!(
            status(json!({"status": "not_ready"})),
            Status::NotReady,
            "early probe spelling stays understood"
        );
        assert_eq!(
            status(json!({"status": "experimental"})),
            Status::Unknown,
            "unknown spellings never invent a formal status"
        );
        assert_eq!(
            status(json!({})),
            Status::Unknown,
            "legacy records without status stay rankable"
        );
        // qemu is downgraded to dev no matter what the result claims.
        let mut qemu = evaluated(json!({"status": "stable"}));
        qemu.request.backend = "generic-qemu".into();
        assert_eq!(job_status(&qemu), Status::Dev);
        assert!(!job_status(&qemu).is_formal());
        assert!(is_qemu_backend("qemu") && is_qemu_backend("spacemit-qemu"));
        assert!(!is_qemu_backend("k3"));
        // Formal = stable + legacy unknown; dev/not-ready never qualify.
        assert!(Status::Stable.is_formal() && Status::Unknown.is_formal());
        assert!(!Status::Dev.is_formal() && !Status::NotReady.is_formal());
    }

    #[test]
    fn catalog_reports_statuses_defaults_and_duplicate_declarations() {
        // One registration repeats the same runtime id with two versions, both
        // marked default: the catalog union is idempotent for slots, and the
        // ambiguity is recorded instead of silently keeping the first one.
        let mut a = runtime("triton", "0.3.1");
        a["toolchain"] = json!({"status": "stable", "protocol": "rvbench-runtime/0.1.0-alpha"});
        a["default"] = json!(true);
        let mut b = runtime("triton", "0.3.7");
        b["toolchain"] = json!({"status": "dev"});
        b["default"] = json!(true);
        let worker = registration(
            "dup",
            json!([a, b]),
            json!([{"context": "x100", "runtime": "triton", "capacity": 2}]),
        );
        let items = catalog([&worker].into_iter());
        assert_eq!(items.len(), 1);
        let item = &items[0];
        assert_eq!(item["versions"], json!(["0.3.1", "0.3.7"]));
        assert_eq!(item["statuses"], json!(["dev", "stable"]));
        assert_eq!(
            item["status"], "dev",
            "aggregate status only degrades (stable -> dev)"
        );
        assert_eq!(item["defaults"], json!(["0.3.1", "0.3.7"]));
        assert_eq!(item["slots"], 2, "duplicate declarations count slots once");
        let issues = item["declaration_issues"].as_array().unwrap();
        assert_eq!(
            issues.len(),
            2,
            "duplicate id + multiple defaults: {issues:?}"
        );
        assert_eq!(issues[0]["kind"], "duplicate-runtime-id");
        assert_eq!(issues[0]["worker_id"], "dup");
        assert_eq!(issues[0]["runtime_id"], "triton");
        assert_eq!(issues[0]["count"], 2);
        assert!(!issues[0]["reason"].as_str().unwrap().is_empty());
        assert_eq!(issues[1]["kind"], "multiple-defaults");
        assert_eq!(issues[1]["default_versions"], json!(["0.3.1", "0.3.7"]));
        // A well-formed registration reports no ambiguity and null status.
        let clean_worker = registration("clean", json!([runtime("llvm", "1.0.0")]), json!([]));
        let clean = catalog([&clean_worker].into_iter());
        assert_eq!(clean[0]["status"], Value::Null);
        assert_eq!(clean[0]["statuses"], json!([]));
        assert_eq!(clean[0]["defaults"], json!([]));
        assert_eq!(clean[0]["declaration_issues"], json!([]));
    }

    #[test]
    fn catalog_status_aggregates_across_workers_by_worst() {
        let mut stable = runtime("llvm", "0.2.0");
        stable["toolchain"] = json!({"status": "stable"});
        let mut dev = runtime("llvm", "0.2.1");
        dev["toolchain"] = json!({"status": "dev"});
        let a = registration("a", json!([stable]), json!([]));
        let b = registration("b", json!([dev]), json!([]));
        let items = catalog([&a, &b].into_iter());
        assert_eq!(items[0]["statuses"], json!(["dev", "stable"]));
        assert_eq!(items[0]["status"], "dev");
        let mut down = runtime("llvm", "0.2.2");
        down["toolchain"] = json!({"status": "not-ready"});
        let c = registration("c", json!([down]), json!([]));
        let items = catalog([&a, &b, &c].into_iter());
        assert_eq!(items[0]["status"], "not-ready");
    }
}
