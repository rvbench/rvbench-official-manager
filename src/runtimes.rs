//! Runtime directory (`GET /runtimes`, `GET /runtimes/{id}`).
//!
//! The catalog is a pure aggregate of what workers declared in `runtimes[]`.
//! Workers without that field keep their legacy implicit runtime and are
//! deliberately absent: the directory only lists stacks someone declared.
use super::*;

/// A runtime that could not be attributed to any declaration ends up here in
/// the result/leaderboard stamping rather than being silently dropped.
pub(crate) const UNATTRIBUTED: &str = "unattributed";

/// The `(id, version)` pair committed with one result. `version` is `None` when
/// the value was derived from the request instead of an observed fingerprint.
pub(crate) struct Stamp {
    pub id: String,
    pub version: Option<String>,
}
impl Stamp {
    pub(crate) fn major_minor(&self) -> Option<String> {
        self.version.as_deref().and_then(major_minor)
    }
}
pub(crate) fn major_minor(version: &str) -> Option<String> {
    let (major, rest) = version.split_once('.')?;
    let minor = rest.split('.').next()?;
    (!major.is_empty() && !minor.is_empty()).then(|| format!("{major}.{minor}"))
}
/// Result fingerprint first (`evaluation.details.runtime`, an object or an
/// `id@version` string), then the request's runtime ref. A derived version is
/// never claimed as observed, so it stays `null`.
pub(crate) fn stamp(job: &JobRecord) -> Stamp {
    let fingerprint = job
        .evaluation
        .as_ref()
        .and_then(|phase| phase.details.additional_properties.get("runtime"));
    if let Some(value) = fingerprint {
        if let Some(reference) = value.as_str() {
            let (id, version) = split_runtime_ref(reference);
            return Stamp {
                id: id.into(),
                version: version.map(str::to_string),
            };
        }
        if let Some(id) = value
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
        {
            return Stamp {
                id: id.into(),
                version: value
                    .get("version")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            };
        }
    }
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
#[derive(Default)]
struct Aggregate {
    versions: BTreeSet<String>,
    source_kinds: BTreeSet<String>,
    ops: BTreeSet<String>,
    dtypes: BTreeSet<String>,
    kinds: BTreeSet<String>,
    workers: BTreeSet<String>,
    slots: i64,
    ready: bool,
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
    }
    entries
        .into_iter()
        .map(|(id, entry)| {
            json!({
                "id": id,
                "versions": entry.versions,
                "source_kinds": entry.source_kinds,
                "ops": entry.ops,
                "dtypes": entry.dtypes,
                "kinds": entry.kinds,
                "ready": entry.ready,
                "slots": entry.slots,
                "workers": entry.workers,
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

    #[test]
    fn stamp_prefers_the_fingerprint_and_never_invents_a_version() {
        let mut job =
            record(serde_json::from_str::<JobRequest>(rvbench_protocol::EXAMPLE_JOB).unwrap());
        // An explicit request runtime keeps the expectation portable across
        // protocol revs: the fallback for a runtime-less request is a protocol
        // constant (`spacemit-triton` pinned, `triton` after W71 bumps the rev).
        job.request.runtime = Some("triton@0.2".into());
        assert_eq!(stamp(&job).id, "triton");
        assert_eq!(stamp(&job).version, None);
        job.evaluation = Some(
            serde_json::from_value(json!({
                "status": "passed",
                "details": {"runtime": {"id": "triton", "version": "0.3.1"}},
                "artifacts": [],
            }))
            .unwrap(),
        );
        assert_eq!(stamp(&job).version.as_deref(), Some("0.3.1"));
        assert_eq!(stamp(&job).major_minor().as_deref(), Some("0.3"));
        job.evaluation
            .as_mut()
            .unwrap()
            .details
            .additional_properties
            .insert("runtime".into(), json!("ruyiai-sdk@1.2.3"));
        assert_eq!(stamp(&job).id, "ruyiai-sdk");
        assert_eq!(stamp(&job).version.as_deref(), Some("1.2.3"));
    }
}
