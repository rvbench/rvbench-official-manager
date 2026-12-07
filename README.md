<p align="center">
  <img src="assets/rvbench-logo.svg" alt="rvbench" width="720">
</p>

# rvbench-official-manager

The control-plane service for RISC-V operator benchmarking. It accepts JobRequest submissions,
maintains the queue and the worker registry, performs admission matching, atomic grants, leases and
the result ledger, and exposes observability aggregates plus a four-tab console.

It runs standalone: the only dependency is
[rvbench-worker-contract](https://github.com/rvbench/rvbench-worker-core) (the former
rvbench-protocol crate, renamed after the three-way split; the Cargo dependency key is still
rvbench-protocol), and there is no shared code with workers. A worker also runs with manager: null;
once attached, this service assigns jobs to it.

## Responsibility boundaries

| It does | It does not |
|---|---|
| Receive, validate, persist job requests | Compile candidates, execute operators, time them |
| Admission by backend / runtime / kind / op / dtype / readiness | Produce numeric conclusions or performance samples |
| Unified grant and lease over Push / Pull / Hybrid | Authentication or node allowlists (no auth in v1) |
| Result ledger, event dedupe, observability aggregates | Modify worker-side evidence |

done is a service terminal state, not a scientific pass.

## Consistency points

- SQLite WAL + synchronous=FULL; the control state is saved in one snapshot transaction; no network
  or subprocess inside transactions.
- Commit the assignment transaction before dispatch; a lost response re-sends the same assignment and
  the worker attempt index deduplicates it.
- Heartbeat TTL 30s, execution lease 30s; a timed-out grant is marked uncertain and keeps its owner,
  never silently re-run on another board.
- request_id / client_request_id are persisted; a duplicate request returns the same receipt and a
  different digest returns 409.
- Restart restores the original epoch and grants; in-flight executions are never re-dispatched; drain
  is persisted and only stops new assignments.

## Hardware metrics

PhaseResult.hardware is stored with the JobRecord; the control plane only reads it and never
recomputes it:

| Endpoint | Behaviour |
|---|---|
| GET /jobs/{id} | evaluation.hardware passed through verbatim |
| GET /jobs/{id}/hw-metrics | {job_id, hardware, reason}; format=flat adds {name,value,unit,cluster} rows |
| GET /leaderboard?metric=ipc|stall_ratio|l1d_miss_rate | re-rank by that metric; missing or unstable entries are excluded |

Old jobs without hardware: both endpoints return HTTP 200 with hardware: null (no 404). If a worker
hardware block violates the schema, only that block is dropped with a warning - the terminal event
remains the single result path and an extra field must not block a job.

No wide table is added: Store<T> is a single snapshot JSON, there is no jobs table to add columns
to; sorting and aggregation happen in memory, bounded by the single-instance ledger, consistent with
/results and /leaderboard.

## Leaderboard semantics (wire 1.4.0 / contract v1.8, R08)

Results are grouped only by the exact runtime implementation version observed in
evaluation.json.runtime_version (= program.json.runtime.version, protocol FINAL 5.7) within the same
(board, backend, op, shape, dtype, seed, environment) bucket; major.minor is no longer used to merge
different implementations. Old records without an observed version get runtime.version=null,
group_id ends with *, and are explicitly labelled unattributed instead of being mixed into a version
bucket.

| Axis | Rule |
|---|---|
| version | exact-version bucketing; the runtime stamp on /results also carries the observed version, never a request-derived guess |
| speedup | median(reference_samples_ms) / median(samples_ms) computed by the wire projection; old data without reference omits the field (no 0, no error) |
| median | computed only from samples_ms; workers must not report only an average or pre-aggregated values |
| status | stable plus legacy records (missing field -> unknown) are ranked; dev / not-ready / qemu (forced dev) are excluded and counted in excluded |
| toolchain.status | displayed only in /runtimes (status/statuses) and /console/capabilities (cell status); never used for admission |

When a worker declares the same runtime id twice: versions, capabilities and statuses are
unioned, slots counted once per worker, and ambiguity is written to /runtimes
declaration_issues (duplicate-runtime-id, with worker, versions and a reason) instead of silently
taking the first declaration. Contract 1.5.0 removed RuntimeDecl.default, so there is no defaults
field and no multiple-defaults diagnostic any more.

## Layout

    src/lib.rs              HTTP service, queue, admission, grants, ledger
    src/observability.rs    /metrics, aggregates, HTTP SD, range, results, leaderboard
    src/runtimes.rs         /runtimes catalogue, result runtime stamps, status axis, duplicate diagnostics
    webui/                  static pages: K3 monitoring dashboard.html and historical designs
    contract/openapi.yaml   this service's HTTP contract (references the shared schema)
    contract/state-machine.md  job lifecycle conventions
    tests/                  contract and observability conformance tests
    config.example.json     minimal config

## Build and run

    cargo build --release --locked
    ./target/release/rvbench-manager --config config.json

config.example.json is the minimal config and rejects unknown fields:

    { "listen": "0.0.0.0:18800", "data_dir": "/home/c4y/.local/share/rvbench/manager", "victoriametrics": null }

manager.sqlite and the exclusive lock manager.lock are created under data_dir; only one instance may
use a directory. Real config.json files are never committed.

Board cross-compilation:

    cargo zigbuild --release --target riscv64gc-unknown-linux-gnu.2.38

## Tests

    cargo test --locked
    cargo clippy --all-targets --locked -- -D warnings

113 tests currently. Coverage includes: push/pull races grant once, expired executions are not
re-granted, lease ownership checks, event replay dedupe, restart idempotency, jobs not blocked when
VictoriaMetrics is absent, invalid observability queries returning 4xx, exact-version leaderboard
buckets, dev/qemu exclusion, declaration_issues for duplicate runtime ids.

## Where the protocol comes from

The wire contract is pinned as a git dependency in Cargo.toml by rev: the dependency key is
rvbench-protocol while the actual package is crates/worker-contract in
[rvbench-worker-core](https://github.com/rvbench/rvbench-worker-core) (package =
"rvbench-worker-contract", wire 1.4.0 / commit 4ae4f49). After the three-way split the contract crate
no longer carries UI resources; the /ui embedded console comes from rvbench-worker-webui in the same
repository (pinned at the same rev). To upgrade the protocol, change the rev for both dependencies
and run cargo update; never patch dependency sources locally.

The authoritative wire lives in
[rvbench/contracts/openapi.json](https://github.com/rvbench/rvbench/blob/main/contracts/openapi.json);
this repository's contract/openapi.yaml references it by raw URL and keeps no copy. Interface change
order: fix the authority -> sync the protocol repo -> regenerate types -> conformance tests ->
implementation.

## Related repositories

| Repository | Content |
|---|---|
| rvbench | CLI, ops tools, schema and authoritative wire, example suites |
| [rvbench-worker-core](https://github.com/rvbench/rvbench-worker-core) | rvbench-worker-contract (former rvbench-protocol): wire types, validation, canonical JSON, transactional store, console projection; rvbench-worker-webui (/ui console) |
| rvbench-worker-spacemit | SpacemiT K1/K3/K5 worker (fork of worker-core; links runtime-spine-runtime) |
| rvbench-runtime-core | Runtime protocol library (runtime.json / program.json / manifest / env / result schemas, CommandRunner ports) |
| rvbench-runtime-spine-runtime | Runtime implementation repository (llvm driver + harness + runtime-host adapter) |
| rvbench-official-suites | Official benchmark suites |

This README is also available in Chinese: [README_ZH.md](README_ZH.md).
