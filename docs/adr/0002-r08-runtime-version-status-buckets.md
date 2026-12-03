# ADR 0002：R08 榜单口径 —— 观测版本分桶、speedup、status 与重复声明

- 状态：Accepted（2026-12-03，R08 落地）
- 关联：FINAL-2026-12-03-runtime-core-protocol-v0.1.0-alpha.md §2.2 / §5.3 / §5.4 /
  §5.7 / §7.3 / §11.1 R08 / §11.4 M5；INTERFACES-2026-12-03 §0/§2/§5
- 任务：共享任务板 task-8（R08 manager）

## 背景

manager 原先把 `rvbench-protocol` 钉在 wire 1.2.0（rvbench-core-rust `5a8d938`）。
wire 1.4.0（W71 Track C / C4）在 worker-core `4ae4f49`：runtime id 一次切换为
`llvm`/`triton`、删除 implementation 轴，并把 `/runtimes`、`/results` 的 runtime
轴、`RuntimeStamp`、`RankedResult.speedup`、`reference_median_ms` 固化进 wire。
R08 要求 manager/console 的榜单可比：不同 runtime 实现版本不混桶、speedup 出现、
dev/qemu 不进正式榜、旧数据兼容，且重复/歧义的注册声明不能静默处理。

## 决策

### D1. 依赖：按 wire 1.4.0 实际包名升级（偏差已登记）

worker-core 三拆（`deba80b`）后，原 `rvbench-protocol` crate 更名为
`rvbench-worker-contract`（`crates/worker-contract`，仍是同一 crate 血缘：wire 类型 /
validate / Store / console 投影）。因此 `Cargo.toml` 不能把旧包名直接 pin 到
`4ae4f49`，改为：

```toml
rvbench-protocol = { package = "rvbench-worker-contract",
                     git = "https://github.com/rvbench/rvbench-worker-core.git",
                     rev = "4ae4f499e634b48a53dcf49b885152c7a149875d" }
rvbench-worker-webui = { git = "...", rev = "4ae4f499..." }   # /ui 的 CONSOLE_HTML
```

依赖键保留 `rvbench-protocol`，源码 `use rvbench_protocol::…` / `rvbench_protocol!` 不变，
diff 最小、可回退（改回旧 rev 即可）。`/ui` 改从 `rvbench-worker-webui` 取
`CONSOLE_HTML`（3 拆后 contract 不再带 UI）。仓库 URL 也改为 worker-core 的规范地址
（旧 `rvbench-core-rust` 已被 GitHub 301 到 worker-core）。

### D2. 版本分桶：观测值、精确版本、旧数据显式 unattributed

- 观测量：`evaluation.details.runtime_version`（evaluation.json 顶层字段，FINAL §5.7，
  即 program.json.runtime.version）。兼容旧 manager 约定 `details.runtime` 的两种形状：
  对象 `{id, version}`、字符串 `id` / `id@version`；对象/字符串里缺 version 时回落到
  `runtime_version`。
- 只从 request 的 `runtime@version` 推导出来的版本**不冒充观测值**：
  `Stamp.version = None`，不进入某个具体版本桶。
- 分桶粒度从 `major.minor` 改为**精确版本**（本仓旧实现对 `0.3.1`/`0.3.7` 会合并，
  R08 后分开）。两组榜单（`group_by=backend` 默认组、`group_by=runtime`）都执行同样
  规则，`/results` 的 runtime 戳同样写观测版本。
- 旧数据无观测版本：`runtime.version=null`、`group_id` 以 `|*` 结尾，显式标为
  unattributed；不丢弃、不猜测、不混入有版本桶。
- `group_by=runtime` 的 `group_id` 从 `{workload}|{id}|{major.minor}` 变为
  `{workload}|{id}|{version 或 *}`；默认分组的 group_id 也在需要拆桶时追加
  `|{id}|{version}`。两者都是 manager 自有展示字段，wire 字段零新增。

### D3. speedup / median：wire 投影计算，manager 只传递

wire 1.4.0 的 Console 投影已经只用 `samples_ms` 计算 `median_ms`、用
`reference_samples_ms` 计算 `reference_median_ms`，并在 RankedResult 上给出
`speedup = reference_median / median`。manager 不重算、不读预聚合字段，只把它带过
`/leaderboard`（两种分组）并在 /results 透出 `reference_median_ms`。旧数据缺
`reference_samples_ms` 时 speedup 字段省略（wire `skip_serializing_if`），不是 0、
不报 500、不改判作业结论。worker 侧「禁止只上报平均值」由 R04 的 evaluation.json
校验兜底；manager 端看不到样本时按缺失降级，不猜测。

### D4. status：stable/dev/not-ready 分轴，dev 与 qemu 不进正式榜

- 结果 status 来源：`evaluation.details.status`（evaluation.json 的 stable/dev，
  FINAL §5.7）。缺字段的旧数据 = `unknown`：保留在正式榜（升级不能隐藏历史），
  但显式标 unknown。
- 注册 status 来源：`runtimes[].toolchain.status`（INTERFACES §5）；组/单元格聚合
  取最差（stable -> dev -> not-ready 只降不升）。
- qemu backend（字符串包含 `qemu`，适配开放的 backend 取值）一律强制 downgrade 为
  dev（FINAL §5.3：qemu 只能 dev），即使结果自报 stable。
- 正式榜 = stable + unknown；dev/not-ready/qemu 排除并计入 `excluded`，
  `policy` 字符串显式写明 `stable-and-legacy-only`。`group_by=runtime` 的组还带
  `status` 字段（stable/unknown）作为分桶标记。
- `toolchain.status` 只参与展示（`/runtimes` 的 `status`/`statuses`、
  `/console/capabilities` 的 cell `status`），不参与准入；准入仍由 wire 的
  `ready`/能力集决定。

### D5. duplicate：固定去重规则 + 歧义可观测

同一 worker 注册里重复声明同一 runtime id：

- 合并规则固定：versions / statuses / defaults / 能力集合取并集，`ready` 取 OR，
  slots 每个 (worker, id) 只计一次；对同版本重复声明幂等。
- 不做「第一个声明赢」：多个版本全部进 `versions`，多个 `default=true` 的版本全部进
  `defaults`。
- 歧义写到 `/runtimes` 条目的 `declaration_issues`：`duplicate-runtime-id`
  （count/versions/default_versions/reason）与 `multiple-defaults`（多个 default），
  带 `worker_id`、`runtime_id` 与可读 reason。
- manager 不因协议层面「同一 runtime id 两个实现必须启动失败」（FINAL §2.2）而拒绝注册
  （AGENTS：允许任意 worker 注册）；该失败属于 worker 自身启动校验，manager 侧以
  可观测歧义记录 + 固定去重规则兜底。

### D6. contract：v1.8 additive

`contract/openapi.yaml` 升 1.8.0（info description 追加 v1.8），只改 manager 自有
schema/描述：/results 与 /leaderboard 的口径说明、`RuntimeStamp.version`、
`RuntimeCatalogEntry` 新增 status/statuses/defaults/declaration_issues、
`RuntimeLeaderboardGroup` 新增 status。wire 正本（rvbench-worker-core）零改动：
alpha 只走 toolchain additionalProperties 与 evaluation details 自由字段。

## 兼容性

- 旧数据（无 `runtime_version` / `status` / `reference_samples_ms`）shape 不变：
  `/results` 仍返回，runtime.version=null；正式榜仍收录，status=unknown、无 speedup。
- 老 worker 注册（无 `runtimes[]`）仍不进 `/runtimes` 目录，调度仍走 wire 的
  legacy 兼容分支。
- `/leaderboard` 默认分组的 `group_id` 在需要按版本拆桶时追加后缀（展示字段，
  非 wire 契约）；单桶历史行为在 wire 侧不变。
- wire 1.4.0 删除了 `implementation` 轴：本仓在 W71 已删掉该轴代码，升级 rev 只需
  `/ui` 改 `rvbench_worker_webui::CONSOLE_HTML`，无其它编译适配。

## 质量门（2026-12-03 实测）

本机为 aarch64、多 agent 并发 cargo build（15G 内存），并行链接会触发 `ld` 被 OOM kill
（signal 9）；以下测试用串行构建跑完，与代码质量无关：

```sh
cargo fmt --all --check
# FMT_CHECK_OK（无 diff）

cargo clippy --workspace --all-targets --locked -- -D warnings
# Finished `dev` profile [unoptimized + debuginfo] target(s) in 12.09s（0 warning）

CARGO_BUILD_JOBS=1 cargo test --workspace --all-targets --locked -j 1
# 113 passed; 0 failed
#   lib 60 + console 13 + contract 8 + mcp 3 + observability 2 + leaderboard 4
#   + runtimes 3 + workers 5 + auth 15 + bin 0
```

基线 99 tests → 113 tests（+14：runtimes stamp/status/duplicate 单测、observability
版本/status/speedup 单测、console capabilities status 单测、新增 tests/leaderboard.rs 4 条
端到端）。本仓无 `tools/check-boundaries.sh` / `check-*-scope.sh` / `xtask`（三拆后边界
工具在 worker-core）；CI 为 `.github/workflows/rust.yml`：fmt + `cargo test --locked` +
clippy `--all-targets --locked -- -D warnings`，已按同口径执行。

## 未做 / 后续

- manager 不解析 program.json / compile-manifest.json：那是 worker（R04）的校验职责；
  manager 只消费 evaluation.json 自由字段与 wire 投影。
- 未新增 wire 字段；alpha 期 runtimes[].toolchain.additionalProperties 仍是 status /
  protocol 等字符串的唯一承载位。
