# SCIM 批量同步：按租户隔离的状态机

`github.com/ory/kratos/scim` 为 Kratos 增加了 SCIM 批量同步的持久化状态机。
它解决三个问题：

- 一个租户（或一条条目）失败会中断整批、牵连其他租户；
- 部分失败的条目没有归类、没有重试与续跑位置；
- 同步状态没有落到与身份模型兼容的、可审计的三级结构中。

## 三级表结构

一批同步必须落成「租户 → 批次 → 条目」三级表，代码与 DDL 一一对应：

| 级别 | 领域类型 | 表 | 关键约束 |
| --- | --- | --- | --- |
| 租户 | `Tenant` | `scim_sync_tenants` | `code` 唯一；`status ∈ {active, disabled}` |
| 批次 | `Batch` | `scim_sync_batches` | `tenant_id` 外键；`(tenant_id, external_batch_id)` 唯一；`position` 续跑游标 |
| 条目 | `Entry` | `scim_sync_entries` | `batch_id`/`tenant_id` 外键；`(batch_id, seq)` 与 `(tenant_id, batch_id, dedup_key)` 唯一；`status CHECK (status IN ('pending','applied','failed'))` |

条目状态在 Go 类型 `EntryStatus` 与数据库 `CHECK` 约束中都只允许
`pending / applied / failed` 三个值，没有第四个状态。批次的聚合状态
（`pending/running/completed/partial/failed`）由条目状态确定性推导
（`DeriveBatchState`），不是条目状态。

DDL 位置：

- 包内自带四方言 schema，供 `SQLStore.Migrate` 使用：`scim/schema/{sqlite,postgres,mysql,cockroach}.sql`；
- 已按 Kratos 迁移约定注册到官方迁移目录：
  `persistence/sql/migrations/sql/20261205020000000000_scim_batch_sync.up.sql`
  （及 `.down.sql`），`persistence/sql` 的 `//go:embed migrations/sql/*.sql`
  会自动收录，Kratos 启动迁移时创建这三张表。

存储接口是 `Store`；提供两个实现：

- `MemoryStore`：并发安全的内存三级表，用于测试、本地与性能基准；
- `SQLStore`：基于 `database/sql` 的实现，占位符按方言重写
  （SQLite/MySQL 用 `?`，Postgres/Cockroach 用 `$n`），
  `CommitEntry` 在一个事务里原子提交「条目状态迁移 + 批次 position 游标」。

## 状态机与续跑

`ApplyOutcome` 是条目迁移的唯一收口：

```
pending ──成功──▶ applied（终态；重复投递幂等 no-op）
pending ──失败──▶ failed（带 FailureCategory / code / message / attempts）
failed  ──重试成功──▶ applied（清空失败信息）
failed  ──重试失败──▶ failed（attempts 累加）
failed  ──人工重置──▶ pending（ResetForRetry / Store.ResetFailedEntries）
```

非法迁移（例如 `applied → failed`）返回 `ErrIllegalTransition`，
已成功的条目永远不会被后续重复投递覆盖。

续跑位置有两层保证：

- `Batch.Position` 是已按 `Seq` 顺序提交的前导条目数，与条目状态在同一事务提交；
- 每个条目自身的 `status` 是事实来源。`BuildPlan` 据此决策：
  `applied` 跳过、`pending` 处理、可重试的 `failed` 重新排队、
  不可重试或尝试次数耗尽的 `failed` 停放（parked）。

`Service.ProcessBatch`（别名 `Resume`）可在崩溃/重启后重复调用；
`RetryFailedBatch(ctx, batchID, force)` 用于人工重试（`force=true`
会重置包括跨租户引用这类不可自动重试的条目）。

## 租户隔离

`Service.RunTenants(ctx, codes...)` 按租户逐个处理，每个租户的解析、
批次循环与 panic 都有独立边界：

- 租户不存在 → 该租户报告 `Error.Category = tenant_not_found`，不创建任何行；
- 租户被禁用 → `tenant_disabled`；
- 单个条目失败 → 写入该条目 `failed` 与分类，批次继续处理其余条目；
- applier panic → 该条目归类为 `internal`，批次与其他租户不受影响；
- 所有结果汇总到 `RunReport.Tenants[].Batches/Entries`，
  调用方不需要靠 Go error 控制流判断业务成败。

批次提交 `Submit(ctx, tenantCode, spec)` 先解析租户，再在 `CreateBatch`
中原子落「批次 + 条目」；同一 `ExternalID` 重复提交返回已有批次（幂等）。

## 失败归类

`FailureCategory` 是稳定的机器可读分类，`Classify(error)` 把哨兵错误、
`*SyncError` 与 Kratos/ORY 唯一冲突错误映射到分类；`Retryable()` 决定
自动重试策略：

| 分类 | 含义 | 自动重试 |
| --- | --- | --- |
| `tenant_not_found` | 租户未注册 | 否 |
| `tenant_disabled` | 租户已停用 | 否 |
| `invalid_entry` | 载荷非法/校验失败 | 否 |
| `group_cross_tenant` | 条目引用了别的租户的组 | 否 |
| `group_not_found` | 引用的组尚不存在（可能后到） | 是 |
| `identity_conflict` | 身份唯一键冲突 | 否 |
| `transient` / `applier_error` / `internal` | 临时下游错误/未知错误/panic | 是（受 `MaxAttempts` 限制，默认 3） |

跨租户组引用由 `GroupReferenceChecker` + `GroupDirectory` 强制：
`Group` 显式携带 `TenantID`；条目可通过 `EntryInput.GroupRefs` 或
SCIM 载荷中的 `groups[].value` / `$ref` / `groupRefs` 提供引用。
引用校验发生在身份写入之前，违规条目不触碰身份模型。

## 与现有身份模型兼容

`IdentityApplier` 把条目映射为真实的 `identity.Identity`：

- 使用 `identity.NewIdentity(schemaID)`，设置 `StateActive`；
- 租户内稳定去重键写入 `identity.Identity.ExternalID`
  （`sqlxx.NullString`），复用 Kratos 原生外部链接与唯一约束语义；
- 载荷支持裸 traits 文档或 SCIM 信封中的嵌套 `traits`；
- 写入走最小接口 `IdentityWriter.CreateIdentity(context.Context, *identity.Identity) error`，
  Kratos 的 `persistence.Persister` / `identity.PrivilegedPool` 天然满足
  （`identity_test.go` 有编译期断言 `var _ scim.IdentityWriter = persistence.Persister(nil)`）。

跨批次重复投递还有一层应用级幂等：处理前用
`Store.FindAppliedByKey(tenantID, dedupKey)` 查找同租户已应用条目，
命中则把当前条目记为 `applied`（`EntryResult.Duplicate=true`）并复用
其 `AppliedIdentityID`，不再调用 applier。

## SCIM 入口

- `DecodeBulkRequest(io.Reader)` 解析 RFC 7644 `BulkRequest`
  （`Operations[].method/path/bulkId/data`）为 `BatchSpec`，
  路径 `/Users`、`/Groups` 映射资源类型，键优先取 `bulkId`、路径资源 id、
  `data.externalId/id/userName`；
- `NewBulkHandler(svc)` 返回 `net/http` 处理器，默认路由约定
  `POST /scim/tenants/{tenant}/bulk`（也支持 `X-SCIM-Tenant` 头），
  提交并同步跑完状态机后返回带 `report` 的 JSON；
  `ProcessAfterSubmit=false` 时只落库返回 `202 Accepted`，由队列 worker
  调用 `ProcessBatch`。

## 用法

```go
store := scim.NewMemoryStore() // 或 scim.NewSQLStore(db, scim.DialectSQLite) + Migrate
writer := kratosPersister      // 满足 scim.IdentityWriter
applier := scim.NewIdentityApplier(writer, "default")
groups := scim.NewMemoryGroupDirectory()
groups.Put(&scim.Group{ID: "g-eng", TenantID: tenantID})
svc := scim.NewService(store, applier,
    scim.WithRetryPolicy(scim.DefaultRetryPolicy()),
    scim.WithReferenceChecker(&scim.GroupReferenceChecker{Directory: groups}),
)

tenant, _ := svc.RegisterTenant(ctx, "acme", "Acme")
batch, err := svc.Submit(ctx, tenant.Code, scim.BatchSpec{Entries: entries})
report, err := svc.ProcessBatch(ctx, batch.ID) // 可反复 Resume
// report.Entries[i].Status / .Category 即每条目的独立成败与归类
run := svc.RunTenants(ctx, "acme", "beta", "ghost") // 租户间隔离
```

## 边界覆盖（逐条有测试）

| 边界 | 测试 | 期望行为 |
| --- | --- | --- |
| 空批次 | `TestEmptyBatch` | 仅落批次行；报告 `completed`、0 条目、0 applier 调用；重复 Resume 幂等 |
| 全失败批次 | `TestAllFailedBatchClassifiedAndManuallyRetried` | 全部 `failed` + `invalid_entry`；批次 `failed`；强制重试后全部 `applied`，调用次数翻倍 |
| 同条目重复投递 | `TestDuplicateDeliveryIntraBatchAndCrossBatch` | 批内同键折叠并计 `duplicate_count`；跨批同键记为重复 `applied` 且 applier 只调一次；跨租户同键互不影响 |
| 租户不存在 | `TestTenantNotFoundDoesNotCreateStateAndIsIsolated` | `Submit` 返回 `tenant_not_found`；不创建行；`RunTenants` 中该租户报告错误而其他租户成功 |
| 条目引用别的租户的组 | `TestEntryReferencingForeignTenantGroupIsClassified` | `group_cross_tenant`（不可自动重试、不触达 applier）；本租户组与后到的 `group_not_found` 可在 Resume 后成功；拥有该组的租户正常同步 |
| 附加：瞬时失败续跑 | `TestResumeRetriesRetryableFailuresAndSkipsApplied` | 仅重试失败条目，已应用条目跳过，第三次 Resume 零调用 |
| 附加：applier panic | `TestApplierPanicIsContainedPerEntry` | panic 条目归类 `internal`，同批其他条目成功，Resume 可恢复 |
| 附加：SQL 持久化/重开 | `TestSQLStoreThreeLevelPersistenceAndResume`、`TestSQLStoreFailureClassificationAndRetry`、`TestKratosMigrationSQLAppliesOnSQLite` | 三级表行数、CHECK/FK/唯一约束、重开数据库后 Resume 零重复应用、迁移 up/down 可执行 |

## 性能门槛

`TestScheduleOverhead50k` 构造 50,000 条条目，计时区间只包含纯调度核心
`BuildPlan` 与每条目的 `ApplyOutcome` 状态迁移（不含 `Store` 写入、
不含 identity applier），取 3 次最佳值并断言 `< 200ms`。
本机（共享评测容器）实测最佳约 **10–16 ms**（约 200–330 ns/条目）。

```bash
go test ./scim/... -run TestScheduleOverhead50k -v
go test ./scim/... -bench 'BenchmarkBuildPlan50k|BenchmarkStateTransitions50k' -benchtime 10x
```

## 验证

```bash
go build ./scim/...
go vet ./scim/...
go test ./scim/... -count=1
```

测试使用 `modernc.org/sqlite`（纯 Go 驱动，已在 `go.mod` 中）验证
`SQLStore` 与官方迁移 SQL；内存实现覆盖全部状态机与边界语义。
