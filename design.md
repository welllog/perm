# 架构与系统设计（design.md）

本文档阐述 `github.com/welllog/perm` 在脱离外部 ORM 后的核心架构演进、数据库模型、多级缓存一致性协议以及运行时求值机制。

---

## 1. 架构演进与顶层设计取舍

### 1.1 扁平化 `perm` 根包与包/模块边界

早期拆分多子包不仅造成领域类型在包间反复导入和转换，还强迫调用方同时引入 `store`、`cachekey` 与重量级 `gorm` 依赖。演进后核心对外表面收敛至扁平单包 `perm`：

- **根模块核心包 `github.com/welllog/perm`**：集中承载控制平面（`Admin`）、运行时平面（`Runtime` / `Session` / `APIDecision` / `PermissionScope` / `GlobalDataScope`）、应用绑定视图（`AppClient` / `AppAdmin` / `AppRuntime`）、标准库 SQL 存储实现及嵌入式 DDL。核心包编译期仅依赖 `otter/v2`、`github.com/welllog/golib`、`golang.org/x/sync` 与 `gopkg.in/yaml.v3`。
- **内部包 `internal/bitmap`**：封装功能权限的紧凑字节位图编码与解码（`maxBitmapBytes = 1 MiB`，对应 `bitmap.MaxPermUID = maxBitmapBytes*8 - 1`），对外部隐藏二进制内存布局演进细节。
- **可选适配器子包 `github.com/welllog/perm/rediscache`**：作为根模块下的普通子包封装 `go-redis/v9`，面向分布式部署实现 `perm.Cache` 与 `perm.AtomicCache`（不导入该子包的调用方编译期零引入 Redis 依赖，安装只需 `go get github.com/welllog/perm`）。
- **独立测试子模块 `github.com/welllog/perm/tests`**：独立 `go.mod` 隔离 SQLite（`go-sqlite3`）、MySQL（`go-sql-driver/mysql`）、PostgreSQL（`pgx/v5`）等数据库驱动集成测试依赖，避免污染主库调用方的 `go.mod`。

### 1.2 移除外部 `Store` 接口与 GORM：内部化 `*sql.DB` + `Dialect`

外部定义完整权限存储契约（事务锁、悲观读锁、批量 `UPSERT`、`CASE WHEN` 更新及跨库唯一键冲突翻译）门槛过高且容易与核心并发语义产生细微偏差。为此本库做出如下取舍：

1. **内部抽象边界与时区统一**：控制平面与运行时均面向内部私有接口 `storeReader`、`storeTx` 与 `storeBackend` 编程，`sqlStore` 作为内置实现直接基于 Go 标准库 `database/sql` 构建，由调用方在 `perm.Options` 中传入配置好连接池的 `*sql.DB`、`Dialect`（`MySQL`、`Postgres`、`SQLite`）与可选 `Location`（默认 `time.Local`，统一控制写库时间戳与读出 `sqlTime` 解析时区）。对于 `ExportConfig` / `ExportYAML` / `ExportJSON` 等跨多表一致性读取场景，通过 `ReadTransaction` 开启只读快照事务（`MySQL`/`Postgres` 使用 `REPEATABLE READ + ReadOnly`，`SQLite` 使用 `ReadOnly`，前提是 DSN 不设置 `_txlock=immediate`，否则 `go-sqlite3` 会忽略 `ReadOnly` 并以 `BEGIN IMMEDIATE` 阻塞并发写）；`SQLite` 写事务则绑定单连接直接以 `BEGIN IMMEDIATE` 启动（失败回滚带 `5s` 超时与 `driver.ErrBadConn` 连接剔除），避免并发锁升级死锁。
2. **多方言 SQL、单语句合并与差集 Diff 写入（`store_dialect.go`、`store_sql_*.go`）**：
   - `Postgres` 自动通过 `Dialect.rebind` 将参数占位符 `?` 重写为 `$1, $2, ...`（同时跳过单引号字面量内的字符）。
   - 控制平面静态元数据变更使用 `LockApp` + `IncrementAppRevision`（`MySQL`/`Postgres` 下执行 `SELECT ... FOR UPDATE` 后直接 `UPDATE revision = revision + 1` 并由内存计算 `appMeta.Revision + 1`，省去冗余回查；`SQLite` 依靠写事务串行特性保障互斥）。对于直接修改 `auth_app` 行的 `UpdateApp` / `SetAppStatus` / `ImportConfig`，需要递增版本时将属性更新与 `revision = revision + 1` 合并为单条 `UPDATE`；对于仅影响展示或管理端排布且不改变运行时鉴权结果的写入——包括 `UpdateApp` 仅改名称、`auth_permission_group` 增删改、`UpdatePermission` 未改变状态（含 `group_code`/`depends_on`/`sort_order` 与文案变更）、以及 `CreateDataRule`/`UpdateDataRule`/`ImportConfig` 新建或持续禁用态规则及仅改展示文案——均不递增 `revision`，避免无关变更触发全局 L1 缓存重建。**角色定义（`CreateRole`/`UpdateRole`/`SetRoleStatus`/`DeleteRole`）与静态元数据彻底解耦，一律不递增 `revision` 且不持应用级 `LockApp`**，提交后精准删除对应 L2 `role:` 键（`CreateRole` 仅做普通 `GetApp` 校验；`UpdateRole` 改状态、`SetRoleStatus` 与 `DeleteRole` 使用单角色行锁 `LockRoleForUpdate`）；全部级联删表路径（`DeleteAppCascade`、`DeleteRoleCascade`、`DeletePermissionsCascade`、`DeleteMenusCascade`、`DeleteDataRulesCascade`、`DeleteResourcesCascade`、`PurgeSubject`）均已对齐全局统一删表拓扑序，降低并发删除时的跨表死锁风险。
   - 高频全量授权覆盖（`SetPermissionGrants`、`SetDataScopes`、`SetUserRoles`、`SetFieldGrants`）采用事务内 `SELECT ... FOR UPDATE` 差集对比（Diff），仅对实际新增/变更/移除条目执行分批删改插，无变更时 0 写库且不误删 L2 缓存，保留存量记录主键与 `created_at`/`updated_at` 审计时间；同时统一采用无父表 `FOR SHARE` 锁的存在性与超管保护校验，避免在 `auth_app` / `auth_role` 热点行上产生锁争用。针对 `Postgres` 默认 `READ COMMITTED` 无范围锁特性，单主体授权与撤权写路径额外按主体获取事务级咨询锁 `pg_advisory_xact_lock`（`ur`/`gr`/`dr`/`fr` 严格先于行锁，`PurgeSubject` 按 `gr -> fr -> dr -> (USER) ur` 全局顺序加锁；按角色大批量写用户的 `AddRoleUsers`/`RemoveRoleUsers` 故意不逐用户加咨询锁）。
   - 按 `queryBatchSize = 500`、`writeBatchSize = 200`、`updateCaseBatchSize = 100`、`deleteTupleBatchSize = 100` 对大数据量操作（如千级 `AddRoleUsers`、批量 `UpdatePermissions` / `ReplacePermissionGrants` / `UpsertPermissionGrants`）自动分片，通过内部轻量构造器（`buildInsertSQL`、`whereBuilder`、`buildTupleOrClause`、`caseUpdateBuilder`）及方言方法生成多行 `INSERT`、`INSERT IGNORE` / `ON CONFLICT DO NOTHING`、MySQL 家族 `ON DUPLICATE KEY UPDATE col = VALUES(col)`（旧式语法，兼容 TiDB/MariaDB 等不支持 8.0.19+ 行别名的家族成员，取舍见 `buildUpsertSQL` 注释）/ `ON CONFLICT DO UPDATE` 以及 `CASE WHEN` 批量更新语句；MySQL DDL 采用 `utf8mb4_bin`（`PAD SPACE`，兼容 MariaDB 等家族成员）并配合入口拒绝业务标识符、`scopeID` 与 API `resource_key` 首尾空白的约束保持跨库一致；`ListRoles` 关键字直接下推 `(role_code LIKE ? OR role_name LIKE ?)` 由底层数据库排序规则处理；主体类型前缀清理（`subjectTypePrefixClause`）在 `SQLite` 下采用 `BINARY` 字典序半开区间 `(col >= st+":" AND col < st+";")`，在 `MySQL`/`Postgres` 下采用转义后的 `LIKE ... ESCAPE '!'`，确保严格大小写敏感且 `_`/`%` 不产生通配误删。
3. **幂等错误翻译（`store_err.go`）**：
   - 读操作统一经由 `translateReadErr`，将 `sql.ErrNoRows` 映射为 `perm.ErrNotFound`。
   - 写操作统一经由 `translateWriteErr`，兼容并识别各类主流驱动的唯一键冲突报错——包括精确 SQLSTATE（`23505`）、MySQL 驱动错误号（`1062`）、SQLite 错误文本与错误码（`1555` / `2067`）——统一翻译为 `perm.ErrAlreadyExists`，并在重复翻译时保持幂等。

### 1.3 `AppClient` 与请求级 `Session`

- **入口收敛**：`Client` 为唯一入口，`Client.App(appCode)` 衍生轻量化、并发安全的 `*AppClient`，进而分别通过 `.Admin()` 和 `.Runtime()` 暴露单应用上下文句柄，消除大量业务代码中的重复 `appCode` 参数传递。
- **防误用与零重复计算**：`Session` 通过互斥状态与懒求值在单次请求内锁定一份版本号与主体授权结果。借助 `perm.WithSession(ctx, sess)` 与 `perm.SessionFromContext(ctx)`，API 中间件到业务层的连续多次权限检查、数据范围查询与字段裁剪均共享同一个并发安全状态，无需外部拼装低层快照结构。

---

## 2. 数据库模型（14 张核心表）

内置建表脚本按方言位于 `schema/{mysql,postgres,sqlite}/0001_init.sql`，可通过 `perm.SchemaSQL(dialect)` 导出审阅或由 `perm.Migrate(ctx, db, dialect)` 幂等执行。

| 表名 | 核心职责与关键设计 |
| :--- | :--- |
| `auth_app` | 应用主表，记录应用状态以及单调递增的元数据版本号 `revision` 与权限位图序号分配游标，为并发加锁与多级缓存失效提供定锚点 |
| `auth_subject_type` | 自定义主体类型配置表，定义各主体类型的 `contributor`（`PRINCIPAL` 或 `QUALIFIED`）语义 |
| `auth_role` | 应用内角色定义表，支持启停状态与 `is_super` 超级角色标识（启用态超级角色享有全部启用权限与全量数据范围及字段写权限） |
| `auth_user_role` | 用户与角色的多对多绑定关系表（按 `(app_code, role_code, user_id)` 建索引 `ix_user_role_role` 支撑按角色反查用户） |
| `auth_permission_group` | 可选的功能权限分组表，仅用于管理端两级分组视图（`GetPermissionGroupView`）展示；增删改不递增 `revision`，删除分组时自动清空下属权限的 `group_code` |
| `auth_permission` | 扁平功能权限表，支持可选的 `group_code` 分组归属与 `depends_on` JSON 数组（纯前端展示元数据），在应用内为每条权限分配单调且永不复用的整型 `perm_uid`（与 `bitmap.MaxPermUID` 对齐），支持紧凑位图存储 |
| `auth_permission_resource` | 权限附属资源表，统一管理 `API`（路由模式）、`BUTTON`（前端按钮）与 `FIELD`（受控字段）三类资源及 `meta_info` |
| `auth_grant` | 主体功能授权表，记录主体与权限的 `ALLOW` / `DENY` 授权关系，并冗余不可变 `perm_uid` 与覆盖索引 `ix_grant_runtime (app_code, subject, perm_uid, effect)` 消除运行时 `JOIN` |
| `auth_data_rule` | 数据权限规则定义表，包含 `scope_type` 与表达类型（`IN` / `CUSTOM`）及规则表达式 |
| `auth_permission_data_rule` | 功能权限与数据规则的绑定关系表，决定访问某权限或接口时需要叠加评估哪些数据规则 |
| `auth_grant_data_scope` | 主体在数据规则下的具体可见标识列表（含 `"*"` 全量通配哨兵存储约定） |
| `auth_grant_field_rule` | 主体在功能权限下对特定字段资源的裁决档位（`WRITE` / `READ` / `MASK` / `DENY`），建立复合索引 `ix_field_permission (app_code, permission_code, field_code)` 支撑删除字段资源时的精准清理 |
| `auth_menu` | 前端树形菜单结构表，支持 `sort_order`、`is_public` 公共标记及标准 JSON `meta` |
| `auth_menu_permission` | 菜单节点与功能权限的多对多可见性关联表 |

---

## 3. 多级缓存一致性与防击穿架构

系统在设计上假设 `L2` 分布式缓存可能出现短暂抖动、部分键失效或实例间版本号瞬时倒挂，围绕“**DB 为权威事实源、L1 按版本号隔离自愈、L2 尽量防穿透**”原则构建。

```
                   +-----------------------+
                   |        Client         |
                   +-----------+-----------+
                               |
          +--------------------+--------------------+
          | Admin Write (DB Tx Commit)              | Runtime Read (Session)
          v                                         v
+-------------------+                    +---------------------+
| 1. LockApp + Tx   |                    | 1. 解析版本 (ver)   |
| 2. IncrementRev   |                    |   L1 <- L2 <- DB    |
| 3. DB Commit      |                    +----------+----------+
+---------+---------+                               |
          | syncAfterCommit                         v
          | (WithoutCancel + Timeout)    +---------------------+
          v                              | 2. L1 Otter 缓存    |
+-------------------+                    | 按 (kind,app,rev)   |
| AtomicCache.Pub   | (成功/重试最多3次) | 分区加载元数据/路由 |
| 或降级 Del + 删键 |------------------->+---------------------+
+-------------------+                               |
          | 仍失败                                  v
          v                              +---------------------+
+-------------------+                    | 3. L2 缓存读取      |
| *CacheSyncError   |                    | ur: / role: / gr:   |
| RecoverCacheSync  |                    | 未命中: Lease 回源  |
+-------------------+                    +----------+----------+
                                                    |
                                                    v
                                         +---------------------+
                                         | 4. 回源单表覆盖索引 |
                                         | MCompareAndSet 回填 |
                                         +---------------------+
```

### 3.1 缓存分层与键设计

- **L1 进程内缓存（基于 `github.com/maypok86/otter/v2`）**：
  - 采用懒初始化，仅在首次发生运行时元数据加载时分配容量为 `LocalCacheCapacity`（默认 `1024`）的缓存实例。
  - 缓存键 `localKey{kind, app, rev}` 内含显式 `rev`，将应用的运行时静态元数据拆分为 6 类按需装载的分片：
    `kindCore`（合并应用状态、主体类型与权限字典，顺序查 2 表 + 收尾 1 次 `GetAppRuntime` 核验 `actualRev == rev`）、`kindRoutes`、`kindResources`、`kindFields`、`kindMenus`（L1 构建期经 `compileMenuRuntimeMeta` 一次性剔除禁用/断链/成环菜单、按 `(SortOrder, MenuCode)` 预排序并展平为先序紧凑数组）、`kindDataRules`。
  - 不再在进程内存维护 `latestRev` 状态机，直接依靠键内 `rev` 做隔离并在 DB 回源后、写入 L1 前核验 `actualRev == rev`，旧版本条目交由 `LocalCacheCapacity` 容量淘汰与 `LocalCacheTTL` 滑动过期（TTI）自然淘汰；在 `DeleteApp`、`SyncCache` 中直接全量清理该应用 L1 条目（`evictLocalCache(appCode)`），在 `resolveLatestRevision` 检测到版本回退（`latestRev < observedRev`）或读取/`SyncCache` 遇到 `ErrNotFound` 时同样全量驱逐该应用 L1。未配置 L2 `Cache` 时，`Runtime` 仍直接以极轻量的版本查询校验 L1 有效性。当 `SyncCache` 发现应用已在数据库中删除（`ErrNotFound`）时，同步驱逐该应用的全部 L1 条目并删除 L2 `ver:{appCode}` 键。
- **L2 分布式缓存键空间（`cache.go`）**：
  - **版本键**：`ver:{appCode}` —— 存储应用当前 `revision` 十进制表示；
  - **角色状态键**：`role:{appCode}:{roleCode}` —— 存储单字节明文状态（`'0'` 不存在或禁用负缓存、`'1'` 启用普通角色、`'2'` 启用超级角色），与 20 字节租约令牌天然互斥；角色增删启停不再触发全局 `revision` 变更与 L1 重建，仅精准 `DEL` 对应 `role:` 键；
  - **用户角色键**：`ur:{appCode}:{userID}` —— 使用逗号分隔的纯明文 UTF-8 角色串缓存用户绑定的角色列表（空列表存为空字符串 `""` 作为负缓存，`validateRoleCode` 禁止 `role_code` 包含 `,` 与控制字符，确保无分隔符注入且与租约令牌数学互斥）；
  - **主体授权键**：`gr:{appCode}:{subject.Type()}:{subject.Key()}` —— 直接存储 `internal/bitmap` 编解码产生的紧凑字节流（包含 `ALLOW` 紧凑位图与有序 `DENY` `perm_uid` varint 列表），不携带版本号以避免元信息变更导致全量 `gr:` 键空间膨胀，而由写入侧变更定向 `DEL` 清理与回源重算保障一致性。由于 `validateAppCode` 禁止 `appCode` 包含 `:` 与空白字符且 `Subject.Valid` 保证 `subject.Type()` 不含 `:`，四类明文键在数学上严格无跨应用碰撞；
  - 若使用 `rediscache.New(rdb, prefix)`，上述逻辑键外层统一追加自定义命名空间前缀（默认 `"perm:"`）。

### 3.2 `rediscache` 多拓扑与并发安全原语

- **Cluster 原生友好与严格 TTL 校验**：单键读写删走直连快路径；批量操作统一按 `pipelineBatchSize = 500` 条分批下发——当底层 `redis.UniversalClient` 为 `*redis.Client` 时使用原生批量 `MGET` / `DEL`，当接入 `ClusterClient` 或环状客户端等分片拓扑时自动切换为 `Pipeline` 逐键执行，规避 `CROSSSLOT` 错误。`MCompareAndSet` / `MCompareAndDel` 批量流水线优先执行 `EvalSha`，遇到 `NOSCRIPT`（含 KVRocks 等带 `ERR ` 前缀响应）自动降级 `Eval` 重试。写入入口（`Set` / `MSet` / `MSetNX` / `MCompareAndSet`）对负数 TTL（含 `redis.KeepTTL = -1`）执行快速失败拦截并返回 `perm.ErrInvalid`，`0` 表示不过期，`(0, 1ms)` 向上取整为 `1ms`。
- **单调版本发布（`AtomicCache.Publish`）**：通过单 Key Lua 脚本比较十进制数值大小，仅当新版本大于现有值或旧值损坏时才原子覆写并设置 `24h` 兜底过期时间，彻底杜绝并发写入乱序导致版本回退，同时防止僵尸版本键永久残留。对于未实现 `AtomicCache` 的基础外部缓存，写路径自动降级为删除 `ver:{app}` 键。
- **防脏填租约（`AtomicCache` 条件原语）**：利用 4 字节头 `0xff, 0xff, 0xff, 0x01`（对应 `uvarint(4194303)`，大于 `bitmap.MaxPermUID` 对应的 `maxBitmapBytes` 且非合法 UTF-8）+ 16 字节随机 nonce 作为租约令牌，与一切正常业务缓存字节流（`ur:` 逗号 UTF-8 串、`role:` 单字节状态码与 `gr:` 位图）**数学互斥**。进程内 `singleflight`（`LoadTimeout`）仅作用于低基数的应用级 `ver:` 与 L1 元数据；高基数的 `ur:` / `role:` / `gr:` 未命中 L2 后直接沿调用方 `ctx` 回源 DB，回源前对未持租的缺失键以 `MSetNX` 占锁（默认 `LeaseTTL = 4s`；若首包或补查 `MGet` 已观测到他人租约令牌则跳过必败的 `MSetNX` 与本次缓存回填，仅回源 DB），DB 回源成功后使用 `MCompareAndSet` Lua 原子比对令牌回填——若回填期间有并发管理写操作触发了 `DEL` 清理该键，令牌比对失败，自动放弃回填脏数据；若回源中途出错则在调用方 `ctx` 仍有效时通过 `MCompareAndDel` 同步退租（单次上限 `200ms`，不派生后台协程；若调用方 `ctx` 已取消或超时则直接跳过退租交由 `LeaseTTL` 自然过期兜底），退租失败则上报 `EventLeaseReleaseFail`。对于未实现 `AtomicCache` 的基础外部缓存，回源跳过租约并直接 `Set`/`MSet`。

### 3.3 写后同步韧性与版本自愈

1. **防上游超时污染与重试退避（`admin.go` `syncAfterCommit`）**：数据库事务提交后同步缓存时使用 `context.WithoutCancel(ctx)` 配合 `Options.CacheSyncTimeout`（默认 `3s`）构造独立上下文，在最高 `3` 次尝试（退避 `0`、`10ms`、`30ms`，仅在退避等待完成准备进入第 2/3 次重试时触发 `EventCacheSyncRetry`）内完成版本发布与 `role:` / `ur:` / `gr:` 分片键清理（`deleteCacheKeysChunked` 仅保留尚未删成功的剩余键；`DeleteApp(Force)` 并将 `ver:{appCode}` 置首优先删除，`DeleteRole` 将 `role:` 键置首优先删除）。若仍失败则返回携带待补偿信息的 `*CacheSyncError`（`Unwrap` 链包含 `ErrCacheUnavailable`），业务侧可调用 `Client.RecoverCacheSync(ctx, err)` 或 `AppClient.RecoverCacheSync(ctx, err)` 精确补齐。
2. **读路径抗滞后与并发变更重试**：
   - 当检测到控制平面版本变更导致的并发冲突时，触发单次请求内置重试（`maxRevisionRetries = 2`），仍不匹配返回 `ErrConcurrentChange`。
   - **抗 L1 滞后设计**：读取 `gr:` 回源 DB 装载时，直接通过 `auth_grant` 覆盖索引 `ix_grant_runtime` 读取冗余存储的不可变 `perm_uid`，不依赖可能滞后的本地 `L1` 版本映射，且彻底消除运行时跨表 `JOIN`。
   - **自愈机制**：发现版本键内容损坏（触发 `EventCacheCorrupt`）或缓存版本高于数据库真实版本（触发 `EventCacheVersionMismatch`）时，引擎自动清理异常键并以数据库为准重新计算。

---

## 4. 运行时求值与内存布局优化

### 4.1 两阶段求值解耦与无锁 SQL I/O

在 `Runtime` 与 `Session` 入口统一采用“首包 `MGET` 合并 + `coreRuntimeMeta` + 路由前置短路 + 两阶段求值解耦”设计，并通过不可变快照（`expandedState` / `evalState`）最小化互斥锁持有区间：

1. **首包 `MGET` 合并与主体展开阶段（`fetchRevisionWithPrefetch` -> `ensureExpandedLocked` -> `expandSubjects`）**：当传入主体包含 `USER` 或 `ROLE` 时单次 `MGET` 合并拉取 `[ver:{app}, ur:{app}:u..., role:{app}:r...]`（否则退化为单键 `GET ver:{app}`；即便 `ver:` 未命中或损坏触发 `loadRevisionFromStore` 回源，仍继续复用本次顺带拉回的 `ur:` / `role:` 预取结果，避免额外 `MGET`），装载单一 `kindCore` 核心快照；`GlobalData*` 仅解析 `ur:` 与 `role:` 展开有效角色与超管标志，**不读取任何 `gr:` 功能位图**；`CheckAPI` / `AuthorizeAPI` 拿到 `kindCore` 后若应用已禁用或路由未命中/挂载权限全禁用则直接短路返回（跳过 `ur:`/`role:`/`gr:` 回源与第 2 次 `MGET`）。
2. **合包 `MGET` 与位图求值阶段（`evalState` -> `expandAndBuildEvaluation` / `buildEvaluation`）**：在尚未展开时直接合并待查的 `role:` 与候选 `Qualified` 主体的 `gr:` 为单次 `MGET`（保持常规鉴权热路径仍为 2 次 Redis RTT，直传超管或禁用角色在首包即可短路省去第 2 次 `MGET`）；先解析 `role:` 判定超管与过滤禁用角色（超管直接短路、禁用角色丢弃对应 `gr:` 且均不回源 DB），再合并有效 `Qualified` 主体的 `ALLOW`/`DENY` 位图生成不可变快照缓存于当前 `Session` 实例内，并同步填充展开态供同会话后续 `GlobalData*` 直接复用。
3. **快照获取与下游 SQL 查询解耦（`retrySession`）**：`Session.mu` 仅在读取或构建上述不可变快照期间短暂持有，在进入 `DataScopes`、`CheckData`、`CheckDataBatch`、`CheckSingleInData`、`FieldAccess`、`GlobalDataScopes`、`GlobalDataScope`（`Scope` / `Check` / `CheckBatch`）等未缓存数据库查询前立即释放锁，消除同会话并发查询的串行阻塞；若下游遇到 `ErrConcurrentChange` 触发自动重试，`APIDecision` 还会通过 `evalPerms` 基于新版本路由表重新解析命中权限集合。

### 4.2 主体贡献语义、路由预编译与数据/字段合并规则

- **主体贡献语义（`Principal` 与 `Qualified`）**：
  - 在 `buildEvaluation` 构建功能位图时：配置为 `Principal` 的主体类型（如组织/部门属性主体 `DEPT`）被过滤出功能位图计算集合；而 `Qualified`（默认主体类型，内置 `USER` 与 `ROLE` 均为此行为）的主体则参与 `ALLOW` 与 `DENY` 位图合并——合并所有 `Qualified` 主体的 `ALLOW` 位图并由任意 `Qualified` 主体上的 `DENY` 位图按位清除（`DENY` 优先）。将已有主体类型切换为 `Principal`（通过 `SetSubjectType` 或 `ImportConfig` / `ImportYAML` / `ImportJSON`）时，事务内自动清理该类型下的存量 `auth_grant` 功能授权并失效对应 L2 `gr:` 缓存，同时保留数据范围与字段授权。
  - 在收集权限绑定数据规则或字段权限的贡献主体列表（`contributors`）时：配置为 `Principal` 的主体无条件纳入贡献列表；`Qualified` 主体仅当其自身 `ALLOW` 位图明确持有该功能权限 `uid` 时纳入。而在全局/代码直控数据权限路径（`GlobalData*`）下，规则定义与求值模式解耦：刻意忽略 `auth_permission_data_rule` 绑定关系与 `SubjectType.Contributor` 过滤，直接合并所有展开后的有效主体（需按功能权限隔离角色数据范围时由调用方选用 `APIDecision` 或 `Session.Permission`）。
  - 若请求展开结果命中启用态的 `IsSuper` 角色（`eval.super == true`）：跳过 `gr:` 位图拉取与 `Principal` 过滤，对所有启用权限直接判定为放行，对已绑定启用规则/全局规则视为全量数据权限，对启用权限下已启用的定义字段视为 `Write`。
- **API 路由预编译与决策语义（`route.go` 与 `APIDecision`）**：
  - 将应用下所有已定义 `API` 资源（含禁用项）的路径自动识别并规整为 Go `http.ServeMux` 支持的路由模式（`Method Path` 或省略 Method 的通用 `Path`）：自动将 Colon 风格（`:id` / `*path`）转为 Brace 风格（`{id}` / `{path...}`），在单条路由与应用级双重拦截 Brace/Colon 混用；权限路由一律不做尾斜杠子树前缀匹配，所有 `/` 结尾路径自动补 `{$}` 精准注册并禁止显式手写 `{$}`。运行时按 `http.ServeMux` 语义基于原始转义路径（`r.URL.EscapedPath()`，通过 `isCleanRoutePath` 与 `canonicalRawPath` 保持转义段边界与非 RFC 3986 字符编码）利用静态段优先匹配与 `routeURLPool` 对象池复用执行路由匹配；仅对 `Enabled` 资源挂载权限编码，从而使被临时禁用的具体路由呈 fail-closed 行为（`Matched() == true && Allowed() == false`，既不被误判为未纳管公共路由放行，也不会降级落入更宽泛的通配路由）。需注意：复用 `http.ServeMux.Handler` 时，若同应用同时注册宽泛多段通配（如 `GET /{path...}`）与更具体的尾斜杠/深层通配路由（如 `GET /orders/` 或 `GET /orders/{rest...}`），请求无尾斜杠路径 `GET /orders` 会触发 `ServeMux` 内置重定向返回 `*http.redirectHandler`，从而表现为 `Matched() == false`（由业务层遵循标准重定向至 `/orders/` 再鉴权，或显式注册 `GET /orders`）。`APIDecision` 的 `MatchedPermissions()` 自动过滤为启用态权限，并提供 `Session()` 访问器便于中间件注入上下文。
  - 同一路由关联多个权限编码时在注册期自动聚合到同一 `apiRouteHandler`；路由冲突或语法无效将在配置写入期（`CreateResource` / `ImportConfig` / `ImportYAML` / `ImportJSON`）通过 `buildRouteEntries` 预先拦截，并通过 `stripRegisteredLocations` 对 `net/http` 返回的内部注册位置信息执行脱敏；`CheckAPI` 与 `AuthorizeAPI` 均先经 `prepareAPIRequest` 单次规范化与校验，其中 `CheckAPI` 走无 `APIDecision` 分配快路径。
- **菜单树预编译与线性裁剪（`menutree.go`）**：
  - `kindMenus` 在 L1 装载期由 `compileMenuRuntimeMeta` 完成禁用/断链/成环菜单过滤与同级 `(SortOrder, MenuCode)` 预排序并按先序展平为紧凑数组（保证 `parentIdx < i`）。运行期 `buildMenuTree` 通过“逆序传播可见性与直接子节点计数 + 正序单次 `MenuNode` arena 与三下标容量锁定 `ptrSlab` 组装”在两次线性遍历内完成裁剪与隔离克隆，避免每次请求重复建 map、判环与排序。
- **数据范围评估优化（`runtime_scope.go`、`runtime_policy.go` 与 `store_sql_grant.go`）**：
  - 对于批量对象校验（`CheckDataBatch` / `GlobalDataScope.CheckBatch`），引擎自动校验并去重 `scopeIDs`（拒绝首尾空白、空串与 `"*"`），首分片附带 `"*"` 构造 `AND scope_id IN ("*", ...)`（单批次 `scopeIDs` 上限 `scopeBatchCap = queryBatchSize - 1`），后续分片仅下推具体 `scopeID`；对于单规则批量校验，一旦命中 `"*"` 全量通配即刻短路返回，无需继续扫描后续分片。
  - `DataScope.IsCustom()` 标识需交由业务层解释的 `CUSTOM` 表达式规则，且 `DataScope.IsEmpty()` 对 `CUSTOM` 规则固定返回 `false`，防止调用方误将未携带离散 `IDs` 的 `CUSTOM` 规则判为空权限。`CheckSingleInData` 用于精确匹配路由或单权限仅绑定了**恰好一个启用的 `IN` 规则**的高频场景（仅统计启用的 `IN` 规则，不等于 1 时显式返回 `ErrNotSingleInRule`）；而指定规则点查（`CheckData` / `CheckDataBatch` / `GlobalDataScope.Check` / `GlobalDataScope.CheckBatch`）遇到 `CUSTOM` 规则时显式返回 `ErrCustomRule`。
- **字段裁决语义（`Session.fieldAccess` 与 `APIDecision.FieldAccess`）**：
  - 单权限内部（`PermissionScope.FieldAccess` / `Session.fieldAccess` 单权限路径）：仅保留在 `fieldsByPerm[permCode]` 中已启用的字段定义；遍历全部有效贡献主体上的字段授权，只要存在任意 `FieldDeny` 即从该权限结果中删除该字段（单权限内拒绝优先），其余效果取最高档位（`Write > Read > Mask`）。
  - 跨权限合并（`APIDecision.FieldAccess` / `Session.fieldAccess` 多权限路径）：遍历本次 API 命中的每个已放行权限并分别裁决其字段权限，同一字段在多个结果间取最高可见档位（`Write > Read > Mask`）；当某字段在所有覆盖权限中均被拒绝（从而在各权限内部结果中均被删除）时，最终结果中不包含该字段（`IsVisible == false`）。
