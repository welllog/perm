# perm

`github.com/welllog/perm` 是一个面向 Go 服务的多应用权限引擎，基于 Go 标准库 `database/sql` 与多级缓存架构实现 **多应用隔离 RBAC + 多类型主体授权 + API 路由鉴权 + 数据范围过滤 + 字段级权限控制 + 菜单树裁剪 + YAML 声明式导入导出**。

---

## 核心特性

- **极简依赖与扁平单包 API**
  - 持久化直接使用 Go 标准库 `*sql.DB`（内置 `MySQL`、`Postgres`、`SQLite` 三方言 SQL 适配与建表 DDL），不绑定 GORM 或特定驱动。
  - 核心包 `perm` 仅依赖 `github.com/maypok86/otter/v2`、`github.com/welllog/golib`、`golang.org/x/sync`、`gopkg.in/yaml.v3`；可选子包 [`rediscache/`](rediscache/) 封装 `go-redis/v9`（不导入 `perm/rediscache` 的调用方编译期零引入），重型集成测试隔离在独立子模块 [`tests/`](tests/) 中。
- **多应用隔离与多类型主体模型**
  - 按 `appCode` 完全隔离权限体系、角色、数据规则、菜单与运行版本 `revision`（`appCode` 不允许包含 `:` 或空白字符，`roleCode` 不允许包含 `,`）。
  - 内置 `perm.User(id)`、`perm.Role(code)` 与任意自定义主体 `perm.Sub(kind, key)`；`USER` 自动展开启用的已绑定角色及 `IsSuper` 超级角色。
  - 通过 `SetSubjectType` 配置自定义主体类型的 `Contributor` 贡献语义：
    - `perm.Qualified`（默认主体语义，内置 `USER` 与 `ROLE` 均属此类）：可独立参与功能权限（`ALLOW`/`DENY`）授予，并在持有对应权限或作为贡献主体时参与数据范围与字段策略。
    - `perm.Principal`（上下文身份/属性主体，如部门、租户、区域）：不参与功能权限位图授予，但在每次数据范围评估与字段权限评估中始终作为贡献主体生效。将已有主体类型切换为 `perm.Principal`（通过 `SetSubjectType` 或 `ImportConfig` / `ImportYAML` / `ImportJSON`）时会自动清理该类型下的存量功能授权并失效对应 `gr:` 缓存，同时保留数据范围与字段授权，并继续允许幂等撤销（`RemovePermissionGrants` 或空 `SetPermissionGrants`）。
- **功能权限与多端决策**
  - 采用扁平功能权限模型，支持可选的权限分组（`group_code` + `auth_permission_group`）与依赖元数据（`depends_on`，纯前端展示元数据）、`ALLOW` / `DENY` 授权效果（`DENY` 优先），以及纯 `ALLOW` 场景简化授权接口（`SetAllowPermissions` / `AddAllowPermissions` / `GetAllowPermissions` / `AllowGrants` / `DenyGrants`）；管理端提供两级分组视图（`GetPermissionGroupView`）与多级菜单权限树视图（`GetMenuPermissionTree`）。
  - 同一权限可挂载多种附属资源：`API`（自动识别 `/orders/{id}` 与 `/orders/:id`、`/files/{path...}` 与 `/files/*path` 两种路由风格，同应用内禁止混用；允许省略 HTTP Method；尾斜杠一律精准匹配且禁止手写 `{$}`；运行时 `CheckAPI` / `AuthorizeAPI` 的 `path` 须传入 `r.URL.EscapedPath()`）、`BUTTON` 与 `FIELD`。
- **请求级快照 `Session` 与高频无锁并发复用**
  - 通过 `Session` 在单次请求生命周期内对齐应用 `revision` 并生成不可变授权快照；互斥锁仅在获取/构建快照瞬间持有，后续 `DataScopes`、`FieldAccess`、`CheckDataBatch` 等数据库查询期间完全释放锁，支持同请求内多协程并发求值。
- **细粒度数据范围权限（支持双模式）**
  - **权限绑定模式**：支持将数据规则绑定到功能权限下（`IN` 集合过滤，支持 `perm.AllDataScope()` 全量通配，底层以 `"*"` 哨兵存储且禁止直接传入 `DataScopeIDs("*")`；以及交由业务解析表达式的 `CUSTOM` 规则，可通过 `DataScope.IsCustom()` 识别，`IsEmpty()` 对 `CUSTOM` 规则始终返回 `false`），通过 `APIDecision` / `Session.Permission(code)` 按功能权限门禁与主体 `Contributor` 贡献语义做多角色隔离。
  - **全局/业务代码直控模式**：通过 `Session.GlobalData(ruleCode)`、`Session.GlobalDataScopes(ctx, ruleCodes...)` 以及 `Runtime` / `AppRuntime` 上的 `GetGlobalDataScope`、`GetGlobalDataScopes`、`CheckGlobalData`、`CheckGlobalDataBatch` 按规则直接查询或点查数据权限——**不依赖权限绑定、忽略主体 `Contributor` 类型、不加载功能权限位图**，直接合并展开后的全部有效主体（尊重启用态 `IsSuper` 角色），同一条数据规则也可按需在两种模式间自由切换或并存。
- **字段级访问控制**
  - 支持 `Write` > `Read` > `Mask` > `FieldDeny` 四档效果：
    - 同一权限内部叠加多贡献主体的字段授权时：`FieldDeny` 在该权限内直接覆盖其他档位并隐藏该字段；非 `FieldDeny` 档位之间取最高可用效果（`Write > Read > Mask`）。
    - `APIDecision.FieldAccess` 跨多个已生效的命中权限合并同一字段时，取所有放行该字段的命中权限中的最高可见档位；仅当没有任何命中权限对该字段授予可见档位时才从结果中隐藏。
- **前端菜单树裁剪与类型安全元数据**
  - 基于用户实际生效权限自动裁剪菜单树（无可见叶子权限的纯父节点自动剪枝，`IsPublic: true` 节点直通），提供专用元数据包装类型 `MenuMetaJSON` / `ResourceMetaJSON`、标准基座 `MenuMeta` / `FieldMeta` 以及编解码函数 `EncodeMenuMeta` / `DecodeMenuMeta[M]` / `DecodeMenuTree[M]` / `EncodeResourceMeta` / `DecodeResourceMeta[M]`。
- **声明式配置与故障自愈缓存**
  - 公开 `AppConfig` 结构体支持 `ImportConfig` / `ExportConfig`，并提供 `ImportYAML` / `ExportYAML` 与 `ImportJSON` / `ExportJSON` 编解码封装（默认带删除保护 `ImportOptions{AllowDelete: false}`）。
  - L1（`otter/v2` 本地内存）+ L2（可选 `perm.Cache` / `perm.AtomicCache`）协同，事务提交后自动带超时与退避重试发布版本，配合 `RecoverCacheSync` 与 `OnEvent` 提供生产级可观测性与补偿能力。

---

## 模块结构

| 包 / 模块路径 | 说明 | 核心依赖 |
| :--- | :--- | :--- |
| `github.com/welllog/perm` | 根模块核心包：控制平面 `Admin`、运行时平面 `Runtime`/`Session`、SQL 方言存储、内置 DDL `schema/`、位图编解码 `internal/bitmap` | `otter/v2`, `golib`, `golang.org/x/sync`, `yaml.v3` |
| `github.com/welllog/perm/rediscache` | 根模块可选子包：Redis 分布式缓存适配器，支持单机、Sentinel 与 Redis Cluster，实现 `Cache` 与 `AtomicCache`（未导入时编译期零引入） | `go-redis/v9` |
| `github.com/welllog/perm/tests` | 独立测试子模块：集成测试、SQL 代理验证、MySQL/Postgres 冒烟测试、基准测试套件 | `go-sqlite3`, `go-sql-driver/mysql`, `pgx/v5`, `testify` |

---

## 快速上手

### 1. 安装依赖

需要 **Go 1.26.2+**（详见 `go.mod`）：

```bash
go get github.com/welllog/perm
```

### 2. 数据库迁移与初始化客户端

库内已嵌入 `MySQL 8.4+`、`PostgreSQL 16+` 与 `SQLite` 的建表脚本（使用 `SQLite` 时请勿在 DSN 中设置 `_txlock=immediate`，以免导出只读事务阻塞并发写入）：

```go
package main

import (
	"context"
	"database/sql"
	"log"

	"github.com/redis/go-redis/v9"
	"github.com/welllog/perm"
	"github.com/welllog/perm/rediscache"
	// 按业务需要引入对应 database/sql 驱动，例如 go-sql-driver/mysql、pgx/v5/stdlib 或 go-sqlite3
)

func main() {
	ctx := context.Background()

	// 1. 由业务自行创建并配置连接池的 *sql.DB
	// MySQL 务必开启 parseTime=true；如需数据库 DATETIME 字面量也为本地时区（如北京时间），请同步配置 loc=Local 或 loc=Asia%2FShanghai
	db, err := sql.Open("mysql", "user:pass@tcp(127.0.0.1:3306)/auth?parseTime=true&loc=Local")
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()

	// 2. 执行内置建表脚本（也可用 perm.SchemaSQL(perm.MySQL) 导出后纳入业务自己的迁移流水线）
	if err := perm.Migrate(ctx, db, perm.MySQL); err != nil {
		log.Fatal(err)
	}

	// 3. 可选 Redis 分布式缓存（支持单机/哨兵/Cluster；Cache 为 nil 时仅启用本地 L1 缓存）
	rdb := redis.NewClient(&redis.Options{Addr: "127.0.0.1:6379"})
	l2 := rediscache.New(rdb, "perm:")

	// 4. 构建并发安全的 Client 门面
	client, err := perm.New(perm.Options{
		DB:      db,
		Dialect: perm.MySQL,
		Cache:   l2,
		// Location: time.Local, // 时间戳读写时区，省略时默认使用 time.Local
		OnEvent: func(ev perm.Event) {
			log.Printf("perm event kind=%s app=%s err=%v", ev.Kind, ev.AppCode, ev.Err)
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
}
```

### 3. 控制平面建模与授权（`Admin` / `AppClient`）

对于跨应用操作（如创建应用、全量配置导入）使用 `client.Admin()`；面向单个应用的所有管理与运行时操作可通过 `app := client.App("shop")` 绑定，简化 `appCode` 传递：

```go
// 创建应用
if err := client.Admin().CreateApp(ctx, perm.CreateAppInput{
	AppCode: "shop",
	AppName: "电商后台",
}); err != nil {
	log.Fatal(err)
}

app := client.App("shop")
admin := app.Admin()

// 1. 可选：配置自定义主体类型贡献语义
//    perm.Principal：如部门仅作为数据范围/字段授权的贡献主体，不单独授出功能权限
//    perm.Qualified：如允许自定义主体直接授出功能权限
err = admin.SetSubjectType(ctx, perm.SubjectTypeInput{
	SubjectType: "DEPT",
	Contributor: perm.Principal,
})

// 2. 创建角色、功能权限与 API/FIELD 附属资源
err = admin.CreateRole(ctx, perm.CreateRoleInput{RoleCode: "auditor", RoleName: "订单审计员"})
err = admin.CreatePermissions(ctx, []perm.CreatePermissionInput{
	{PermissionCode: "orders:view", PermissionName: "查看订单"},
	{PermissionCode: "orders:export", PermissionName: "导出订单"},
})
err = admin.CreateResource(ctx, perm.CreateResourceInput{
	PermissionCode: "orders:view",
	ResourceType:   perm.API,
	ResourceKey:    "GET /orders/{id}",
})
// 字段元数据与菜单元数据可使用标准基座 perm.FieldMeta / perm.MenuMeta（支持匿名嵌入扩展）
fieldMeta, err := perm.EncodeResourceMeta(perm.FieldMeta{
	Label:    "买家手机号",
	MaskRule: "phone",
})
err = admin.CreateResource(ctx, perm.CreateResourceInput{
	PermissionCode: "orders:view",
	ResourceType:   perm.Field,
	ResourceKey:    "buyer_phone",
	MetaInfo:       fieldMeta,
})

type AppMenuMeta struct {
	perm.MenuMeta
	KeepAlive bool `json:"keep_alive,omitempty"`
}
menuMeta, err := perm.EncodeMenuMeta(AppMenuMeta{
	MenuMeta:  perm.MenuMeta{Path: "/orders", Icon: "shopping-cart"},
	KeepAlive: true,
})
err = admin.CreateMenu(ctx, perm.CreateMenuInput{
	MenuCode: "order_list",
	MenuName: "订单列表",
	Meta:     menuMeta,
})
err = admin.SetMenuPermissions(ctx, "order_list", []string{"orders:view"})

// 3. 创建数据规则并与功能权限绑定
err = admin.CreateDataRule(ctx, perm.CreateDataRuleInput{
	RuleCode:       "stores",
	RuleName:       "门店范围",
	ScopeType:      "STORE",
	ExpressionType: perm.In,
})
err = admin.SetPermissionDataRules(ctx, "orders:view", []string{"stores"})

// 4. 为用户分配角色、授予功能权限、数据范围与字段级权限
// （Admin / AppAdmin 亦提供 GetRole、GetPermissionGroup、GetPermission、GetResource、GetMenu、GetDataRule 单对象精确读取，
// 以及 GetPermissionGroupView 两级分组视图、GetMenuPermissionTree 多级菜单权限树视图）
err = admin.SetUserRoles(ctx, "u1", []string{"auditor"})
// 纯 ALLOW 场景可直接使用 SetAllowPermissions / AddAllowPermissions / GetAllowPermissions
err = admin.AddAllowPermissions(ctx, perm.Role("auditor"), []string{"orders:view"})
err = admin.SetDataScopes(ctx, perm.Role("auditor"), "stores", perm.DataScopeIDs("s1", "s2"))
err = admin.SetFieldGrants(ctx, perm.Role("auditor"), "orders:view", perm.FieldAccess{
	"buyer_phone": perm.Mask,
})

// 如对同一主体或用户授予 DENY，DENY 将覆盖 ALLOW（亦可用 perm.DenyGrants(...) 构造）；也可通过 RemovePermissionGrants 精确回收
err = admin.AddPermissionGrants(ctx, perm.User("u1"), perm.DenyGrants("orders:export"))
```

### 4. 运行时鉴权（推荐请求级 `Session`）

在 HTTP/gRPC 中间件入口为当前请求创建 `Session` 并注入 `context.Context`，同一请求下游的所有处理器可直接共享已对齐版本的授权状态，避免重复查询数据库或重复解码位图：

```go
// 中间件：创建 Session 并绑定到 ctx
sess := app.Runtime().NewSession(perm.User("u1"), perm.Sub("DEPT", "sales"))
ctx = perm.WithSession(ctx, sess)

// 下游 Handler：从 ctx 获取（或在无中间件兜底时回退直接查询）
if s, ok := perm.SessionFromContext(ctx); ok {
	// 1. 一站式 API 路由鉴权，返回包含路由命中状态、数据范围与字段裁剪入口的 *APIDecision
	//    path 须为不含 query/fragment 的原始转义路径（如 r.URL.EscapedPath()），勿传已解码的 r.URL.Path
	dec, err := s.AuthorizeAPI(ctx, "GET", "/orders/1001")
	if err != nil {
		return err
	}
	if !dec.Matched() {
		// 路由未注册（可按业务策略返回 404 或放行公共路由）
		return nil
	}
	if !dec.Allowed() {
		// 路由已注册但当前主体无可用权限（403 Forbidden）
		return nil
	}
	// 如在中间件直接通过 app.Runtime().AuthorizeAPI 创建决策，可通过 dec.Session() 取出底层 Session：
	// ctx = perm.WithSession(ctx, dec.Session())

	// 校验单条记录的数据范围（"stores" 规则下 s1 是否在授权范围内）
	okStore, err := dec.CheckData(ctx, "stores", "s1")
	// 当命中权限恰好只绑定了一个启用的 IN 规则时，可直接省略 ruleCode：
	okSingle, err := dec.CheckSingleInData(ctx, "s1")
	// 批量列表页场景会按去重后的 scopeID 切片直接下推 SQL，避免全量加载海量 scope：
	allowedMap, err := dec.CheckDataBatch(ctx, "stores", []string{"s1", "s2", "s3"})

	// 获取融合后的字段权限决策
	fields, err := dec.FieldAccess(ctx)
	if fields.NeedMask("buyer_phone") {
		// 对 buyer_phone 脱敏展示
	}
	_, _, _, _ = okStore, okSingle, allowedMap, err

	// 2. 基于特定功能权限继续校验按钮/数据/字段
	canExport, err := s.Permission("orders:export").Allowed(ctx)
	_, _ = canExport, err

	// 3. 全局/业务代码直控模式的数据范围查询与校验（不做功能权限门禁，忽略权限绑定与 Contributor 类型，不加载功能权限位图）
	storeScope, err := s.GlobalData("stores").Scope(ctx)
	inStore, err := s.GlobalData("stores").Check(ctx, "s1")
	// 批量查询多条已创建且启用的数据规则（任一规则不存在或已禁用时整批返回 perm.ErrNotFound）
	multiScopes, err := s.GlobalDataScopes(ctx, "stores")
	_, _, _, _ = storeScope, inStore, multiScopes, err
}

// 单次轻量化调用（内部同样基于一次快照完成计算）
allowed, err := app.Runtime().CheckPermission(ctx, "orders:view", perm.User("u1"))
menuTree, err := app.Runtime().GetMenuTree(ctx, perm.User("u1"))
storeScope, err := app.Runtime().GetGlobalDataScope(ctx, "stores", perm.User("u1"), perm.Sub("DEPT", "sales"))
inStore, err := app.Runtime().CheckGlobalData(ctx, "stores", "s1", perm.User("u1"), perm.Sub("DEPT", "sales"))
_, _, _, _, _ = allowed, menuTree, storeScope, inStore, err
```

---

## 生命周期管理与缓存运维

### 主体清理与强制删除应用

当用户离职、自定义主体销毁或整个应用下线时，可原子清理全部残余角色绑定与各类授权记录，并精准失效对应缓存：

```go
// 清理已注销非角色主体的所有关联绑定与授权记录（USER 还会级联清理 auth_user_role）
err := app.Admin().PurgeSubject(ctx, perm.User("u1"))

// 删除应用（存在配置数据时默认受保护返回 perm.ErrProtected，Force: true 将原子级联清除）
err = app.Admin().Delete(ctx, perm.DeleteOptions{Force: true})
```

> **大规模场景运维提示**：
> - `DeleteApp(Force: true)` 面向中小规模应用；若存在大规模在线流量，建议先 `SetAppStatus(Disabled)` 立即阻断访问；若后续计划复用同一 `appCode` 重建应用，请先确保完成 `*CacheSyncError` 补偿并等待超过 `LocalCacheTTL`。
> - `DeleteRole(Force: true)` 在单事务内级联清理绑定与授权；若单角色绑定数万以上用户，建议先调用 `SetRoleStatus(Disabled)` 阻断运行时权限，再通过 `PageRoleUsers` + `RemoveRoleUsers` 分批解绑后删除。

### 缓存同步失败处理与外部写库补偿

`Admin` 控制平面方法在数据库事务提交成功后，会脱离调用方取消信号（基于 `context.WithoutCancel(ctx)` 与 `Options.CacheSyncTimeout`），自动进行最多 3 次退避重试（`0`、`10ms`、`30ms`）以发布最新版本或清理受影响缓存键：

- 当缓存仍暂时不可用时，方法返回 `*perm.CacheSyncError`（其内部 `Err` 链同时包装 `perm.ErrCacheUnavailable`），提示**数据库已成功提交，不应重试写库**；
- 业务可直接调用 `client.RecoverCacheSync(ctx, err)` 或 `app.RecoverCacheSync(ctx, err)` 执行幂等补偿：

```go
err := admin.SetUserRoles(ctx, "u1", []string{"auditor"})
if err != nil {
	var syncErr *perm.CacheSyncError
	if errors.As(err, &syncErr) {
		// 可立即同步重试、写入补偿队列，或使用 RecoverCacheSync 一键恢复
		if recErr := app.RecoverCacheSync(ctx, err); recErr != nil {
			log.Printf("cache sync compensation deferred: %v", recErr)
		}
	} else {
		return err
	}
}
```

若通过外部后台脚本或迁移工具直接改写了数据库中的配置/授权数据，也可主动触发同步、版本推进或精准失效：

- `client.SyncCache(ctx, appCode)` / `app.SyncCache(ctx)`：对齐数据库 `revision` 并补发（或失效）到分布式缓存，同时驱逐本机 L1 元数据缓存（若应用已在数据库中删除，则自动驱逐本地 L1 并删除 L2 `ver:` 版本键）；
- `client.Admin().BumpRevision(ctx, appCode)` / `app.Admin().BumpRevision(ctx)`：显式递增数据库 `revision` 并发布到分布式缓存，强制全集群节点刷新该应用的 L1 元数据缓存（例如外部改写静态表，或修改了不自动递增版本的规则展示文案后希望 `DataScope.Rule` 立即生效）；
- `client.InvalidateRolesCache(ctx, appCode, roleCodes...)` / `app.InvalidateRolesCache(ctx, roleCodes...)`：精准失效角色状态缓存（因角色启停/删除已与 `revision` 解耦，外部直接改写 `auth_role` 表时需调用此方法刷新）；
- `client.InvalidateUserRolesCache(ctx, appCode, userIDs...)` / `app.InvalidateUserRolesCache(ctx, userIDs...)`：精准失效用户角色缓存；
- `client.InvalidateSubjectGrantsCache(ctx, appCode, subjects...)` / `app.InvalidateSubjectGrantsCache(ctx, subjects...)`：精准失效主体功能授权位图缓存。

---

## 声明式配置导入与导出（`AppConfig` / YAML / JSON）

支持在一致性只读快照事务（MySQL/Postgres `REPEATABLE READ` 只读事务、SQLite 只读事务）中导出应用的静态声明式配置结构体 `AppConfig`（以及 YAML / JSON 文本），或通过 `ImportConfig` / `ImportYAML` / `ImportJSON` 在单个事务中幂等全量同步至数据库：

- **包含范围**：`app`、`subject_types`、`data_rules`、`permission_groups`、`permissions`（扁平列表，含可选 `group_code`、`depends_on`、`resources` 及 `data_rules` 绑定）、`menus`（含树形 `children` 及 `permissions` 关联）。
- **不包含范围**：角色与动态主体授权（如 `SetUserRoles`、`SetPermissionGrants`、`AddPermissionGrants`、`SetDataScopes`、`SetFieldGrants`）由运行时或管理接口维护；重导已有权限时原地更新并保留 `perm_uid` 与存量授权。

### 完整 YAML 示例

> 以下示例采用 `{id}` 风格；若业务更习惯 Gin/Fiber 的 `:id` / `*path` 风格，直接按 `GET /orders/:id` 编写即可（引擎自动识别转换，同一应用内不可混用两种风格；尾斜杠如 `GET /`、`GET /reports/` 自动按精准匹配处理，禁止手写 `{$}`）。

```yaml
app:
  app_code: shop
  app_name: 商城后台
  # status 可选：enabled（默认，省略即表示启用）或 disabled

subject_types:
  - subject_type: DEPT
    contributor: PRINCIPAL   # 仅作为数据范围/字段权限的贡献主体，不单独授予功能权限
  - subject_type: ORG
    contributor: QUALIFIED   # 允许独立参与功能权限（ALLOW/DENY）与数据/字段授权

data_rules:
  - rule_code: stores
    rule_name: 门店隔离
    scope_type: STORE        # 已存在规则的 scope_type 与 expression_type 不可修改
    expression_type: IN      # IN（集合过滤）或 CUSTOM（自定义表达式）
    description: 按授权门店 ID 过滤
  - rule_code: owner_only
    rule_name: 本人及高额订单
    scope_type: ORDER
    expression_type: CUSTOM
    expression: |-
      owner_id = :user_id
      AND amount > 100
    description: 交由业务侧解析的多行条件表达式
    status: disabled         # 临时停用但保留存量定义与授权

permission_groups:
  - group_code: orders
    group_name: 订单管理
    description: 订单模块分组
    sort_order: 1

permissions:
  - permission_code: orders:view
    permission_name: 查看订单
    group_code: orders       # 可选；非空时必须引用上方 permission_groups 中已声明的 group_code
    sort_order: 1
    data_rules:              # 必须引用上方 data_rules 中已声明的 rule_code
      - stores
      - owner_only
    resources:
      - type: API            # 格式为 "<HTTP_METHOD> <PATH>" 或 "<PATH>"（可省略 Method）
        key: GET /orders/{id}
        description: 获取订单详情
      - type: BUTTON
        key: btn_order_detail
        meta:
          tags: [detail, audit]
      - type: FIELD
        key: buyer_phone     # FIELD 的 key 长度上限为 64 字节
        description: 买家手机号
        meta:
          label: 手机号
          mask_rule: phone
  - permission_code: orders:export
    permission_name: 导出订单
    group_code: orders
    depends_on:              # 可选；纯前端展示元数据，导入时校验配置内存在性，管理端视图自动过滤非启用项，不影响后端鉴权
      - orders:view
    sort_order: 2
    status: disabled
    resources:
      - type: BUTTON
        key: btn_order_export
        meta: {}

menus:
  - menu_code: dashboard
    menu_name: 工作台
    sort_order: 1
    is_public: true          # 公共菜单无需权限即可展示
    meta:                    # menus[].meta 必须为 JSON 对象（可为空对象 {}）
      icon: home
      path: /dashboard
  - menu_code: order_dir
    menu_name: 订单中心
    sort_order: 2
    meta:
      icon: shopping-cart
    children:
      - menu_code: order_list
        menu_name: 订单列表
        sort_order: 1
        meta:
          path: /orders
          hidden: false
        permissions:         # 必须引用上方 permissions 中已声明的 permission_code
          - orders:view
          - orders:export
```

### 字段与校验约定

- **严格 Schema 与文档限制**：`ImportYAML` / `ImportJSON` 均采用严格字段校验（未知字段会返回 `perm.ErrInvalid`）；单次仅支持**单个 YAML/JSON 文档**，文件大小上限为 `16 MiB`。
- **扁平权限与树形菜单**：`permissions` 为扁平列表，通过 `group_code` 关联 `permission_groups` 中的分组；`menus` 通过嵌套 `children` 表达父子层级（无需手写 `parent_code`）；同一应用内 `group_code`、`permission_code`、`menu_code`、`rule_code`、`subject_type` 均不可重复。
- **默认值与不可变字段**：
  - `status` 省略时默认为 `enabled`；`ExportConfig` / `ExportYAML` / `ExportJSON` 会自动省略 `enabled` 以保持精简，仅显式输出 `status: disabled`。
  - 已存在的数据规则不允许通过导入修改 `scope_type` 或 `expression_type`（修改会返回 `perm.ErrInvalid`）。
- **元信息（`meta`）与长度限制**：
  - `menus[].meta` 必须是对象类型（或省略/`null`），编码为 JSON 后不超过 `32 KiB`；`permissions[].resources[].meta` 支持任意合法 JSON 值（对象、数组、标量等），不超过 `32 KiB`；`permissions[].depends_on` 最多 `32` 项（自动去重排序，禁止自引用；导入时校验目标存在于本配置中，导出时自动剔除已删除的悬空依赖，管理端视图自动过滤非启用项）；`data_rules[].expression` 不超过 `32 KiB`。
- **删除保护**：默认 `ImportOptions{AllowDelete: false}` 时，若导入配置中缺少存量的顶级对象（`permissions`、`data_rules`、`menus`、`subject_types`）或缺少存量 `FIELD` 资源，将返回 `perm.ErrProtected` 并原子回滚；确认需级联删除时显式传入 `AllowDelete: true`。`permission_groups` 仅用于管理端展示，导入时移除未使用的分组不受 `AllowDelete` 阻塞且不递增 `revision`。仍在配置中的权限/菜单内部变更（`API`/`BUTTON` 资源、权限与数据规则绑定、菜单与权限关联）会按导入配置全量同步。

### Go 调用示例

```go
// 1. 直接使用公开结构体 perm.AppConfig 进行导出与导入
// （单应用视图 app.Admin().Import* 会校验配置内 app.app_code 与当前应用一致，不一致返回 perm.ErrInvalid；
// 多应用统一导入亦可直接使用 client.Admin().Import*）
cfg, err := app.Admin().ExportConfig(ctx)
if err != nil {
	log.Fatal(err)
}
if err := app.Admin().ImportConfig(ctx, cfg, perm.ImportOptions{AllowDelete: false}); err != nil {
	log.Fatal(err)
}

// 2. 从 YAML 或 JSON 导入（如为新应用会自动创建；AllowDelete=false 默认开启删除保护）
f, err := os.Open("perm.yaml")
if err != nil {
	log.Fatal(err)
}
defer f.Close()

if err := app.Admin().ImportYAML(ctx, f, perm.ImportOptions{AllowDelete: false}); err != nil {
	log.Fatal(err)
}

// 3. 导出为标准 YAML 或格式化 JSON（可直接用于跨环境克隆或幂等重导）
var yamlBuf, jsonBuf bytes.Buffer
if err := app.Admin().ExportYAML(ctx, &yamlBuf); err != nil {
	log.Fatal(err)
}
if err := app.Admin().ExportJSON(ctx, &jsonBuf); err != nil {
	log.Fatal(err)
}
if err := app.Admin().ImportJSON(ctx, &jsonBuf, perm.ImportOptions{AllowDelete: false}); err != nil {
	log.Fatal(err)
}
```

---

## 生产最佳实践

为尽量减少缓存未命中时的回源查询与无效 Redis 键膨胀，生产环境推荐按以下方式配置：

### 1. 纯 RBAC（单传 `perm.User(uid)`）场景：将 `USER` 设为 `perm.Principal`

若业务所有功能权限均通过 `ROLE` 授予、不直接对单个 `USER` 授予功能 `ALLOW`/`DENY`，建议显式将 `USER`（以及其他仅用于数据/字段过滤的上下文主体，如 `DEPT`、`TENANT`）配置为 `perm.Principal`：

```go
err := app.Admin().SetSubjectType(ctx, perm.SubjectTypeInput{
	SubjectType: "USER",
	Contributor: perm.Principal,
})
```

- **收益**：`USER` 依然正常展开已绑定的角色（`ur:` → `ROLE:*`）及超管角色，并作为贡献主体继续参与按用户维度授予的数据范围与字段权限；同时运行时彻底跳过 `gr:{app}:USER:{uid}` 的 Redis 查询、DB 回源与空位图占位，将 `gr:` 键空间收敛为低基数、高命中的角色集合（无角色用户仅需 1 次 Redis RTT）。
- **前提**：设为 `Principal` 后不可再直接对 `perm.User(uid)` 授予功能权限；若确需单用户直授或单用户 `DENY` 覆盖，保持 `USER` 默认的 `Qualified` 即可。

### 2. 缓存与超时参数推荐（`perm.Options`）

```go
l2 := rediscache.New(rdb, "perm:prod:") // 实现 AtomicCache：单调 Publish + 防脏填租约 + Cluster 分批 Pipeline

client, err := perm.New(perm.Options{
	DB:                 db,
	Dialect:            perm.MySQL,
	Cache:              l2,
	LocalCacheTTL:      2 * time.Hour, // L1 键内嵌 (kind, app, rev)，变更靠 rev 立即切新，可放心拉长
	LocalCacheCapacity: 2048,          // 每应用最多 6 类分片，建议 >= 活跃应用数 * 20
	CacheTTL:           1 * time.Hour, // L2 靠写后精准 DEL 失效，拉长至 30m~2h 可显著减少冷回源
	LeaseTTL:           4 * time.Second,
	LoadTimeout:        10 * time.Second,
	CacheSyncTimeout:   3 * time.Second,
	OnEvent: func(ev perm.Event) {
		log.Printf("[perm] event=%s app=%s err=%v", ev.Kind, ev.AppCode, ev.Err)
	},
})
```

- **拉长 `CacheTTL` 时务必配套补偿**：管理写操作若因 Redis 抖动返回 `*perm.CacheSyncError`，应调用 `RecoverCacheSync` 或写入异步重试队列，并接入 `OnEvent` 监控 `EventCacheCorrupt`、`EventCacheVersionMismatch`、`EventCacheSyncRetry` 与 `EventLeaseReleaseFail`。
- **共享 Redis 隔离**：不同环境或集群共用同一 Redis 实例时，通过 `rediscache.New(rdb, prefix)` 指定独立前缀。

### 3. 运行时调用习惯

- **单请求复用 `Session`**：在中间件通过 `NewSession` + `perm.WithSession(ctx, sess)` 注入上下文，避免同请求内反复调用无状态 `Runtime` 方法；严禁跨请求缓存 `Session`。
- **按需选择轻量化入口**：仅做接口放行判定用 `CheckAPI`（无 `APIDecision` 分配快路径）；需派生数据/字段权限用 `AuthorizeAPI`；仅查全局数据范围用 `GlobalData` / `GlobalDataScopes`（跳过 `gr:` 位图加载）。
- **路由路径传参与尾斜杠边界**：`CheckAPI` / `AuthorizeAPI` 始终传入原始转义路径 `r.URL.EscapedPath()`，不要传入已解码的 `r.URL.Path`。另外，若同应用同时注册宽泛多段通配（如 `GET /{path...}`）与带尾斜杠/深层通配路由（如 `GET /orders/`），请求无尾斜杠路径 `GET /orders` 会因 `http.ServeMux` 内置重定向机制返回 `Matched() == false`，需交由 HTTP 框架重定向至 `/orders/` 或显式注册 `GET /orders`。

---

## 测试与验证

本仓库由根模块（含 `./rediscache` 子包）与独立的 `tests` 集成测试子模块组成：

```bash
# 1. 根模块与 rediscache 子包（零 CGO 编译、静态检查、竞态单元测试、位图 Fuzz 测试）
CGO_ENABLED=0 go build ./...
go vet ./...
go test -race -count=1 ./...
go test -run '^$' -fuzz FuzzDecodePerms -fuzztime 3s ./internal/bitmap

# 2. 完整集成测试、SQL 代理验证与基准测试
(cd tests && go vet ./... && go test -race -count=1 -coverpkg=github.com/welllog/perm/... ./...)
(cd tests && go test -run '^$' -bench 'BenchmarkCachedAuthorization|BenchmarkSingleDataScopeCheck|BenchmarkGetMenuTree' -benchmem ./...)

# 3. 可选：指定真实 MySQL / Postgres 连接串运行跨数据库方言冒烟测试
PERM_MYSQL_DSN="root:pass@tcp(127.0.0.1:3306)/perm_test?parseTime=true" \
PERM_POSTGRES_DSN="postgres://postgres:pass@127.0.0.1:5432/perm_test?sslmode=disable" \
(cd tests && go test -v -run 'Test(MySQL|Postgres)Smoke' ./...)
```
