# perm

多应用 Go RBAC 库。核心包负责权限语义，`gormstore` 负责持久化，`rediscache` 负责缓存。业务通过 `Client.Admin()` 管理配置，通过 `Client.Runtime()` 鉴权。

要求 Go 1.26.2。SQLite 集成测试需要 CGO；MySQL 和 PostgreSQL 的 GORM 驱动由接入方选择安装。

```go
db, err := gorm.Open(sqlite.Open("perm.db"), &gorm.Config{})
if err != nil {
    return err
}
store := gormstore.New(db)
if err := store.Migrate(ctx); err != nil { // 新库初始化
    return err
}
client, err := perm.New(perm.Options{
    Store:      store,
    RouteStyle: perm.Brace,
})
if err != nil {
    return err
}
defer client.Close()

admin := client.Admin()
if err := admin.CreateApp(ctx, perm.App{
    AppCode: "mall", AppName: "商城",
    Config: perm.AppConfig{Mode: perm.PermissionDriven},
}); err != nil {
    return err
}
if err := admin.CreatePermission(ctx, perm.Permission{
    AppCode: "mall", PermissionCode: "order:view", PermissionName: "查看订单",
}); err != nil {
    return err
}
if err := admin.CreateRole(ctx, perm.RoleInfo{
    AppCode: "mall", RoleCode: "manager", RoleName: "店长",
}); err != nil {
    return err
}
if err := admin.SavePermissionGrants(ctx, "mall", perm.Role("manager"),
    []perm.Grant{{PermissionCode: "order:view", Effect: perm.Allow}},
    perm.SaveOptions{Replace: true},
); err != nil {
    return err
}
if err := admin.SetUserRoles(ctx, "mall", "5", []string{"manager"}); err != nil {
    return err
}
allowed, err := client.Runtime().CheckPermission(ctx, "mall", "order:view", perm.User("5"))
if err != nil {
    return err
}
_ = allowed
```

接入 Redis 时，在 `Options.Cache` 中传入 `rediscache.New(rdb, "my-service:perm:")`。相同数据库的多个实例应使用同一个命名空间及同一种路由风格；不同部署应使用不同命名空间。`Close` 仅释放本地缓存，数据库和 Redis 连接由业务管理。

`Cache == nil` 时所有运行时读取直接访问数据库。配置了 Redis 但 Redis 故障时接口返回错误，业务应按拒绝处理。调用方须传入可信身份解析结果；`User`、`Role`、`Sub` 构造器本身不认证身份，不能让外部请求随意指定角色或部门。

主要管理方法：

| 对象 | 方法 |
| --- | --- |
| 应用 | `CreateApp` / `UpdateApp` / `GetApp` / `ListApps` / `SetAppStatus` |
| 主体类别 | `SetSubjectType` / `DeleteSubjectType` / `ListSubjectTypes` |
| 角色 | `CreateRole` / `UpdateRole` / `SetRoleStatus` / `DeleteRole` / `ListRoles` / `ListRoleBriefs` |
| 权限 | `CreatePermission` / `CreatePermissions` / `UpdatePermission` / `MovePermission` / `SetPermissionStatus` / `DeletePermission` / `ListPermissions` / `GetPermissionTree` |
| 资源 | `CreateResource` / `UpdateResource` / `DeleteResource` / `SetResourceStatus` / `ListResources` |
| 菜单 | `CreateMenu` / `UpdateMenu` / `MoveMenu` / `SetMenuStatus` / `DeleteMenu` / `ListMenus` / `GetMenuTree` |
| 规则 | `CreateDataRule` / `UpdateDataRule` / `DeleteDataRule` / `SetDataRuleStatus` / `ListDataRules` |
| 授权 | `SetUserRoles` / `SavePermissionGrants` / `SaveMenuGrants` / `SetDataScopes` / `SetFieldRules`，及对应读取方法 |
| 关联 | `SetPermissionDataRules` / `GetPermissionDataRules` / `SetMenuPermissions` / `GetMenuPermissions` |
| 导入 | `ImportYAML` |

`Update*` 是完整更新可编辑字段，空状态默认 `enabled`，不表示 PATCH。`Set*` 全量覆盖指定范围。`SavePermissionGrants` 和 `SaveMenuGrants` 默认只覆盖提交的业务键；`Replace: true` 全量覆盖主体的该类授权，空列表清空。业务键不可修改；更新、导入不会改变已有权限的 UID。`DeleteOptions{Force: true}` 跳过角色绑定或树子节点删除保护，并清理关联记录。

运行时提供 `CheckPermission`、`GetPermissions`、`CheckAPI`、`GetResources`、`GetMenuTree`，以及设计文档要求的全局、权限绑定、API 绑定数据范围接口和 SingleIn 快捷检查。字段通过 `GetFieldAccess` 获取。

```go
// 普通用户自动展开有效角色，业务主体由可信业务逻辑补充。
subjects := []perm.Subject{perm.User("5"), perm.Sub("DEPT", "10")}
allowed, err := client.Runtime().CheckAPI(ctx, "mall", "GET", "/orders/123", subjects...)

// 恰好一条启用 IN 规则；配置错误返回 ErrNotSingleInRule。
dataAllowed, err := client.Runtime().CheckPermissionSingleInData(
    ctx, "mall", "order:view", "store-10", subjects...,
)

fields, err := client.Runtime().GetFieldAccess(ctx, "mall", "order:view", subjects...)
canWrite := fields.CanWrite("phone")
// MASK 需要业务脱敏。CanRead 只对明文 READ / WRITE 返回 true。
_ = allowed
_ = dataAllowed
_ = canWrite
_ = err
```

YAML 格式沿用 [design.md](design.md) 中的树结构。默认 `RouteStyle` 是 BRACE，原文中的 `:id` 示例必须选择 `perm.Colon`，或者修改为 `{id}`。导入严格拒绝未知字段、重复业务键和多文档输入。角色不在导入范围内。

```go
err := client.Admin().ImportYAML(ctx, file, perm.ImportOptions{
    PrunePermissions: false,
    PruneMenus: false,
    PruneDataRules: false,
    PruneSubjectTypes: false,
})
```

未开启 prune 时，未声明的顶级定义保留。已声明权限的资源与规则关联、已声明菜单的权限关联严格覆盖；移除字段资源会清理该字段授权。仅改变规则关联不会删除主体在规则上的数据范围。删除共享规则会同时删除其授权和关联。若 prune 后仍被保留的节点引用已删除父节点，整个导入回滚，需在 YAML 中一并声明新的父级。

`UpdateApp` 和 `ImportYAML` 都要求先清理已存在的独立菜单及 MENU 资源才能切换模式。可以先在原模式下清理，再提交目标模式的配置。

统一树菜单的排序取自权限节点的 `sort_order`。升级时，把旧 MENU 资源 `meta.sort_order` 中需要保留的顺序移到所属权限节点。YAML 可直接声明权限节点的 `sort_order`，已入库的配置也可通过 `MovePermission` 更新。

缓存使用数据库中单调递增的 `auth_app.revision`。所有管理写入先在事务中锁定应用并递增版本，提交后发布 Redis；本地快照、主体角色与权限位图均按应用和版本隔离。热路径只读取 Redis 和本地快照，数据/字段/双轨菜单授权直接读取数据库。

授权事实从数据库回源后会校验 `revision`。发现版本变化时，库用新快照重试该操作一次。全局数据和双轨菜单只展开主体与有效角色。升级会重新填充主体缓存，旧缓存按原 TTL 到期。

管理写入返回 `*perm.CacheSyncError` 时数据库已经提交，应重试 `client.SyncCache(ctx, app)`。Redis 版本发布前，缓存全命中的请求仍可能读到上一版本。事务 outbox 适合可靠补发版本。若要求提交后的新鉴权立即看到撤权，鉴权需以数据库版本为准。版本键持久保存。

`client.Pin(ctx, app)` 可在一次请求内复用版本读取。回源发现版本变化时可升级到新快照。请求内版本复用允许使用先前缓存的授权事实，因此上下文的有效范围限于当前请求。所有管理写入应通过 Admin 维护版本。

已有 MySQL 表需要先添加版本字段：

```sql
ALTER TABLE auth_app ADD COLUMN revision BIGINT UNSIGNED NOT NULL DEFAULT 1;
```

[rbac.mysql.sql](rbac.mysql.sql) 已包含该列。新库可使用 `gormstore.Migrate`；生产数据库建议审阅正式迁移，MySQL 业务键应使用大小写敏感排序规则。当前自动测试实际覆盖 SQLite 与本机 Redis；MySQL/PostgreSQL 兼容实现尚未经过真实服务器集成验证。

验证：

```sh
go test -race -coverpkg=./... ./...
go test -run '^$' -bench BenchmarkCachedAuthorization -benchmem
go test -run '^$' -fuzz FuzzDecodePerms -fuzztime 5s
go vet ./...
```

Redis 适配器测试使用临时 Unix socket 启动本机 `redis-server`，不访问已有 Redis；没有该程序时跳过该项。设计调整和边界见 [design-review.md](design-review.md)。
