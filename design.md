# RBAC 权限库设计思路与规范

本库致力于作为一个轻量、高性能、开箱即用的 Go 语言 RBAC 权限库，提供多应用（Multi-App）的权限与资源管理方案。

当前已有基于 MySQL 的表结构设计参考（见 `rbac.mysql.sql`），但本库在设计上不与 MySQL 硬绑定，数据库与缓存均抽象为接口。

---

## 一、核心模型

### 1. 主体（Subject）

- **通用格式**：采用 `TYPE:KEY` 格式表示，例如 `USER:5` 表示 ID 为 5 的用户。
- **预定义与内置主体**：
  - 库内置预定义主体类型仅有 `USER` 和 `ROLE`。
  - 仅有 `ROLE` 可以绑定 `USER`（见 `auth_user_role` 表）。
  - 仅有 `ROLE` 为库内置可管理的主体（见 `auth_role` 表）。
- **业务自定义主体**：
  - 业务可自行扩展定义主体类型（如 `DEPT`、`POSITION` 等），库不支持这些业务主体类型的相互绑定。
- **主体行为类别（Contributor）**：
  - 主体类型在授权维度分为两类：
    1. **`QUALIFIED`**：既可以授予功能权限，也可以授予数据权限。
    2. **`PRINCIPAL`**：只能授予数据权限，不能授予功能权限。
  - 每个应用可以在 `auth_subject_type` 表中配置各主体类型的 contributor 类别。若表中无相应记录，默认视为 `QUALIFIED`。

---

### 2. 功能权限与 3 种菜单模式（Permission）

功能权限记录在 `auth_permission` 表中，支持通过 `parent_code` 构建层级树。权限下可挂载多种附属资源（见 `auth_permission_resource` 表，支持 API、BUTTON、FIELD、MENU 等资源类型）。

针对不同业务场景，每个应用可自选以下 3 种模式之一：

- **模式 1：双轨分离模式**
  - **交互特征**：管理端界面上，菜单树与权限树完全分离，主体分别对两者进行独立授权。
  - **涉及表**：菜单结构记录在 `auth_menu`，菜单授权记录在 `auth_menu_grant`。权限记录在 `auth_permission`，权限授权记录在 `auth_grant`。
  - **附属资源**：权限下可挂载 API、BUTTON、FIELD 资源。
  - **菜单授权 DENY**：`auth_menu_grant` 支持 `ALLOW / DENY`，多主体合并时 DENY 优先。用于“角色批量授权 + 用户特例封禁”场景（如店长角色可见 20 个菜单、单独禁止某员工查看财务报表），避免为个别封禁复制派生阉割版角色。
  - **前端保存约定**：管理端勾选子菜单时父目录呈半选状态，前端保存时需将“半选 + 全选”节点一并提交，父目录与子菜单均落 ALLOW 记录。
  - **下发不做补全**：菜单树严格按有效授权原样还原——某节点仅在自身及其全部祖先菜单均有效（ALLOW 且未被 DENY、菜单启用）时才下发；既不向上自动补全父目录，也不剔除无可见子菜单的空目录。违反保存约定导致目录缺失时视为前后端配合问题，由业务自行修正，库不为此增加补全逻辑。

- **模式 2：权限驱动菜单模式**
  - **交互特征**：管理端界面只有权限树，不单独展示菜单授权树。父级权限可以不挂载资源，仅作为管理端分组使用。
  - **关系推导**：主体仅对权限进行授权（使用 `auth_grant`，没有 `auth_menu_grant`）。通过 `auth_menu_permission` 关系表将菜单（通常为具体的叶子菜单）与权限进行关联。
  - **菜单下发**：根据主体拥有的有效权限匹配关联菜单。匹配菜单到根的路径全部启用时，补全路径上的父级菜单。权限下依然可挂载 API、BUTTON、FIELD 资源。

- **模式 3：统一权限树模式**
  - **交互特征**：管理端界面上仅有一个统一的权限树，菜单被作为权限的一种附属资源（`resource_type = 'MENU'`），没有独立的 `auth_menu` 和 `auth_menu_grant` 表。
  - **层级关系**：**菜单的上下级嵌套关系完全根据 `auth_permission` 的层级关系（`parent_code`）推导而来**。权限树的顶层节点一般是仅挂载了菜单资源的目录节点。
  - **菜单下发**：无论哪种模式（包括模式 3），菜单均通过专门的菜单树接口单独下发。模式 3 下发时提取具备权限且挂载了 MENU 资源的节点，按权限树拓扑还原为前端所需的菜单树。
  - **下发不做回溯**：与模式 1 的“不做补全”原则一致——某节点仅在自身及其全部祖先权限均“有效持有（ALLOW 且未被 DENY）且启用”时才下发；祖先缺失（未授权或已禁用）时该分支整支不下发，库不自动补全主体未持有的祖先节点。
  - **菜单名回退**：MENU 资源 `meta` 未声明 `menu_name` 时，回退取所属权限的 `permission_name`。
  - **菜单排序**：使用所属权限的 `sort_order`。

- **拒绝授权优先（Deny 模式）**：
  - 功能权限授权支持 DENY 模式（`effect = 'DENY'`）。
  - 在计算多主体（用户自身 + 拥有的角色）的权限时，**DENY 模式拥有最高优先级，会直接覆盖并拒绝 GRANT（ALLOW）模式的权限**。

- **权限禁用不级联（重要约定）**：
  - 禁用某个权限仅影响其自身，**不会连带禁用子权限**：仍为启用状态的子权限照常生效，其 API、按钮等附属资源照常可调用与下发。
  - 模式 3 中，禁用父级权限会令其分支菜单整支不下发（见上文“下发不做回溯”），但子权限的 API 依然可调用——这是业务执行禁用操作时需要自行考量的约定，库不为权限树引入级联禁用的复杂度。
  - 菜单维度（模式 1/2 的 `auth_menu`）保持级联裁剪：已禁用的菜单及其全部子级菜单均不下发。

---

### 3. 数据权限规则（DataRule）

数据权限规则记录在 `auth_data_rule` 表中，对应用而言是全局公用的定义，支持两种使用形态：

- **绑定形态**：规则通过 `auth_permission_data_rule` 关联到具体功能权限，计算范围时走下方合格主体过滤（Qualified Filtering）。
- **全局形态**：规则不关联任何功能权限，业务直接按 `rule_code` 查询与校验，所有传入主体的数据范围直接合并，不做功能权限门禁（适合仅需要一个简单全局 IN 规则的轻量场景）。

- **关联关系**：
  - 功能权限与数据规则是多对多关系（见 `auth_permission_data_rule` 表）。即多个功能权限可共用同一个数据规则（例如订单、发票都可以按主体拥有的门店做数据隔离），一个功能权限也可以绑定多个数据规则。
- **规则类型**：
  - **`IN` 类型规则（库内置）**：
    - 针对最常见的离散集合数据权限（例如门店数据规则，给主体分配门店 a, b, c, d 等）。
    - 授权明细记录在 `auth_grant_data_scope` 表（`scope_id = '*'` 表示全量通配）。
    - 库内置支持此类规则的集合合并、全量判断以及单条具体数据权限的直接校验。
  - **`CUSTOM` 等其他类型规则**：
    - 库负责存储表达式与分发授权数据，具体规则的解析与过滤由业务方自行实现。
- **数据权限计算规则**：
  - **合格主体过滤（Qualified Filtering）**：
    对于 `contributor = QUALIFIED` 的主体类型，在计算某功能权限的数据范围时，**必须首先对该功能权限具备有效的 ALLOW 授权（未被 DENY）**。不具备该功能权限的主体，其持有的数据权限将被彻底过滤，不参与合并。
  - **PRINCIPAL 主体贡献**：
    对于 `contributor = PRINCIPAL` 的主体类型（只能绑定数据权限），只要业务在鉴权请求中传入该主体，其持有的数据范围直接合并生效，不受功能权限门禁限制。
  - **计算示例**：
    - _示例 1_：角色 1 拥有“订单权限”和门店 a, b 数据权限；角色 2 拥有“订单权限”和门店 b, c 数据权限；角色 3 拥有“发货权限”和门店 d, e 数据权限。若某用户绑定了角色 1、2、3，当请求“订单权限”的数据范围时，合格主体仅有角色 1 和角色 2，仅将这两个角色的数据权限求并集，最终该用户可看到 a, b, c 门店的订单（角色 3 的 d, e 门店被严格过滤，不会污染订单权限）。
    - _示例 2_：角色 1 拥有“订单权限”；用户自身作为 `PRINCIPAL` 主体类型绑定了门店 a, b。当用户访问订单时，拥有订单功能权限，且能看到 a, b 门店的数据。

---

### 4. 字段权限规则（FieldRule）

字段权限用于控制具体功能权限下字段维度的读写与展示，记录在 `auth_grant_field_rule` 表中。

- **归属特征**：字段不是全局的，只能隶属于具体的功能权限资源（`auth_permission_resource` 中 `resource_type = 'FIELD'` 的定义）。
- **权限效果（4 档模型）**：
  - 落库效果仅有三档可见能力加一档封禁：`WRITE`（可读写）、`READ`（只读明文）、`MASK`（脱敏只读），以及 `DENY`（强制封禁）。
  - **不再存储 `HIDE`**：未显式授权的字段即视为无权限（隐藏），连最低档次的读都没有，与 `HIDE` 等效，因此无需落库 `HIDE` 记录。
- **多主体冲突裁决**：
  1. 若存在 `DENY`，无条件一票否决，最终效果为隐藏——用于“角色给宽 + 用户特例封禁”场景；
  2. 其余情况按**宽松合并（能力最大化）**原则取最宽档：
     $$\text{WRITE} > \text{READ} > \text{MASK}$$
- **参与合并的主体**：`PRINCIPAL` 主体同样可以配置字段权限；计算时先校验主体集合对该功能权限具备有效授权（否则直接返回空集合），再合并【对该权限有效 ALLOW 的 `QUALIFIED` 主体 + 请求传入的 `PRINCIPAL` 主体】的字段规则。
- **运行时返回形态**：仅返回最终可见字段的档位 Map（值只有 `WRITE / READ / MASK`，并提供 `CanRead` / `CanWrite` 便捷判断）；被 `DENY` 或未授权的字段不出现在结果中，业务查不到该字段即代表隐藏。

---

### 5. 鉴权与资源下发上下文

在调用运行时鉴权或下发各种资源时，业务方通常传入用户主体（如 `USER:5`）以及业务自定义主体（如 `DEPT:10`）。库在执行鉴权时，会自动根据用户主体查询出其绑定的所有有效角色主体，汇总合并所有输入主体，统一查询和计算权限及相关资源。

---

## 二、缓存与位图设计

运行时鉴权要求高并发与低延迟，设计采用 **进程内本地缓存（L1，基于 Otter） + 分布式缓存（L2，Redis） + DB 回源兜底** 的多级缓存架构。

### 1. 缓存职责分工

- **L1 进程内缓存（Otter）**：
  - 存储每个应用全局公用的共享数据：菜单、菜单权限关联（模式 2）、权限附属资源、数据规则定义、权限与数据规则关联、权限映射关系（如权限 code 与 `perm_uid` 双向映射）、角色、应用启用状态、主体类型 contributor 配置、有效角色集合（ActiveRoles，用于运行时过滤已禁用/删除的角色）等。
  - **隔离键**：按 `app:token`（版本 Token）进行隔离，利用 Otter 的容量上限、访问滑动刷新与过期失效机制。
- **L2 分布式缓存（Redis）**：
  - 存储应用全局版本 Token（`app:token` 协调信号，时间戳拼接随机字符串）。
  - 存储非共享的按主体动态事实：
    - 主体的功能权限位图（`sperms` 键）。
    - 用户绑定的角色列表（`sroles` 键）。
  - _说明_：数据权限与字段权限业务要求通常不高，可不走 Redis 缓存，由 DB 直查。
- **无 Redis 模式平滑降级**：
  - 当未配置 Redis 连接（`rdb == nil`）时（如单元测试或轻量环境），所有缓存组件自动直查 DB，完全支持平滑降级。

---

### 2. 主体权限位图编码（sperms）与紧凑序号（perm_uid）

为防止 Redis 中主体绑定的权限键占用空间过大，设计紧凑二进制编码：

- **编码格式**：

  ```text
  allow_len (uvarint) | allow bytes (raw) | deny_count (uvarint) | deny_uid_0 (uvarint) | deny_uid_1 (uvarint) | ...
  ```

  - ALLOW 权限使用位图（Bitmap）编码，对应 `perm_uid` 位置为 1。
  - DENY 权限由于数量极少，直接以数组方式在末尾编码；`perm_uid` 恒为非负数，统一使用无符号 `uvarint`（不使用标准库带符号 ZigZag 的 `varint`，避免正整数体积翻倍）。
  - **空授权缓存防穿透**：`sperms` 与 `sroles` 在 DB 查询结果为空时，同样写入合法的哨兵空编码并设置 TTL，避免无授权主体的请求反复击穿 DB。

- **`perm_uid` 递增与批量段式预分配**：
  - 即使数据库使用自增主键，但在多应用场景下会导致单个应用的权限 ID 存在空洞膨胀，浪费位图空间。
  - 因此针对每个应用独立维护单调自增的 `perm_uid`（见 `auth_app.perm_uid_seq`）。
  - 新增单个权限时，通过行锁更新保证其自增分配。
  - **支持批量段式预分配**：在批量创建权限或 YAML 导入时，支持一次原子更新取走一段连续的 `perm_uid` 号段（例如 `UPDATE auth_app SET perm_uid_seq = perm_uid_seq + N`），避免逐行加锁争抢。
  - **跨方言一致的段式分配**：段式预分配在事务内以 `SELECT ... FOR UPDATE`（GORM `clause.Locking{Strength: "UPDATE"}`）锁定并读取 `auth_app` 行后更新序列；SQLite 忽略行锁子句并依赖其库级写锁，保证 MySQL、PostgreSQL、SQLite 行为一致。
- **ActiveBitset 交叉校验防御**：
  - 由于 Redis 的 `sperms` 位图不拼接版本号，为防止权限被禁用或删除后旧缓存出现越权（过授）漏洞，在解码 `sperms` 时，需结合当前本地缓存中最新的 `ActiveBitset`（仅有效启用的权限位为 1）进行按位与校验。若权限已被禁用，校验时直接过滤。**`perm_uid` 只增不减、删除权限后永不复用**（删除仅清理记录并刷新版本 Token，对应 ActiveBitset 位清零），杜绝旧位图命中未来新建权限造成的串权。

---

### 3. 版本失效与一致性保障

- **Token 驱动失效**：
  - Redis 中维护一个 app 全局版本 token。
  - 当发生新增权限、修改权限资源、菜单变更等定义修改时，直接更新该 Token。
  - 由于本地缓存 Key 包含 Token，Token 改变后旧的本地缓存自动失活失效，并在过期或内存达到阈值后由 Otter 自然淘汰。
- **主体缓存精准清理**：
  - 更新用户角色绑定关系或主体功能授权时，直接对 Redis 中对应的 `sroles` 或 `sperms` 键执行精准删除。
- **角色禁用/删除不遍历主体缓存**：
  - 角色被禁用或删除时仅刷新应用版本 Token，不遍历清理海量用户的 `sroles`；L1 快照内维护有效角色集合（ActiveRoles），运行时读出用户 `sroles` 后与 ActiveRoles 求交集，过滤已失效角色。
- **应用禁用短路**：
  - 应用被禁用时刷新版本 Token，快照记录应用状态；运行时检测到应用非启用态时，所有鉴权/菜单/资源/数据接口直接短路拒绝。
- **主体类型 contributor 变更**：
  - 修改 `auth_subject_type` 的 contributor 配置时必须同步刷新版本 Token；运行时自动忽略当前被配置为 `PRINCIPAL` 的主体遗留的功能授权脏数据，防止提权。
- **Context 暂存 Token**：
  - 针对一次请求链路中多次访问本地缓存的场景，支持将从 Redis 读取到的 Token 暂存在上下文中，跨方法调用优先复用上下文 Token，避免重复读取 Redis。
- **轻量级一致性保障**：
  - **Cache-Aside 写后失效**：写操作在数据库事务提交成功后，再更新 Redis Token 或清理 Redis 键。
  - **Singleflight 防击穿**：当 L1 本地缓存未命中、需要回源查询 DB 构建应用快照时，使用 Singleflight 合并并发请求，避免突发流量击穿数据库。

---

## 三、对外提供的功能要求（API 需求）

对外提供的能力分为两大类：**控制平面（管理端）** 与 **运行时平面（业务端鉴权与下发）**。

### 1. 控制平面功能要求（直写 DB，不走缓存）

#### 应用管理

- 创建应用（包含应用基本信息、权限模式等配置）。
- 分页查询应用列表。
- 修改应用信息与配置。
- 切换菜单模式前，先清理已有的独立菜单与 MENU 资源。应用更新和 YAML 导入均使用此规则。
- 禁用与启用应用。

#### 角色管理

- 创建角色。
- 修改角色信息。
- 禁用与启用角色。
- 删除角色：**当角色存在绑定的用户时默认阻止删除，支持接收选项参数允许强制删除**。
- 分页查询角色列表。
- 查询角色简要信息列表：专用于在用户分配角色时下拉展示，默认不展示被禁用的角色，支持通过选项放开包含禁用项。

#### 权限管理

- 创建权限（自动分配紧凑 `perm_uid`）。
- 修改权限信息。
- 移动权限（调整上下级层级与排序）。
- 禁用与启用权限。
- 删除权限及其关联：默认存在子权限时阻止删除，支持 Force 选项强制删除（级联删除子权限，并同步清理附属资源、授权记录与关联）。

#### 权限资源管理

- 为权限挂载附属资源（API、BUTTON、FIELD、MENU）。
- 更新资源配置。
- 移除资源。
- 禁用与启用资源。

#### 菜单管理（适用于模式 1 与模式 2）

- 创建菜单。
- 修改菜单（路由、组件、图标等）。
- 移动菜单（调整父级与排序）。
- 禁用与启用菜单。
- 关联权限（模式 2 专有）。
- 调整排序。
- 删除菜单：默认存在子菜单时阻止删除，支持 Force 选项强制删除（级联删除子菜单）。

#### 数据规则管理

- 创建数据规则定义（声明为 IN 或 CUSTOM）。
- 修改数据规则。
- 禁用与启用规则。
- 删除数据规则（同时清理其与权限的关联）。**删除保护总约定**：仅“角色存在用户绑定”“权限/菜单存在子级”两种情况默认阻止删除（均可 Force 跳过）；**已被授权记录引用一律不作为删除保护条件**，删除定义时同步清理相关授权与关联记录。
- 为权限关联数据规则。

#### 授权分配与角色绑定

- 设置用户与角色的绑定关系。
- 为主体授予功能权限（支持批量保存、全量覆盖，支持设置 ALLOW / DENY）。
- 为主体授予菜单（仅模式 1 适用，支持批量保存与全量覆盖，支持设置 ALLOW / DENY，多主体合并时 DENY 优先）。
- 为主体在某数据规则下授予数据权限范围（`scope_id` 集合）。
- 为主体在某权限下授予字段规则策略。

#### 授权树交互支撑

- 获取用于展示的权限树（不包含已禁用的权限）。
- 获取用于展示的菜单树（模式 1 适用，不包含已禁用的菜单）。
- 获取主体当前绑定的功能权限列表。
- 获取主体当前绑定的菜单列表。
- 批量保存覆盖主体权限。
- 批量保存覆盖主体菜单。

#### 全量配置 YAML 导入

- 支持通过 YAML 一键导入应用配置、主体类型、数据规则、菜单以及权限树（含 API/BUTTON/FIELD/MENU 附属资源与数据规则关联）。
- **角色不在 YAML 导入范围内**：导入过程不读取、不修改、不清理 `auth_role`。
- **全量导入且必须保证幂等**：所有条目按各自唯一业务键（如 `(app_code, permission_code)`）做 upsert 对比。
- **更新策略（严禁删除重建）**：
  - 已存在的条目一律原地 UPDATE；调整父子层级（如把子权限移动到其它节点下）只更新 `parent_code` 等字段，**原 `perm_uid` 与全部授权记录（`auth_grant`、`auth_grant_data_scope`、`auth_grant_field_rule`、菜单授权等）原样保留**，绝不删除后重建，历史授权绝不丢失。
  - 本次导入真正新增的权限，按新增总数一次性段式预分配 `perm_uid` 后批量插入。
- **保留与清理策略**：
  - 顶级项（`permissions`、`menus`、`data_rules`、`subject_types`）若在 YAML 文件中缺失，**默认不删除已有数据**；仅在导入时显式开启对应的细粒度清理选项（PrunePermissions / PruneMenus / PruneDataRules / PruneSubjectTypes）后才执行清理删除。
  - 权限下附属的子资源（API、按钮、字段、MENU 等），若在当前权限声明中未出现，则按文件中声明严格覆盖并清理。
- 模式 3 的 MENU 资源 `meta` 未声明 `menu_name` 时，回退取所属权限的 `permission_name`。

---

### 2. 运行时平面功能要求（走多级缓存）

所有运行时鉴权与查询请求均接收**类型化主体集合**：内置主体使用 `perm.User("5")` / `perm.Role("store_manager")` 构造，业务自定义主体类型使用 `perm.Sub("DEPT", "10")` 构造（统一序列化为 `TYPE:KEY`）。库自动展开用户主体绑定的有效角色，并合并业务传入的其它主体：

- **应用禁用短路**：应用处于非启用状态时，以下所有运行时接口直接短路拒绝或返回空。

- **检查主体是否拥有某权限 code**：
  用户主体展开为角色后和调用方传入的其它主体一起联合判断。若权限被禁用，则一律判定为不拥有。
- **获取主体的权限资源**：
  返回主体有权访问的资源列表。已禁用的资源不返回；资源本身未禁用但其附属的权限被禁用时同样不返回。支持按资源类型（API、BUTTON 等）过滤。在模式 3 场景下，菜单依然通过专门的菜单树接口获取。
- **获取主体的菜单树**：
  返回主体可见的菜单树形结构。已禁用的菜单及其所有子级菜单均不返回。自动适配 3 种不同菜单模式的推导逻辑：模式 2 按“叶子菜单命中后向上递归补全父级”推导；模式 1 与模式 3 不做任何向上自动补全与空目录剔除，节点仅在自身及其全部祖先均有效时才下发（详见一.2 各模式的下发约定）。
- **检查主体对某接口的权限**：
  接口标识为 `METHOD + PATH`，PATH 原生支持带参数路径与通配符（具体语法随初始化选定的路由风格，见下文“接口路由匹配与风格选择”）。路由匹配复用成熟路由库的特异性优先级裁决（静态段 > 参数段 > 通配段），请求唯一命中最具体的路由模式后，对该模式挂载的全部权限执行 ANY 放行逻辑（只要有任意一个有效权限通过即放行）。
- **获取主体的全局数据权限**（`GetGlobalDataScope`）：
  获取主体在某数据规则（不关联任何功能权限的全局独立规则）下的有效范围（包含全量通配标识与具体授权 ID 列表）。所有传入主体的数据范围直接合并，不做 Qualified 门禁。
- **检查主体的全局数据权限**（`CheckGlobalDataScope`）：
  检查主体在某全局数据规则下是否拥有指定单条数据（`scope_id`）的访问权限。
- **获取权限绑定的数据权限**（`GetPermissionDataScopes`）：
  返回目标功能权限关联的全部启用数据规则及合并后的有效范围（`IN` 集合与 `CUSTOM` 表达式）。走 Qualified Filtering：仅合并对该权限具备有效 ALLOW 的 `QUALIFIED` 主体与全部 `PRINCIPAL` 主体的数据范围；主体对目标权限无任何有效授权时返回空。
- **检查权限绑定的数据权限**（`CheckPermissionDataScope`）：
  检查在指定功能权限下，主体是否拥有某数据规则中指定单条数据（`scope_id`）的访问权限。
- **获取接口绑定的数据权限**（`GetAPIDataScopes`）：
  针对命中接口（METHOD + PATH）且主体实际持有的权限集合，按上述 Qualified 规则计算并合并全部关联数据规则的有效范围。
- **检查接口绑定的数据权限**（`CheckAPIDataScope`）：
  检查在命中接口下，主体是否拥有某数据规则中指定单条数据（`scope_id`）的访问权限（对主体实际持有的命中权限执行 ANY 判定）。
- **单一 IN 规则专属快捷数据权限检查**（`CheckPermissionSingleInData` / `CheckAPISingleInData`，方法名自带 `SingleIn` 契约语义）：
  - **在功能权限 code 上检查数据权限**：仅适用于该权限恰好挂载一条启用的 IN 类型规则的场景。
  - **在接口（METHOD + PATH）上检查数据权限**：仅适用于命中权限恰好挂载一条启用的 IN 类型规则的场景；接口挂载多个权限时，对主体实际持有的那些权限执行 ANY 放行（任一满足其唯一 IN 规则包含 `scope_id` 即通过）。
  - **契约违反即报错**：目标权限挂载了 0 条或多于 1 条启用的 IN 规则时，返回明确的 `ErrNotSingleInRule` 错误；主体不具备相应功能权限时返回未通过（不报错）。
- **获取主体在某权限上的字段权限**：
  返回主体在该功能权限下所有字段的最终裁决（按一.4 的合并规则计算）。主体集合对该功能权限无任何有效授权时直接返回空集合；结果仅包含最终可见字段的 `WRITE / READ / MASK` 档位，被 `DENY` 或未授权的字段不出现在结果中（查不到即隐藏）。

#### 接口路由匹配与风格选择

- **不自研路由匹配**：接口的 pattern 合法性校验、冲突检测、匹配与特异性优先级裁决，全部复用成熟路由库，库支持什么语法就支持什么。
- **风格在 Client 初始化时选定（RouteStyle 配置）**：没有任何路由库能原生同时接受两种参数语法（例如 Go 标准库会把 `:id` 当作普通字面量段静默匹配而非报错），因此不做语法翻译或混用，同一应用只允许一种风格：
  - **BRACE 风格**：基于 Go 标准库 `net/http.ServeMux`（Go 1.22+ 路由引擎），支持 `{id}` 单段参数与 `{path...}` 尾部通配；省略 METHOD 的 pattern 匹配任意方法。
  - **COLON 风格**：基于成熟第三方路由库（如 `julienschmidt/httprouter`），支持 `:id` 单段参数与 `*any` 尾部通配。
- **写时校验**：控制平面新增/更新/导入 API 资源时，直接复用所选路由库的 pattern 合法性与冲突校验，非法或语义歧义冲突的 API 资源直接报错拒绝写入。
- 同一 `METHOD + PATH` 可挂载在多个权限下：路由唯一命中后，对该模式挂载的全部权限执行 ANY 放行。

---

## 四、架构与工程实现思路（宏观指导）

1. **分层清晰与简单易读**：
   - 目录结构分明，代码简单直观，既对人类工程师易读，也方便 Code Agent 检索与理解。
   - 避免过度复杂的抽象，杜绝不必要的透传分层与频繁的模型类型转换。
2. **注释规范**：
   - 如非必要不要添加额外冗长的解释性注释，代码逻辑本身就是最好的说明。
   - 仅在对外暴露的公共 API 上提供简洁、清晰的中文注释，说明其用途与参数规则。
3. **存储与缓存抽象**：
   - 数据库操作与 Redis 操作抽象为统一接口。
   - 存储默认提供基于 GORM 的干净实现，良好兼容 MySQL、PostgreSQL、SQLite 等主流数据库方言。
   - 缓存默认提供基于 Redis 的实现，且无 Redis 时可平滑降级。
4. **易用性与直观命名**：
   - 对外暴露的方法命名符合业务直觉，方便调用方使用。
5. **门面组织与初始化**：
   - 对外提供 `perm.Client` 聚合门面，初始化时注入 DB、Redis（可空，空则平滑降级直查 DB）、路由风格（RouteStyle）等配置。
   - 门面下挂两个子门面：`Admin()`（控制平面，直写 DB、不走缓存）与 `Runtime()`（运行时平面，走多级缓存）。

---

## 附录：三种权限模式的 YAML 导入文件示例

以下示例展示了 3 种不同权限/菜单模式下 YAML 配置文件的组织规范。文件支持声明应用配置、主体类型扩展、数据规则、菜单以及权限树；**角色不在 YAML 导入范围内**（不会被导入，也不会被清理）。

### 示例 1：模式 1（双轨分离模式，DUAL_TRACK）

- **结构特点**：同时包含顶层独立的 `menus` 菜单树与 `permissions` 权限树。管理端界面对菜单和权限分别进行独立授权。

```yaml
app:
  app_code: mall_admin
  app_name: 商城管理后台
  mode: DUAL_TRACK

subject_types:
  - subject_type: DEPT
    contributor: PRINCIPAL # 仅数据权限主体

data_rules:
  - rule_code: store_rule
    rule_name: 门店数据隔离
    scope_type: STORE
    expression_type: IN

# 独立菜单树定义
menus:
  - menu_code: order_mgmt
    menu_name: 订单管理
    menu_type: DIR
    icon: shopping-cart
    sort_order: 1
    children:
      - menu_code: order_list
        menu_name: 订单列表
        menu_type: MENU
        path: /orders
        component: views/order/index.vue
        sort_order: 1

# 独立权限树定义（挂载 API、BUTTON、FIELD 等资源与数据规则）
permissions:
  - permission_code: order
    permission_name: 订单功能
    children:
      - permission_code: order:view
        permission_name: 查看订单
        data_rules:
          - store_rule
        resources:
          - type: API
            key: GET /api/orders
          - type: API
            key: GET /api/orders/:id
          - type: FIELD
            key: customer_phone
            description: 顾客手机号
      - permission_code: order:export
        permission_name: 导出订单
        resources:
          - type: BUTTON
            key: btn_order_export
          - type: API
            key: POST /api/orders/export
```

---

### 示例 2：模式 2（权限驱动菜单模式，PERMISSION_DRIVEN）

- **结构特点**：包含独立的 `menus` 菜单树结构，但管理端不提供菜单授权界面。在菜单树的叶子节点上通过 `permissions` 列表声明关联的功能权限。主体只需获得权限授权，系统根据主体拥有的有效权限匹配出叶子菜单，并递归向上推导出完整父子菜单树。

```yaml
app:
  app_code: mall_admin
  app_name: 商城管理后台
  mode: PERMISSION_DRIVEN

data_rules:
  - rule_code: store_rule
    rule_name: 门店数据隔离
    scope_type: STORE
    expression_type: IN

# 菜单树定义：叶子菜单声明所绑定的功能权限
menus:
  - menu_code: order_mgmt
    menu_name: 订单管理
    menu_type: DIR
    icon: shopping-cart
    children:
      - menu_code: order_list
        menu_name: 订单列表
        menu_type: MENU
        path: /orders
        component: views/order/index.vue
        # 关联功能权限：当主体拥有 order:view 时，自动展示该菜单及其父级目录
        permissions:
          - order:view

# 权限树定义
permissions:
  - permission_code: order
    permission_name: 订单功能
    children:
      - permission_code: order:view
        permission_name: 查看订单
        data_rules:
          - store_rule
        resources:
          - type: API
            key: GET /api/orders
          - type: API
            key: GET /api/orders/:id
      - permission_code: order:export
        permission_name: 导出订单
        resources:
          - type: BUTTON
            key: btn_order_export
          - type: API
            key: POST /api/orders/export
```

---

### 示例 3：模式 3（统一权限树模式，UNIFIED_TREE）

- **结构特点**：**不声明顶层 `menus` 块**。全局仅有一张统一的 `permissions` 树。菜单被作为一种特殊附属资源（`type: MENU`）挂载在权限节点下，菜单的上下级嵌套关系完全沿用权限树的层级结构（`parent_code`）。MENU 资源的 `meta` 未声明 `menu_name` 时，回退取所属权限的 `permission_name`。

```yaml
app:
  app_code: mall_admin
  app_name: 商城管理后台
  mode: UNIFIED_TREE

data_rules:
  - rule_code: store_rule
    rule_name: 门店数据隔离
    scope_type: STORE
    expression_type: IN

# 统一权限树：顶层节点挂载目录菜单资源，子权限挂载页面菜单资源及附属的 API/按钮/字段
permissions:
  - permission_code: order_mgmt
    permission_name: 订单管理
    sort_order: 1
    resources:
      - type: MENU
        key: menu_order_mgmt
        meta:
          menu_type: DIR
          icon: shopping-cart
    children:
      - permission_code: order:view
        permission_name: 订单列表
        sort_order: 1
        data_rules:
          - store_rule
        resources:
          - type: MENU
            key: menu_order_list
            meta:
              menu_type: MENU
              path: /orders
              component: views/order/index.vue
          - type: API
            key: GET /api/orders
          - type: API
            key: GET /api/orders/:id
          - type: FIELD
            key: customer_phone
            description: 顾客手机号
      - permission_code: order:export
        permission_name: 导出订单
        resources:
          - type: BUTTON
            key: btn_order_export
          - type: API
            key: POST /api/orders/export
```
