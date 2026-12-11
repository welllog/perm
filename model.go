package perm

import (
	"slices"
	"time"
)

// MaxResourceMetaBytes 限制单个附属资源 MetaInfo JSON 的最大字节数（32 KiB）。
const MaxResourceMetaBytes = 32 << 10

// MaxDataRuleExpressionBytes 限制单个数据规则 Expression 的最大字节数（32 KiB）。
const MaxDataRuleExpressionBytes = 32 << 10

// MaxPermissionDependsOn 限制单个功能权限 DependsOn 列表的最大条目数。
const MaxPermissionDependsOn = 32

// App 表示应用领域模型。
type App struct {
	AppCode   string    `json:"app_code"`
	AppName   string    `json:"app_name"`
	Status    Status    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// CreateAppInput 定义创建应用的入参；AppCode 不超过 64 字节且不允许包含 ':' 或空白字符。
type CreateAppInput struct {
	AppCode string
	AppName string
	Status  Status
}

// UpdateAppInput 定义更新应用的入参；Status 为空时保持原状态不变。
type UpdateAppInput struct {
	AppName string
	Status  Status
}

// SubjectType 表示主体类型的 contributor 配置。
type SubjectType struct {
	AppCode     string      `json:"app_code"`
	SubjectType string      `json:"subject_type"`
	Contributor Contributor `json:"contributor"`
	CreatedAt   time.Time   `json:"created_at"`
	UpdatedAt   time.Time   `json:"updated_at"`
}

// SubjectTypeInput 定义设置主体类型的入参，亦可用于 [AppConfig] 声明式导入导出。
type SubjectTypeInput struct {
	SubjectType string      `json:"subject_type" yaml:"subject_type"`
	Contributor Contributor `json:"contributor" yaml:"contributor"`
}

// RoleInfo 表示内置角色领域模型。
type RoleInfo struct {
	AppCode        string    `json:"app_code"`
	RoleCode       string    `json:"role_code"`
	RoleName       string    `json:"role_name"`
	Description    string    `json:"description"`
	Status         Status    `json:"status"`
	IsSuper        bool      `json:"is_super"`
	BoundUserCount int64     `json:"bound_user_count"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// RoleBrief 表示角色简要信息，适用于用户分配下拉或批量关联展示。
type RoleBrief struct {
	RoleCode string `json:"role_code"`
	RoleName string `json:"role_name"`
	Status   Status `json:"status"`
	IsSuper  bool   `json:"is_super"`
}

// CreateRoleInput 定义创建角色的入参；RoleCode 不超过 64 字节且不允许包含 ','。
type CreateRoleInput struct {
	RoleCode    string
	RoleName    string
	Description string
	Status      Status
	IsSuper     bool
}

// UpdateRoleInput 定义更新角色的入参；不允许修改 IsSuper。
type UpdateRoleInput struct {
	RoleCode    string
	RoleName    string
	Description string
	Status      Status
}

// PermissionGroup 表示功能权限分组领域模型，仅用于管理端两级分组视图展示。
type PermissionGroup struct {
	AppCode     string    `json:"app_code"`
	GroupCode   string    `json:"group_code"`
	GroupName   string    `json:"group_name"`
	Description string    `json:"description"`
	SortOrder   int       `json:"sort_order"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// CreatePermissionGroupInput 定义创建权限分组的入参。
type CreatePermissionGroupInput struct {
	GroupCode   string
	GroupName   string
	Description string
	SortOrder   int
}

// UpdatePermissionGroupInput 定义更新权限分组的入参。
type UpdatePermissionGroupInput struct {
	GroupCode   string
	GroupName   string
	Description string
	SortOrder   int
}

// Permission 表示功能权限领域模型。
type Permission struct {
	AppCode        string    `json:"app_code"`
	PermissionCode string    `json:"permission_code"`
	PermissionName string    `json:"permission_name"`
	Description    string    `json:"description"`
	GroupCode      string    `json:"group_code"`
	DependsOn      []string  `json:"depends_on,omitempty"`
	SortOrder      int       `json:"sort_order"`
	Status         Status    `json:"status"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// CreatePermissionInput 定义创建功能权限的入参。
type CreatePermissionInput struct {
	PermissionCode string
	PermissionName string
	Description    string
	GroupCode      string
	DependsOn      []string
	SortOrder      int
	Status         Status
}

// UpdatePermissionInput 定义更新功能权限的入参；除空 Status 保持原状态不变外，其余字段均为全量覆盖，
// 调用前请保留现有 GroupCode 与 DependsOn，传入空值将清空对应配置。
type UpdatePermissionInput struct {
	PermissionCode string
	PermissionName string
	Description    string
	GroupCode      string
	DependsOn      []string
	SortOrder      int
	Status         Status
}

// ResourceKey 唯一标识某权限下的一项附属资源。
type ResourceKey struct {
	PermissionCode string
	ResourceType   ResourceType
	ResourceKey    string
}

// FieldMeta 是库提供的标准 FIELD 附属资源元数据基座（可选使用）；
// 业务可将其匿名嵌入自定义结构体以扩展字段，通过 [EncodeResourceMeta] / [DecodeResourceMeta] 或 [ResourceMetaJSON.FieldMeta] 读写。
// 本结构体不实现自定义 JSON 编解码方法，确保匿名嵌入时字段扁平序列化到同一层 JSON 对象。
type FieldMeta struct {
	Label    string `json:"label,omitempty" yaml:"label,omitempty"`
	MaskRule string `json:"mask_rule,omitempty" yaml:"mask_rule,omitempty"`
}

// Resource 表示权限附属资源领域模型。
type Resource struct {
	AppCode        string       `json:"app_code"`
	PermissionCode string       `json:"permission_code"`
	ResourceType   ResourceType `json:"resource_type"`
	ResourceKey    string       `json:"resource_key"`
	Description    string       `json:"description"`
	// MetaInfo 存储任意合法 JSON 元数据（上限 [MaxResourceMetaBytes]）；FIELD 资源可使用标准基座 [FieldMeta]，
	// 通过 [EncodeResourceMeta]、[DecodeResourceMeta] 或 [ResourceMetaJSON.FieldMeta] 读写。
	MetaInfo  ResourceMetaJSON `json:"meta_info,omitzero"`
	Status    Status           `json:"status"`
	CreatedAt time.Time        `json:"created_at"`
	UpdatedAt time.Time        `json:"updated_at"`
}

// CreateResourceInput 定义创建附属资源的入参；Status 为空默认取 Enabled。
type CreateResourceInput struct {
	PermissionCode string
	ResourceType   ResourceType
	ResourceKey    string
	Description    string
	// MetaInfo 可通过 [EncodeResourceMeta] 将 [FieldMeta]、嵌入 [FieldMeta] 的自定义结构体或任意 JSON 值编码生成。
	MetaInfo ResourceMetaJSON
	Status   Status
}

// UpdateResourceInput 定义更新附属资源的入参；Status 为空时保持原状态不变。
type UpdateResourceInput struct {
	PermissionCode string
	ResourceType   ResourceType
	ResourceKey    string
	Description    string
	// MetaInfo 可通过 [EncodeResourceMeta] 将 [FieldMeta]、嵌入 [FieldMeta] 的自定义结构体或任意 JSON 值编码生成。
	MetaInfo ResourceMetaJSON
	Status   Status
}

// ResourceFilter 控制 ListAppResources 的查询范围。
type ResourceFilter struct {
	PermissionCode string
	ResourceType   ResourceType
	EnabledOnly    bool
}

// Grant 表示主体功能权限授权条目。
type Grant struct {
	PermissionCode string `json:"permission_code"`
	Effect         Effect `json:"effect"`
}

// AllowGrants 将权限编码列表转换为全 ALLOW 授权条目切片。
func AllowGrants(permCodes ...string) []Grant {
	grants := make([]Grant, len(permCodes))
	for i, code := range permCodes {
		grants[i] = Grant{PermissionCode: code, Effect: Allow}
	}
	return grants
}

// DenyGrants 将权限编码列表转换为全 DENY 授权条目切片。
func DenyGrants(permCodes ...string) []Grant {
	grants := make([]Grant, len(permCodes))
	for i, code := range permCodes {
		grants[i] = Grant{PermissionCode: code, Effect: Deny}
	}
	return grants
}

// DataRule 表示数据权限规则领域模型。
type DataRule struct {
	AppCode        string         `json:"app_code"`
	RuleCode       string         `json:"rule_code"`
	RuleName       string         `json:"rule_name"`
	ScopeType      string         `json:"scope_type"`
	ExpressionType ExpressionType `json:"expression_type"`
	Expression     string         `json:"expression"`
	Description    string         `json:"description"`
	Status         Status         `json:"status"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
}

// CreateDataRuleInput 定义创建数据规则的入参；ScopeType 与 ExpressionType 创建后不可修改。
type CreateDataRuleInput struct {
	RuleCode       string
	RuleName       string
	ScopeType      string
	ExpressionType ExpressionType
	Expression     string
	Description    string
	Status         Status
}

// UpdateDataRuleInput 定义更新数据规则的入参；不允许修改 ScopeType 与 ExpressionType。
type UpdateDataRuleInput struct {
	RuleCode    string
	RuleName    string
	Expression  string
	Description string
	Status      Status
}

// MenuMeta 是库提供的标准前端菜单元数据基座（可选使用）；
// 业务可将其匿名嵌入自定义结构体以扩展字段，通过 [EncodeMenuMeta] / [DecodeMenuMeta] 或 [MenuMetaJSON.Standard] 读写。
// 本结构体不实现自定义 JSON 编解码方法，确保匿名嵌入时字段扁平序列化到同一层 JSON 对象。
type MenuMeta struct {
	Path      string `json:"path,omitempty" yaml:"path,omitempty"`
	Component string `json:"component,omitempty" yaml:"component,omitempty"`
	Icon      string `json:"icon,omitempty" yaml:"icon,omitempty"`
	Redirect  string `json:"redirect,omitempty" yaml:"redirect,omitempty"`
	Hidden    bool   `json:"hidden,omitempty" yaml:"hidden,omitempty"`
}

// Menu 表示菜单领域模型。
type Menu struct {
	AppCode    string `json:"app_code"`
	ParentCode string `json:"parent_code"`
	MenuCode   string `json:"menu_code"`
	MenuName   string `json:"menu_name"`
	SortOrder  int    `json:"sort_order"`
	IsPublic   bool   `json:"is_public"`
	// Meta 存储 JSON 对象格式的菜单元数据（上限 [MaxMenuMetaBytes]）；可使用标准基座 [MenuMeta] 或其匿名嵌入扩展结构体，
	// 通过 [EncodeMenuMeta]、[DecodeMenuMeta] 或 [MenuMetaJSON.Standard] 读写。
	Meta      MenuMetaJSON `json:"meta,omitzero"`
	Status    Status       `json:"status"`
	CreatedAt time.Time    `json:"created_at"`
	UpdatedAt time.Time    `json:"updated_at"`
}

// CreateMenuInput 定义创建菜单的入参；Status 为空默认取 Enabled。
type CreateMenuInput struct {
	MenuCode   string
	ParentCode string
	MenuName   string
	SortOrder  int
	IsPublic   bool
	// Meta 可通过 [EncodeMenuMeta] 将 [MenuMeta] 或嵌入 [MenuMeta] 的自定义结构体编码生成。
	Meta   MenuMetaJSON
	Status Status
}

// UpdateMenuInput 定义更新菜单的入参；Status 为空时保持原状态不变。
type UpdateMenuInput struct {
	MenuCode   string
	ParentCode string
	MenuName   string
	SortOrder  int
	IsPublic   bool
	// Meta 可通过 [EncodeMenuMeta] 将 [MenuMeta] 或嵌入 [MenuMeta] 的自定义结构体编码生成。
	Meta   MenuMetaJSON
	Status Status
}

// MenuPermission 表示菜单与功能权限的关联条目。
type MenuPermission struct {
	MenuCode       string `json:"menu_code"`
	PermissionCode string `json:"permission_code"`
}

// PermissionDataRule 表示功能权限与数据规则的绑定关系。
type PermissionDataRule struct {
	PermissionCode string `json:"permission_code"`
	RuleCode       string `json:"rule_code"`
}

// FieldGrant 表示主体字段级授权条目。
type FieldGrant struct {
	FieldCode string      `json:"field_code"`
	Effect    FieldEffect `json:"effect"`
}

// MenuNode 表示运行时或管理端返回的树形菜单节点。
type MenuNode struct {
	MenuCode  string `json:"menu_code"`
	MenuName  string `json:"menu_name"`
	SortOrder int    `json:"sort_order"`
	IsPublic  bool   `json:"is_public,omitempty"`
	// Meta 为原始 JSON 对象；可通过 [MenuMetaJSON.Standard]、[DecodeMenuMeta] 或整树解码函数 [DecodeMenuTree] 转为强类型结构。
	Meta     MenuMetaJSON `json:"meta,omitzero"`
	Children []*MenuNode  `json:"children,omitempty"`
}

// TypedMenuNode 表示将 Meta 解码为强类型结构体的树形菜单节点。
type TypedMenuNode[M any] struct {
	MenuCode  string              `json:"menu_code"`
	MenuName  string              `json:"menu_name"`
	SortOrder int                 `json:"sort_order"`
	IsPublic  bool                `json:"is_public,omitempty"`
	Meta      M                   `json:"meta,omitzero"`
	Children  []*TypedMenuNode[M] `json:"children,omitempty"`
}

// PermissionGroupView 表示管理端两级权限分组视图中的单个分组节点（仅包含启用权限，且权限的 DependsOn 已过滤非启用/不存在编码）；
// GroupCode 为空字符串表示未分组的权限集合。
type PermissionGroupView struct {
	GroupCode   string       `json:"group_code"`
	GroupName   string       `json:"group_name"`
	Description string       `json:"description,omitempty"`
	SortOrder   int          `json:"sort_order"`
	Permissions []Permission `json:"permissions"`
}

// MenuPermissionNodeType 表示管理端多级菜单权限树的节点类型。
type MenuPermissionNodeType string

const (
	MenuPermissionNodeMenu       MenuPermissionNodeType = "menu"
	MenuPermissionNodePermission MenuPermissionNodeType = "permission"
)

// MenuPermissionNode 表示管理端多级菜单权限树的节点；
// Key 为树内全局唯一标识（菜单节点为 "menu/<menu_code>"，菜单下权限节点为 "perm/<escaped_menu_code>/<permission_code>"，
// 其中 menu_code 中的 "%" 与 "/" 分别转义为 "%25" 与 "%2F"，一级未关联菜单的权限节点为 "perm//<permission_code>"）；
// Code 始终保留原始 menu_code 或 permission_code，同一权限关联多个菜单时会以不同 Key、相同 Code 出现多次。
type MenuPermissionNode struct {
	Key         string                 `json:"key"`
	Type        MenuPermissionNodeType `json:"type"`
	Code        string                 `json:"code"`
	Name        string                 `json:"name"`
	Description string                 `json:"description,omitempty"`
	DependsOn   []string               `json:"depends_on,omitempty"`
	Children    []*MenuPermissionNode  `json:"children,omitempty"`
}

// DataScopeGrant 表示主体在某数据规则下直接配置的数据范围；All 为 true 时表示全量权限且 IDs 为空。
type DataScopeGrant struct {
	All bool     `json:"all"`
	IDs []string `json:"ids"`
}

// AllDataScope 构造全量数据范围授权。
func AllDataScope() DataScopeGrant {
	return DataScopeGrant{All: true}
}

// DataScopeIDs 构造指定 ID 集合的数据范围授权。
func DataScopeIDs(ids ...string) DataScopeGrant {
	return DataScopeGrant{IDs: ids}
}

// DataScope 分发规则和合并后的有效范围；All 为 true 时 IDs 为空。
type DataScope struct {
	Rule DataRule `json:"rule"`
	All  bool     `json:"all"`
	IDs  []string `json:"ids"`
}

// IsCustom 判断当前数据规则是否为由业务侧自行解释 Expression 的 CUSTOM 规则。
func (d DataScope) IsCustom() bool {
	return d.Rule.ExpressionType == Custom
}

// IsEmpty 判断当前数据范围是否确定为空（非全量且无任何具体范围标识）；
// 对 CUSTOM 规则始终返回 false，避免非 IN 表达式规则在调用侧被误判为无数据权限。
func (d DataScope) IsEmpty() bool {
	if d.IsCustom() {
		return false
	}
	return !d.All && len(d.IDs) == 0
}

// Contains 判断当前数据范围是否包含指定的具体 scopeID（不含空字符串与 "*" 通配哨兵）。
// 该方法面向 IN 规则；CUSTOM 规则仍需业务侧结合 Rule.Expression 自行评估。
func (d DataScope) Contains(scopeID string) bool {
	if scopeID == "" || scopeID == "*" {
		return false
	}
	if d.All {
		return true
	}
	return slices.Contains(d.IDs, scopeID)
}

// FieldAccess 表示功能权限下的字段裁决映射；MASK 需要业务自行执行脱敏。
// 运行时（APIDecision.FieldAccess / PermissionScope.FieldAccess）仅包含最终可见档位（WRITE、READ、MASK），
// 控制平面（SetFieldGrants / GetFieldGrants / ListFieldGrants）可读写包含 FieldDeny 在内的四档显式规则。
type FieldAccess map[string]FieldEffect

// IsVisible 判断字段是否对主体可见（WRITE、READ 或 MASK）；返回 false 表示隐藏。
func (f FieldAccess) IsVisible(code string) bool {
	effect := f[code]
	return effect == Write || effect == Read || effect == Mask
}

// NeedMask 判断字段是否需要业务侧脱敏展示（MASK）。
func (f FieldAccess) NeedMask(code string) bool { return f[code] == Mask }

// CanRead 判断字段是否允许明文读取（READ 或 WRITE）。
func (f FieldAccess) CanRead(code string) bool { return f[code] == Read || f[code] == Write }

// CanWrite 判断字段是否允许写入（WRITE）。
func (f FieldAccess) CanWrite(code string) bool { return f[code] == Write }

// DeleteOptions 控制删除保护行为。
type DeleteOptions struct {
	Force bool
}

// ImportOptions 控制全量声明式导入（ImportConfig / ImportJSON / ImportYAML）的删除保护行为。
// 默认（AllowDelete=false）下，若导入会导致删除存量顶级定义（权限、数据规则、菜单、主体类型）
// 或 FIELD 资源（防止级联清空关联字段授权），则直接返回 ErrProtected 并回滚事务；
// 设为 true 时放行上述对象的级联删除（同步清理关联授权表）。
// permission_groups 仅用于管理端展示，导入时移除未使用的分组不受 AllowDelete 阻塞且不递增 revision；
// 对象内部的属性变更（API/BUTTON 资源、权限-规则绑定、菜单-权限关联）始终按配置全量同步。
type ImportOptions struct {
	AllowDelete bool
}

// PageOptions 定义分页查询参数。
type PageOptions struct {
	Offset          int
	Limit           int
	IncludeDisabled bool
}

// RoleListOptions 定义角色分页与筛选参数。
// Status 指定时按该状态精确筛选；Status 为空时，IncludeDisabled 为 false 仅返回启用角色，为 true 返回全部状态。
// Keyword 去除首尾空白后非空时，直接以 "%keyword%" 对 role_code 与 role_name 执行底层数据库 SQL LIKE 匹配（不做库内大小写转换或通配符转义，建议业务侧自行统一大小写规范）。
type RoleListOptions struct {
	Offset          int
	Limit           int
	IncludeDisabled bool
	Status          Status
	Keyword         string
	IsSuper         *bool
}

// Page 表示通用分页查询结果。
type Page[T any] struct {
	Items []T   `json:"items"`
	Total int64 `json:"total"`
}
