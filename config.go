package perm

// AppConfig 表示应用的完整静态声明式配置，可作为 [Admin.ImportConfig] / [Admin.ExportConfig] 的核心模型，
// 并同时支持标准 JSON 与 YAML 序列化（对应 [Admin.ImportYAML]、[Admin.ExportYAML]、[Admin.ImportJSON]、[Admin.ExportJSON]）。
// 角色与动态主体授权不在静态声明式配置范围内。
type AppConfig struct {
	App              AppConfigInfo           `json:"app" yaml:"app"`
	SubjectTypes     []SubjectTypeInput      `json:"subject_types,omitempty" yaml:"subject_types,omitempty"`
	DataRules        []DataRuleConfig        `json:"data_rules,omitempty" yaml:"data_rules,omitempty"`
	PermissionGroups []PermissionGroupConfig `json:"permission_groups,omitempty" yaml:"permission_groups,omitempty"`
	Menus            []MenuConfig            `json:"menus,omitempty" yaml:"menus,omitempty"`
	Permissions      []PermissionConfig      `json:"permissions,omitempty" yaml:"permissions,omitempty"`
}

// AppConfigInfo 表示 [AppConfig] 中的应用基础信息；AppCode 不超过 64 字节且不允许包含 ':' 或空白字符，Status 省略时默认为 [Enabled]。
type AppConfigInfo struct {
	AppCode string `json:"app_code" yaml:"app_code"`
	AppName string `json:"app_name" yaml:"app_name"`
	Status  Status `json:"status,omitempty" yaml:"status,omitempty"`
}

// PermissionGroupConfig 表示 [AppConfig] 中的权限分组声明。
type PermissionGroupConfig struct {
	GroupCode   string `json:"group_code" yaml:"group_code"`
	GroupName   string `json:"group_name" yaml:"group_name"`
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
	SortOrder   int    `json:"sort_order,omitempty" yaml:"sort_order,omitempty"`
}

// DataRuleConfig 表示 [AppConfig] 中的数据权限规则声明；已存在规则的 ScopeType 与 ExpressionType 不可修改。
type DataRuleConfig struct {
	RuleCode       string         `json:"rule_code" yaml:"rule_code"`
	RuleName       string         `json:"rule_name" yaml:"rule_name"`
	ScopeType      string         `json:"scope_type" yaml:"scope_type"`
	ExpressionType ExpressionType `json:"expression_type" yaml:"expression_type"`
	Expression     string         `json:"expression,omitempty" yaml:"expression,omitempty"`
	Description    string         `json:"description,omitempty" yaml:"description,omitempty"`
	Status         Status         `json:"status,omitempty" yaml:"status,omitempty"`
}

// ResourceConfig 表示 [PermissionConfig] 下挂载的附属资源声明（API / BUTTON / FIELD）。
type ResourceConfig struct {
	Type        ResourceType `json:"type" yaml:"type"`
	Key         string       `json:"key" yaml:"key"`
	Description string       `json:"description,omitempty" yaml:"description,omitempty"`
	Status      Status       `json:"status,omitempty" yaml:"status,omitempty"`
	// Meta 存储资源 JSON 元数据；FIELD 资源推荐使用 [FieldMeta] 与 [EncodeResourceMeta] 构造。
	Meta ResourceMetaJSON `json:"meta,omitzero" yaml:"meta,omitempty"`
}

// PermissionConfig 表示 [AppConfig] 中的扁平功能权限声明。
type PermissionConfig struct {
	PermissionCode string           `json:"permission_code" yaml:"permission_code"`
	PermissionName string           `json:"permission_name" yaml:"permission_name"`
	Description    string           `json:"description,omitempty" yaml:"description,omitempty"`
	GroupCode      string           `json:"group_code,omitempty" yaml:"group_code,omitempty"`
	DependsOn      []string         `json:"depends_on,omitempty" yaml:"depends_on,omitempty"`
	SortOrder      int              `json:"sort_order,omitempty" yaml:"sort_order,omitempty"`
	Status         Status           `json:"status,omitempty" yaml:"status,omitempty"`
	Resources      []ResourceConfig `json:"resources,omitempty" yaml:"resources,omitempty"`
	DataRules      []string         `json:"data_rules,omitempty" yaml:"data_rules,omitempty"`
}

// MenuConfig 表示 [AppConfig] 中的树形菜单节点声明。
type MenuConfig struct {
	MenuCode  string `json:"menu_code" yaml:"menu_code"`
	MenuName  string `json:"menu_name" yaml:"menu_name"`
	SortOrder int    `json:"sort_order,omitempty" yaml:"sort_order,omitempty"`
	IsPublic  bool   `json:"is_public,omitempty" yaml:"is_public,omitempty"`
	Status    Status `json:"status,omitempty" yaml:"status,omitempty"`
	// Meta 存储 JSON 对象格式的菜单元数据；推荐使用 [MenuMeta] 与 [EncodeMenuMeta] 构造。
	Meta        MenuMetaJSON `json:"meta,omitzero" yaml:"meta,omitempty"`
	Permissions []string     `json:"permissions,omitempty" yaml:"permissions,omitempty"`
	Children    []MenuConfig `json:"children,omitempty" yaml:"children,omitempty"`
}
