// Package perm 提供多应用 RBAC、数据范围、字段策略与菜单计算。
package perm

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrNotFound        = errors.New("perm: record not found")
	ErrInvalid         = errors.New("perm: invalid argument")
	ErrProtected       = errors.New("perm: deletion protected")
	ErrMode            = errors.New("perm: unsupported menu mode")
	ErrNotSingleInRule = errors.New("perm: expected exactly one enabled IN rule")
	ErrCustomRule      = errors.New("perm: CUSTOM rules require business evaluation")
	ErrRuleBound       = errors.New("perm: global rule is bound to a permission")
)

type Status string

const (
	Enabled  Status = "enabled"
	Disabled Status = "disabled"
)

type Mode string

const (
	DualTrack        Mode = "DUAL_TRACK"
	PermissionDriven Mode = "PERMISSION_DRIVEN"
	UnifiedTree      Mode = "UNIFIED_TREE"
)

type Contributor string

const (
	Qualified Contributor = "QUALIFIED"
	Principal Contributor = "PRINCIPAL"
)

type Effect string

const (
	Allow Effect = "ALLOW"
	Deny  Effect = "DENY"
)

type ResourceType string

const (
	API          ResourceType = "API"
	Button       ResourceType = "BUTTON"
	Field        ResourceType = "FIELD"
	MenuResource ResourceType = "MENU"
)

type ExpressionType string

const (
	In     ExpressionType = "IN"
	Custom ExpressionType = "CUSTOM"
)

type FieldEffect string

const (
	Write     FieldEffect = "WRITE"
	Read      FieldEffect = "READ"
	Mask      FieldEffect = "MASK"
	FieldDeny FieldEffect = "DENY"
)

type MenuType string

const (
	Directory MenuType = "DIR"
	PageMenu  MenuType = "MENU"
)

// Subject 是不可变的 TYPE:KEY 主体；角色只由 USER 自动展开。
type Subject struct{ kind, key string }

// User 构造用户主体。
func User(key string) Subject { return Sub("USER", key) }

// Role 构造角色主体。
func Role(key string) Subject { return Sub("ROLE", key) }

// Sub 构造业务主体，参数在调用接口时校验。
func Sub(kind, key string) Subject { return Subject{kind, key} }
func (s Subject) String() string   { return s.kind + ":" + s.key }
func (s Subject) Type() string     { return s.kind }
func (s Subject) Key() string      { return s.key }
func (s Subject) valid() bool {
	return s.kind != "" && !strings.ContainsAny(s.kind, ": \t\n\r") && s.key != "" && len(s.String()) <= 255
}

// ParseSubject 解析持久化主体。
func ParseSubject(v string) (Subject, error) {
	k, id, ok := strings.Cut(v, ":")
	s := Sub(k, id)
	if !ok || !s.valid() {
		return Subject{}, fmt.Errorf("%w: subject %q", ErrInvalid, v)
	}
	return s, nil
}
func (s Subject) MarshalText() ([]byte, error) {
	if !s.valid() {
		return nil, ErrInvalid
	}
	return []byte(s.String()), nil
}
func (s *Subject) UnmarshalText(v []byte) error {
	x, e := ParseSubject(string(v))
	if e == nil {
		*s = x
	}
	return e
}

// Record 保存数据库主键与时间；业务 API 使用各自的 code。
type Record struct {
	ID        uint64    `gorm:"primaryKey" json:"-" yaml:"-"`
	CreatedAt time.Time `yaml:"-"`
	UpdatedAt time.Time `yaml:"-"`
}
type AppConfig struct {
	Mode Mode `json:"mode" yaml:"mode"`
}
type App struct {
	Record
	AppCode    string    `gorm:"size:64;uniqueIndex:uk_app_code" yaml:"app_code"`
	AppName    string    `gorm:"size:128" yaml:"app_name"`
	Status     Status    `gorm:"size:32" yaml:"status"`
	Config     AppConfig `gorm:"serializer:json;type:text" yaml:"config"`
	PermUIDSeq uint64    `yaml:"-"`
	Revision   uint64    `yaml:"-"`
}

func (App) TableName() string { return "auth_app" }

type SubjectType struct {
	Record
	AppCode     string      `gorm:"size:64;uniqueIndex:uk_subject_type" yaml:"-"`
	SubjectType string      `gorm:"size:32;uniqueIndex:uk_subject_type" yaml:"subject_type"`
	Contributor Contributor `gorm:"size:16" yaml:"contributor"`
}

func (SubjectType) TableName() string { return "auth_subject_type" }

type Permission struct {
	Record
	AppCode        string `gorm:"size:64;uniqueIndex:uk_permission;uniqueIndex:uk_perm_uid;index:ix_permission_parent" yaml:"-"`
	PermissionCode string `gorm:"size:64;uniqueIndex:uk_permission" yaml:"permission_code"`
	PermissionName string `gorm:"size:128" yaml:"permission_name"`
	Description    string `gorm:"size:512" yaml:"description"`
	ParentCode     string `gorm:"size:64;index:ix_permission_parent" yaml:"-"`
	SortOrder      int    `yaml:"sort_order"`
	Status         Status `gorm:"size:32" yaml:"status"`
	PermUID        uint64 `gorm:"uniqueIndex:uk_perm_uid" yaml:"-"`
}

func (Permission) TableName() string { return "auth_permission" }

type Resource struct {
	Record
	AppCode        string          `gorm:"size:64;uniqueIndex:uk_permission_resource;index:ix_resource_key" yaml:"-"`
	PermissionCode string          `gorm:"size:64;uniqueIndex:uk_permission_resource" yaml:"-"`
	ResourceType   ResourceType    `gorm:"size:32;uniqueIndex:uk_permission_resource;index:ix_resource_key" yaml:"type"`
	ResourceKey    string          `gorm:"size:255;uniqueIndex:uk_permission_resource;index:ix_resource_key" yaml:"key"`
	Description    string          `gorm:"size:512" yaml:"description"`
	MetaInfo       json.RawMessage `gorm:"serializer:json;type:text" yaml:"-"`
	Status         Status          `gorm:"size:32" yaml:"status"`
}

func (Resource) TableName() string { return "auth_permission_resource" }

type Grant struct {
	Record
	AppCode        string `gorm:"size:64;uniqueIndex:uk_grant;index:ix_grant_permission"`
	Subject        string `gorm:"size:255;uniqueIndex:uk_grant"`
	PermissionCode string `gorm:"size:64;uniqueIndex:uk_grant;index:ix_grant_permission"`
	Effect         Effect `gorm:"size:16"`
}

func (Grant) TableName() string { return "auth_grant" }

type DataRule struct {
	Record
	AppCode        string         `gorm:"size:64;uniqueIndex:uk_data_rule" yaml:"-"`
	RuleCode       string         `gorm:"size:64;uniqueIndex:uk_data_rule" yaml:"rule_code"`
	RuleName       string         `gorm:"size:128" yaml:"rule_name"`
	ScopeType      string         `gorm:"size:32" yaml:"scope_type"`
	ExpressionType ExpressionType `gorm:"size:16" yaml:"expression_type"`
	Expression     string         `gorm:"type:text" yaml:"expression"`
	Description    string         `gorm:"size:512" yaml:"description"`
	Status         Status         `gorm:"size:32" yaml:"status"`
}

func (DataRule) TableName() string { return "auth_data_rule" }

type PermissionDataRule struct {
	Record
	AppCode        string `gorm:"size:64;uniqueIndex:uk_permission_data_rule;index:ix_pdr_rule"`
	PermissionCode string `gorm:"size:64;uniqueIndex:uk_permission_data_rule"`
	RuleCode       string `gorm:"size:64;uniqueIndex:uk_permission_data_rule;index:ix_pdr_rule"`
}

func (PermissionDataRule) TableName() string { return "auth_permission_data_rule" }

type DataGrant struct {
	Record
	AppCode  string `gorm:"size:64;uniqueIndex:uk_grant_data_scope;index:ix_data_rule"`
	Subject  string `gorm:"size:255;uniqueIndex:uk_grant_data_scope"`
	RuleCode string `gorm:"size:64;uniqueIndex:uk_grant_data_scope;index:ix_data_rule"`
	ScopeID  string `gorm:"size:128;uniqueIndex:uk_grant_data_scope"`
}

func (DataGrant) TableName() string { return "auth_grant_data_scope" }

type FieldGrant struct {
	Record
	AppCode        string      `gorm:"size:64;uniqueIndex:uk_grant_field_rule;index:ix_field_permission"`
	Subject        string      `gorm:"size:255;uniqueIndex:uk_grant_field_rule"`
	PermissionCode string      `gorm:"size:64;uniqueIndex:uk_grant_field_rule;index:ix_field_permission"`
	FieldCode      string      `gorm:"size:64;uniqueIndex:uk_grant_field_rule"`
	Effect         FieldEffect `gorm:"size:16"`
}

func (FieldGrant) TableName() string { return "auth_grant_field_rule" }

type RoleInfo struct {
	Record
	AppCode     string `gorm:"size:64;uniqueIndex:uk_role"`
	RoleCode    string `gorm:"size:64;uniqueIndex:uk_role"`
	RoleName    string `gorm:"size:128"`
	Description string `gorm:"size:512"`
	Status      Status `gorm:"size:32"`
}

func (RoleInfo) TableName() string { return "auth_role" }

type UserRole struct {
	Record
	AppCode  string `gorm:"size:64;uniqueIndex:uk_user_role;index:ix_user_role_role"`
	UserID   string `gorm:"size:128;uniqueIndex:uk_user_role"`
	RoleCode string `gorm:"size:64;uniqueIndex:uk_user_role;index:ix_user_role_role"`
}

func (UserRole) TableName() string { return "auth_user_role" }

type MenuMeta struct {
	MenuName  string          `json:"menu_name,omitempty" yaml:"menu_name"`
	MenuType  MenuType        `json:"menu_type" yaml:"menu_type"`
	Path      string          `json:"path,omitempty" yaml:"path"`
	Component string          `json:"component,omitempty" yaml:"component"`
	Icon      string          `json:"icon,omitempty" yaml:"icon"`
	SortOrder int             `json:"sort_order" yaml:"sort_order"`
	IsVisible *bool           `json:"is_visible,omitempty" yaml:"is_visible"`
	Redirect  string          `json:"redirect,omitempty" yaml:"redirect"`
	Meta      json.RawMessage `gorm:"serializer:json;type:text" json:"meta,omitempty" yaml:"-"`
}
type Menu struct {
	Record
	AppCode    string `gorm:"size:64;uniqueIndex:uk_menu;index:ix_menu_parent" yaml:"-"`
	ParentCode string `gorm:"size:64;index:ix_menu_parent" yaml:"-"`
	MenuCode   string `gorm:"size:64;uniqueIndex:uk_menu" yaml:"menu_code"`
	MenuMeta   `gorm:"embedded" yaml:",inline"`
	Status     Status `gorm:"size:32" yaml:"status"`
}

func (Menu) TableName() string { return "auth_menu" }

type MenuGrant struct {
	Record
	AppCode  string `gorm:"size:64;uniqueIndex:uk_menu_grant;index:ix_menu_grant_menu"`
	Subject  string `gorm:"size:255;uniqueIndex:uk_menu_grant"`
	MenuCode string `gorm:"size:64;uniqueIndex:uk_menu_grant;index:ix_menu_grant_menu"`
	Effect   Effect `gorm:"size:16"`
}

func (MenuGrant) TableName() string { return "auth_menu_grant" }

type MenuPermission struct {
	Record
	AppCode        string `gorm:"size:64;uniqueIndex:uk_menu_permission;index:ix_mp_permission"`
	MenuCode       string `gorm:"size:64;uniqueIndex:uk_menu_permission"`
	PermissionCode string `gorm:"size:64;uniqueIndex:uk_menu_permission;index:ix_mp_permission"`
}

func (MenuPermission) TableName() string { return "auth_menu_permission" }

// MenuNode 是运行时菜单，Children 按排序值与 code 稳定排序。
type MenuNode struct {
	MenuCode string `json:"menu_code"`
	MenuMeta
	Children []*MenuNode `json:"children,omitempty"`
}
type PermissionNode struct {
	Permission
	Children []*PermissionNode `json:"children,omitempty"`
}

// DataScope 分发规则和授权范围；All 为 true 时 IDs 为空。
type DataScope struct {
	Rule DataRule
	All  bool
	IDs  []string
}

// FieldAccess 仅包含可见字段；MASK 需要业务自行执行脱敏。
type FieldAccess map[string]FieldEffect

func (f FieldAccess) CanRead(code string) bool  { return f[code] == Read || f[code] == Write }
func (f FieldAccess) CanWrite(code string) bool { return f[code] == Write }

type DeleteOptions struct{ Force bool }
type PageOptions struct {
	Offset, Limit   int
	IncludeDisabled bool
}
type Page[T any] struct {
	Items []T
	Total int64
}
