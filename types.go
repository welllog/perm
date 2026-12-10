package perm

// Status 表示配置实体的启停状态。
type Status string

const (
	Enabled  Status = "enabled"
	Disabled Status = "disabled"
)

// Contributor 表示主体类型在授权中的贡献类别。
type Contributor string

const (
	Qualified Contributor = "QUALIFIED"
	Principal Contributor = "PRINCIPAL"
)

// Effect 表示功能权限授权效果。
type Effect string

const (
	Allow Effect = "ALLOW"
	Deny  Effect = "DENY"
)

// ResourceType 表示挂载在功能权限下的附属资源类型。
type ResourceType string

const (
	API    ResourceType = "API"
	Button ResourceType = "BUTTON"
	Field  ResourceType = "FIELD"
)

// ExpressionType 表示数据规则的表达类型。
type ExpressionType string

const (
	In     ExpressionType = "IN"
	Custom ExpressionType = "CUSTOM"
)

// FieldEffect 表示字段权限的四档裁决效果。
type FieldEffect string

const (
	Write     FieldEffect = "WRITE"
	Read      FieldEffect = "READ"
	Mask      FieldEffect = "MASK"
	FieldDeny FieldEffect = "DENY"
)

// Dialect 表示持久化数据库方言类型。
type Dialect string

const (
	MySQL    Dialect = "mysql"
	Postgres Dialect = "postgres"
	SQLite   Dialect = "sqlite"
)

// EventKind 表示库内非敏感运行时或同步观测事件类别。
type EventKind string

const (
	EventCacheCorrupt         EventKind = "cache_corrupt"
	EventCacheSyncRetry       EventKind = "cache_sync_retry"
	EventLeaseReleaseFail     EventKind = "lease_release_fail"
	EventCacheVersionMismatch EventKind = "cache_version_mismatch"
)

// Event 描述库内发生的可观测事件，不包含任何敏感主体授权明细。
type Event struct {
	Kind    EventKind
	AppCode string
	Err     error
}
