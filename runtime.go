package perm

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maypok86/otter/v2"
	"golang.org/x/sync/singleflight"
)

// Runtime 提供运行时鉴权与权限下发能力，并发安全；仅能通过 Client.Runtime 或 AppClient.Runtime 获取。
// 本地 L1 缓存按需懒初始化，仅在首次读取运行时元数据时创建。
type Runtime struct {
	client        *Client
	cacheTTL      time.Duration
	localTTL      time.Duration
	localCapacity int
	loadTimeout   time.Duration
	leaseTTL      time.Duration

	localCache atomic.Pointer[otter.Cache[localKey, any]]
	localMu    sync.Mutex
	closed     bool
	flight     singleflight.Group
}

// NewSession 创建绑定固定应用与主体集合的单请求鉴权会话。
// 会话在单请求生命周期内复用已解析的版本号、主体展开结果与权限位图，防止漏传主体与重复查缓存。
// 会话并发安全，但不得跨业务请求长期缓存。
func (r *Runtime) NewSession(appCode string, subjects ...Subject) *Session {
	return &Session{
		runtime:  r,
		appCode:  appCode,
		subjects: slices.Clone(subjects),
	}
}

// CheckPermission 判断主体集合是否拥有指定功能权限；显式 DENY 优先于所有 ALLOW。
func (r *Runtime) CheckPermission(ctx context.Context, appCode, permCode string, subjects ...Subject) (bool, error) {
	return r.ephemeralSession(appCode, subjects).CheckPermission(ctx, permCode)
}

// CheckPermissions 批量判断主体集合是否拥有指定的多个功能权限（单次评估与位图查询）；显式 DENY 优先于所有 ALLOW。
// 返回映射包含所有传入的去重 permCode；应用禁用、权限不存在或无权时对应值为 false。
func (r *Runtime) CheckPermissions(ctx context.Context, appCode string, permCodes []string, subjects ...Subject) (map[string]bool, error) {
	return r.ephemeralSession(appCode, subjects).CheckPermissions(ctx, permCodes...)
}

// GetPermissions 返回主体集合拥有的全部有效功能权限 code（按字典序稳定排序）。
func (r *Runtime) GetPermissions(ctx context.Context, appCode string, subjects ...Subject) ([]string, error) {
	return r.ephemeralSession(appCode, subjects).GetPermissions(ctx)
}

// GetMenuTree 按公共菜单标记及主体拥有的有效权限推导可见菜单树，自动补齐启用祖先目录并消隐空目录；
// Meta 作为前端元数据原样保留。
func (r *Runtime) GetMenuTree(ctx context.Context, appCode string, subjects ...Subject) ([]*MenuNode, error) {
	return r.ephemeralSession(appCode, subjects).GetMenuTree(ctx)
}

// GetResources 返回主体集合有权访问的附属资源列表，支持按 ResourceType 过滤。
func (r *Runtime) GetResources(ctx context.Context, appCode string, types []ResourceType, subjects ...Subject) ([]Resource, error) {
	return r.ephemeralSession(appCode, subjects).GetResources(ctx, types...)
}

// CheckAPI 唯一匹配最具体的路由模板，并对该路由挂载的全部有效权限执行 ANY 放行判定。
// path 须为不含 query（?）与 fragment（#）的原始转义路径，即 r.URL.EscapedPath()；禁止传入已解码的 r.URL.Path：解码会把 %2F 变成路径分隔符（路由漂移到其它模板），含字面 % 的路径还会被二次解码报错。
func (r *Runtime) CheckAPI(ctx context.Context, appCode, method, path string, subjects ...Subject) (bool, error) {
	return r.ephemeralSession(appCode, subjects).CheckAPI(ctx, method, path)
}

// AuthorizeAPI 匹配最具体的路由模板并返回结构化裁决结果 APIDecision；
// 后续可直接从 APIDecision 派生所命中的权限数据范围与字段权限，避免重复匹配路由或重复求值主体。
func (r *Runtime) AuthorizeAPI(ctx context.Context, appCode, method, path string, subjects ...Subject) (*APIDecision, error) {
	return r.NewSession(appCode, subjects...).AuthorizeAPI(ctx, method, path)
}

// GetGlobalDataScope 获取指定启用数据规则在全局/代码直控模式下的合并范围；
// 不经过功能权限门禁，忽略权限绑定与主体 Contributor 类型，不加载功能权限位图。
func (r *Runtime) GetGlobalDataScope(ctx context.Context, appCode, ruleCode string, subjects ...Subject) (DataScope, error) {
	return r.ephemeralSession(appCode, subjects).GlobalData(ruleCode).Scope(ctx)
}

// GetGlobalDataScopes 批量获取多条指定启用数据规则在全局/代码直控模式下的合并范围（单次 SQL 批查）；
// 不经过功能权限门禁，忽略权限绑定与主体 Contributor 类型，不加载功能权限位图。
func (r *Runtime) GetGlobalDataScopes(ctx context.Context, appCode string, ruleCodes []string, subjects ...Subject) (map[string]DataScope, error) {
	return r.ephemeralSession(appCode, subjects).GlobalDataScopes(ctx, ruleCodes...)
}

// CheckGlobalData 校验指定启用 IN 类型数据规则在全局/代码直控模式下是否包含目标 scopeID；
// 不经过功能权限门禁，忽略权限绑定与主体 Contributor 类型，不加载功能权限位图。
func (r *Runtime) CheckGlobalData(ctx context.Context, appCode, ruleCode, scopeID string, subjects ...Subject) (bool, error) {
	return r.ephemeralSession(appCode, subjects).GlobalData(ruleCode).Check(ctx, scopeID)
}

// CheckGlobalDataBatch 批量校验指定启用 IN 类型数据规则在全局/代码直控模式下是否包含各目标 scopeID（单次索引点查）；
// 不经过功能权限门禁，忽略权限绑定与主体 Contributor 类型，不加载功能权限位图。
func (r *Runtime) CheckGlobalDataBatch(ctx context.Context, appCode, ruleCode string, scopeIDs []string, subjects ...Subject) (map[string]bool, error) {
	return r.ephemeralSession(appCode, subjects).GlobalData(ruleCode).CheckBatch(ctx, scopeIDs)
}

func (r *Runtime) ephemeralSession(appCode string, subjects []Subject) *Session {
	return &Session{
		runtime:  r,
		appCode:  appCode,
		subjects: subjects,
	}
}
