package perm

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
)

const maxRevisionRetries = 2

type sessionContextKey struct{}

// WithSession 将请求级鉴权 Session 绑定到 context，供同一请求链路的下游服务复用。
// 切勿跨请求缓存或复用绑定了 Session 的 context。
func WithSession(ctx context.Context, sess *Session) context.Context {
	return context.WithValue(ctx, sessionContextKey{}, sess)
}

// SessionFromContext 从 context 中提取请求级鉴权 Session。
func SessionFromContext(ctx context.Context) (*Session, bool) {
	if ctx == nil {
		return nil, false
	}
	sess, ok := ctx.Value(sessionContextKey{}).(*Session)
	return sess, ok && sess != nil
}

// sessionState 保存单次请求在固定版本 rev 下逐步懒加载的阶段状态，受 Session.mu 保护：
// rev -> core(+prefetched ur:/role:) -> expanded -> eval；发生并发版本变更时整块重置。
type sessionState struct {
	rev          uint64
	core         *coreRuntimeMeta
	prefetched   prefetchedCache
	expandedDone bool
	expanded     []resolvedSubject
	super        bool
	eval         *evaluation
}

// Session 表示绑定固定应用与主体集合的单请求鉴权会话，并发安全。
// 在同一请求内连续执行权限、接口、菜单、数据范围与字段权限查询时，Session 自动复用主体展开与位图评估结果，
// 避免重复查询缓存并防止漏传主体。
type Session struct {
	runtime   *Runtime
	appCode   string
	subjects  []Subject
	validated atomic.Bool

	mu    sync.Mutex
	state sessionState
}

// AppCode 返回当前会话绑定的应用编码。
func (s *Session) AppCode() string { return s.appCode }

// Subjects 返回当前会话绑定的主体集合拷贝。
func (s *Session) Subjects() []Subject {
	return slices.Clone(s.subjects)
}

// CheckPermission 判断会话主体是否拥有指定功能权限；显式 DENY 优先于所有 ALLOW。
func (s *Session) CheckPermission(ctx context.Context, permCode string) (bool, error) {
	return retrySession(ctx, s, func() (bool, error) {
		eval, err := s.evalState(ctx)
		if err != nil {
			return false, err
		}
		return eval.has(permCode), nil
	})
}

// CheckPermissions 批量判断会话主体是否拥有指定的多个功能权限。
func (s *Session) CheckPermissions(ctx context.Context, permCodes ...string) (map[string]bool, error) {
	return retrySession(ctx, s, func() (map[string]bool, error) {
		eval, err := s.evalState(ctx)
		if err != nil {
			return nil, err
		}
		result := make(map[string]bool, len(permCodes))
		for _, code := range permCodes {
			if _, seen := result[code]; !seen {
				result[code] = eval.has(code)
			}
		}
		return result, nil
	})
}

// GetPermissions 返回会话主体拥有的全部有效功能权限 code（按字典序稳定排序）。
func (s *Session) GetPermissions(ctx context.Context) ([]string, error) {
	return retrySession(ctx, s, func() ([]string, error) {
		eval, err := s.evalState(ctx)
		if err != nil {
			return nil, err
		}
		return eval.grantedPermissionCodes(), nil
	})
}

// GetMenuTree 按公共菜单标记及会话主体拥有的有效权限推导可见菜单树。
func (s *Session) GetMenuTree(ctx context.Context) ([]*MenuNode, error) {
	return retrySession(ctx, s, func() ([]*MenuNode, error) {
		eval, err := s.evalState(ctx)
		if err != nil {
			return nil, err
		}
		if !eval.appEnabled() {
			return []*MenuNode{}, nil
		}
		menusMeta, err := s.runtime.getMenusMeta(ctx, s.appCode, eval.rev)
		if err != nil {
			return nil, err
		}
		return buildMenuTree(eval, menusMeta), nil
	})
}

// GetResources 返回会话主体有权访问的附属资源列表，支持按 ResourceType 过滤。
func (s *Session) GetResources(ctx context.Context, types ...ResourceType) ([]Resource, error) {
	filter, err := buildResourceTypeFilter(types)
	if err != nil {
		return nil, err
	}
	return retrySession(ctx, s, func() ([]Resource, error) {
		eval, err := s.evalState(ctx)
		if err != nil {
			return nil, err
		}
		if !eval.appEnabled() {
			return []Resource{}, nil
		}
		resources, err := s.runtime.getResourcesMeta(ctx, s.appCode, eval.rev)
		if err != nil {
			return nil, err
		}
		return filterGrantedResources(eval, resources, filter), nil
	})
}

// CheckAPI 唯一匹配最具体的路由模板，并对该路由挂载的全部有效权限执行 ANY 放行判定。
func (s *Session) CheckAPI(ctx context.Context, method, path string) (bool, error) {
	prep, err := prepareAPIRequest(method, path)
	if err != nil {
		return false, err
	}
	return retrySession(ctx, s, func() (bool, error) {
		rev, core, err := s.ensureCore(ctx)
		if err != nil {
			return false, err
		}
		if core.app.status != Enabled {
			return false, nil
		}
		routesMeta, err := s.runtime.getRoutesMeta(ctx, s.appCode, rev)
		if err != nil {
			return false, err
		}
		rawMatched, routeHit := routesMeta.matchPrepared(prep)
		if !routeHit || !hasAnyEnabledPerm(core.perms, rawMatched) {
			return false, nil
		}

		eval, err := s.evalState(ctx)
		if err != nil {
			return false, err
		}
		if eval.rev != rev {
			if !eval.appEnabled() {
				return false, nil
			}
			routesMeta, err = s.runtime.getRoutesMeta(ctx, s.appCode, eval.rev)
			if err != nil {
				return false, err
			}
			rawMatched, routeHit = routesMeta.matchPrepared(prep)
			if !routeHit {
				return false, nil
			}
		}
		return hasAnyGrantedPerm(eval, rawMatched), nil
	})
}

// AuthorizeAPI 匹配最具体的路由模板并返回结构化裁决结果 APIDecision。
// 后续可直接基于返回的 APIDecision 获取数据范围与字段权限，避免二次路由匹配与权限编码硬编码。
func (s *Session) AuthorizeAPI(ctx context.Context, method, path string) (*APIDecision, error) {
	prep, err := prepareAPIRequest(method, path)
	if err != nil {
		return nil, err
	}
	return retrySession(ctx, s, func() (*APIDecision, error) {
		rev, core, err := s.ensureCore(ctx)
		if err != nil {
			return nil, err
		}
		dec, err := s.matchAPIRoute(ctx, rev, core, method, path, prep)
		if err != nil || !dec.matched || len(dec.matchedPermissions) == 0 {
			return dec, err
		}

		eval, err := s.evalState(ctx)
		if err != nil {
			return nil, err
		}
		// 并发刷新导致版本推进时，按新版本路由表重新匹配，避免跨版本拼装决策。
		if eval.rev != rev {
			dec, err = s.matchAPIRoute(ctx, eval.rev, eval.core, method, path, prep)
			if err != nil || !dec.matched || len(dec.matchedPermissions) == 0 {
				return dec, err
			}
		}
		dec.permissions = filterGrantedPerms(eval, dec.matchedPermissions)
		dec.allowed = len(dec.permissions) > 0
		return dec, nil
	})
}

// Permission 返回绑定具体功能权限编码的细粒度鉴权视图（受功能权限门禁与权限贡献主体过滤保护）。
func (s *Session) Permission(permCode string) PermissionScope {
	return PermissionScope{session: s, permCode: permCode}
}

// GlobalData 返回全局/代码直控模式下的数据规则查询与校验视图（不做功能权限门禁，忽略权限绑定与主体 Contributor 类型，直接合并展开后的全部主体）。
func (s *Session) GlobalData(ruleCode string) GlobalDataScope {
	return GlobalDataScope{session: s, ruleCode: ruleCode}
}

// GlobalDataScopes 批量查询多条指定数据规则在全局/代码直控模式下的合并范围（单次 SQL 批查，不加载功能权限位图，忽略权限绑定与主体 Contributor 类型）。
// ruleCodes 为空时返回空 map；任一规则不存在或已禁用时整批返回 ErrNotFound；应用禁用时返回包含所有去重 ruleCode 的空范围映射。
func (s *Session) GlobalDataScopes(ctx context.Context, ruleCodes ...string) (map[string]DataScope, error) {
	return s.globalDataScopes(ctx, ruleCodes)
}

type expandedSnapshot struct {
	rev        uint64
	appEnabled bool
	expanded   []resolvedSubject
	super      bool
}

func (s *Session) validate() error {
	if s == nil || s.runtime == nil {
		return fmt.Errorf("%w: session is nil", ErrInvalid)
	}
	if s.validated.Load() {
		return nil
	}
	if !validateAppCode(s.appCode) {
		return fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if err := validateSubjects(s.subjects); err != nil {
		return err
	}
	s.validated.Store(true)
	return nil
}

func (s *Session) ensureCoreLocked(ctx context.Context) error {
	if s.state.core != nil {
		return nil
	}
	rev := s.state.rev
	var prefetched prefetchedCache
	if rev == 0 {
		var err error
		rev, prefetched, err = s.runtime.fetchRevisionWithPrefetch(ctx, s.appCode, s.subjects)
		if err != nil {
			return err
		}
	}
	core, err := s.runtime.getCoreMeta(ctx, s.appCode, rev)
	if err != nil {
		return err
	}
	s.state.rev = rev
	s.state.core = core
	s.state.prefetched = prefetched
	return nil
}

func (s *Session) ensureExpandedLocked(ctx context.Context) error {
	if s.state.expandedDone {
		return nil
	}
	prefetched := s.state.prefetched
	s.state.prefetched = nil
	expanded, super, err := s.runtime.expandSubjects(ctx, s.appCode, s.state.core, s.subjects, prefetched)
	if err != nil {
		return err
	}
	s.state.expanded = expanded
	s.state.super = super
	s.state.expandedDone = true
	return nil
}

func (s *Session) ensureCore(ctx context.Context) (uint64, *coreRuntimeMeta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ensureCoreLocked(ctx); err != nil {
		return 0, nil, err
	}
	return s.state.rev, s.state.core, nil
}

func (s *Session) expandedState(ctx context.Context) (expandedSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.state.expandedDone {
		if err := s.ensureCoreLocked(ctx); err != nil {
			return expandedSnapshot{}, err
		}
		if err := s.ensureExpandedLocked(ctx); err != nil {
			return expandedSnapshot{}, err
		}
	}
	return expandedSnapshot{
		rev:        s.state.rev,
		appEnabled: s.state.core.app.status == Enabled,
		expanded:   s.state.expanded,
		super:      s.state.super,
	}, nil
}

func (s *Session) evalState(ctx context.Context) (*evaluation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.eval != nil {
		return s.state.eval, nil
	}
	if err := s.ensureCoreLocked(ctx); err != nil {
		return nil, err
	}
	if !s.state.expandedDone {
		prefetched := s.state.prefetched
		s.state.prefetched = nil
		expanded, super, eval, err := s.runtime.expandAndBuildEvaluation(
			ctx, s.appCode, s.state.rev, s.state.core, s.subjects, prefetched,
		)
		if err != nil {
			return nil, err
		}
		s.state.expanded = expanded
		s.state.super = super
		s.state.expandedDone = true
		s.state.eval = eval
		return s.state.eval, nil
	}
	eval, err := s.runtime.buildEvaluation(ctx, s.appCode, s.state.rev, s.state.core, s.state.expanded, s.state.super)
	if err != nil {
		return nil, err
	}
	s.state.eval = eval
	return s.state.eval, nil
}

func (s *Session) refreshRevision(ctx context.Context, failedRev uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.rev != 0 && s.state.rev != failedRev {
		return nil
	}
	s.state = sessionState{}
	latestRev, err := s.runtime.resolveLatestRevision(ctx, s.appCode, failedRev)
	if err != nil {
		return err
	}
	s.state.rev = latestRev
	return nil
}

func retrySession[T any](ctx context.Context, s *Session, fn func() (T, error)) (T, error) {
	var zero T
	if err := s.validate(); err != nil {
		return zero, err
	}
	for attempt := range maxRevisionRetries + 1 {
		val, err := fn()
		if err == nil {
			return val, nil
		}
		ce, ok := errors.AsType[concurrentChangeError](err)
		if !ok {
			return val, err
		}
		if attempt == maxRevisionRetries {
			return zero, ErrConcurrentChange
		}
		if err := s.refreshRevision(ctx, ce.rev); err != nil {
			return zero, err
		}
	}
	return zero, ErrConcurrentChange
}
