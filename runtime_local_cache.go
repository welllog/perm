package perm

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/welllog/perm/internal/bitmap"

	"github.com/maypok86/otter/v2"
	"github.com/welllog/golib/setz"
)

type localCacheKind uint8

const (
	kindCore localCacheKind = iota + 1
	kindRoutes
	kindResources
	kindFields
	kindMenus
	kindDataRules
)

type localKey struct {
	kind localCacheKind
	app  string
	rev  uint64
}

// concurrentChangeError 在内部携带冲突时观测到的版本号，供 Session.refreshRevision 精确自愈；
// 对外通过 Unwrap 保持 errors.Is(err, ErrConcurrentChange) 语义。
type concurrentChangeError struct {
	rev uint64
}

func (e concurrentChangeError) Error() string { return ErrConcurrentChange.Error() }
func (e concurrentChangeError) Unwrap() error { return ErrConcurrentChange }

type appRuntimeMeta struct {
	status       Status
	urPrefix     string
	rolePrefix   string
	grPrefix     string
	grRolePrefix string
}

type coreRuntimeMeta struct {
	app          appRuntimeMeta
	subjectTypes map[string]Contributor
	perms        *permRuntimeMeta
}

type permEntry struct {
	uid    uint64
	status Status
}

type permCodeUID struct {
	code string
	uid  uint64
}

type permRuntimeMeta struct {
	byCode         map[string]permEntry
	active         bitmap.Bitmap
	orderedEnabled []permCodeUID
}

type compiledMenuNode struct {
	parentIdx int
	menuCode  string
	menuName  string
	sortOrder int
	isPublic  bool
	meta      MenuMetaJSON
	permCodes []string
}

type menuRuntimeMeta struct {
	nodes []compiledMenuNode
}

type dataRuleRuntimeMeta struct {
	rules       map[string]DataRule
	linksByPerm map[string][]string
}

func (r *Runtime) getLocalCache() (*otter.Cache[localKey, any], error) {
	if l1 := r.localCache.Load(); l1 != nil {
		return l1, nil
	}
	r.localMu.Lock()
	defer r.localMu.Unlock()
	if l1 := r.localCache.Load(); l1 != nil {
		return l1, nil
	}
	if r.closed {
		return nil, nil
	}
	l1, err := otter.New(&otter.Options[localKey, any]{
		MaximumSize:      r.localCapacity,
		ExpiryCalculator: otter.ExpiryAccessing[localKey, any](r.localTTL),
	})
	if err != nil {
		return nil, err
	}
	r.localCache.Store(l1)
	return l1, nil
}

func (r *Runtime) close() {
	r.localMu.Lock()
	if r.closed {
		r.localMu.Unlock()
		return
	}
	r.closed = true
	l1 := r.localCache.Swap(nil)
	r.localMu.Unlock()

	if l1 != nil {
		l1.StopAllGoroutines()
		l1.InvalidateAll()
	}
}

func (r *Runtime) evictLocalCache(appCode string) {
	l1 := r.localCache.Load()
	if l1 == nil {
		return
	}
	for k := range l1.Keys() {
		if k.app == appCode {
			l1.Invalidate(k)
		}
	}
}

func loadLocal[T any](
	ctx context.Context,
	rt *Runtime,
	key localKey,
	verifyRev bool,
	fetch func(context.Context) (T, error),
) (T, error) {
	var zero T
	l1, err := rt.getLocalCache()
	if err != nil {
		return zero, err
	}
	if l1 != nil {
		if cached, ok := l1.GetIfPresent(key); ok {
			return cached.(T), nil
		}
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}

	sfKey := fmt.Sprintf("%d:%s:%d", key.kind, key.app, key.rev)
	ch := rt.flight.DoChan(sfKey, func() (any, error) {
		if l1 := rt.localCache.Load(); l1 != nil {
			if cached, ok := l1.GetIfPresent(key); ok {
				return cached, nil
			}
		}
		loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rt.loadTimeout)
		defer cancel()

		val, err := fetch(loadCtx)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				rt.evictLocalCache(key.app)
			}
			return nil, err
		}
		if verifyRev {
			actualRev, err := rt.client.store.GetAppRevision(loadCtx, key.app)
			if err != nil {
				if errors.Is(err, ErrNotFound) {
					rt.evictLocalCache(key.app)
				}
				return nil, err
			}
			if actualRev != key.rev {
				return nil, concurrentChangeError{rev: key.rev}
			}
		}
		if l1 := rt.localCache.Load(); l1 != nil {
			// 设计取舍（Intentional Trade-off）：L1 键自身携带 (kind, app, rev) 且写入前已向 DB 核验 actualRev == rev，
			// 不在进程内额外维护 latestRev 状态机或引入跨节点 epoch；适用前提：DeleteApp 后不会在 LocalCacheTTL 内立即以同 appCode 重建，
			// 若发生库回滚/重建则由 SyncCache / resolveLatestRevision / ErrNotFound 显式驱逐本机 L1 或待 TTL 过期。
			l1.Set(key, val)
		}
		return val, nil
	})
	return awaitSingleflight[T](ctx, ch)
}

func (r *Runtime) getCoreMeta(ctx context.Context, appCode string, rev uint64) (*coreRuntimeMeta, error) {
	key := localKey{kind: kindCore, app: appCode, rev: rev}
	return loadLocal(ctx, r, key, false, func(loadCtx context.Context) (*coreRuntimeMeta, error) {
		subjectTypeRows, err := r.client.store.ListSubjectTypes(loadCtx, appCode)
		if err != nil {
			return nil, err
		}
		permRows, err := r.client.store.ListPermissionsRuntime(loadCtx, appCode)
		if err != nil {
			return nil, err
		}
		appRT, err := r.client.store.GetAppRuntime(loadCtx, appCode)
		if err != nil {
			return nil, err
		}
		if appRT.Revision != rev {
			return nil, concurrentChangeError{rev: rev}
		}

		contributors := make(map[string]Contributor, len(subjectTypeRows))
		for _, row := range subjectTypeRows {
			contributors[row.SubjectType] = row.Contributor
		}

		permsMeta, err := buildPermRuntimeMeta(permRows)
		if err != nil {
			return nil, err
		}

		grPrefix := cacheKeySubjectGrantsPrefix(appCode)
		core := &coreRuntimeMeta{
			app: appRuntimeMeta{
				status:       appRT.Status,
				urPrefix:     cacheKeyUserRolesPrefix(appCode),
				rolePrefix:   cacheKeyRolePrefix(appCode),
				grPrefix:     grPrefix,
				grRolePrefix: grPrefix + "ROLE:",
			},
			subjectTypes: contributors,
			perms:        permsMeta,
		}
		return core, nil
	})
}

func buildPermRuntimeMeta(rows []permissionRuntime) (*permRuntimeMeta, error) {
	meta := &permRuntimeMeta{
		byCode:         make(map[string]permEntry, len(rows)),
		orderedEnabled: make([]permCodeUID, 0, len(rows)),
	}
	for _, row := range rows {
		if row.PermUID > bitmap.MaxPermUID {
			return nil, fmt.Errorf("%w: %w", ErrInvalid, bitmap.ErrUIDOutOfRange)
		}
		meta.byCode[row.PermissionCode] = permEntry{uid: row.PermUID, status: row.Status}
		if row.Status == Enabled {
			if err := meta.active.Set(row.PermUID); err != nil {
				return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
			}
			meta.orderedEnabled = append(meta.orderedEnabled, permCodeUID{code: row.PermissionCode, uid: row.PermUID})
		}
	}
	cmpCode := func(a, b permCodeUID) int { return cmp.Compare(a.code, b.code) }
	if !slices.IsSortedFunc(meta.orderedEnabled, cmpCode) {
		slices.SortFunc(meta.orderedEnabled, cmpCode)
	}
	return meta, nil
}

func (r *Runtime) getRoutesMeta(ctx context.Context, appCode string, rev uint64) (*routeMatcher, error) {
	key := localKey{kind: kindRoutes, app: appCode, rev: rev}
	return loadLocal(ctx, r, key, true, func(loadCtx context.Context) (*routeMatcher, error) {
		rows, err := r.client.store.ListAPIRoutesRuntime(loadCtx, appCode)
		if err != nil {
			return nil, err
		}
		entries := make([]routeEntry, len(rows))
		for i, row := range rows {
			entries[i] = routeEntry{
				PermissionCode: row.PermissionCode,
				Key:            row.ResourceKey,
				Status:         row.Status,
			}
		}
		return buildRouteEntries(entries)
	})
}

func (r *Runtime) getResourcesMeta(ctx context.Context, appCode string, rev uint64) ([]Resource, error) {
	key := localKey{kind: kindResources, app: appCode, rev: rev}
	return loadLocal(ctx, r, key, true, func(loadCtx context.Context) ([]Resource, error) {
		rows, err := r.client.store.ListResources(loadCtx, appCode, ResourceFilter{EnabledOnly: true})
		if err != nil {
			return nil, err
		}
		if !slices.IsSortedFunc(rows, cmpResourceOrder) {
			slices.SortFunc(rows, cmpResourceOrder)
		}
		return rows, nil
	})
}

func cmpResourceOrder(left, right Resource) int {
	return cmp.Or(
		cmp.Compare(left.PermissionCode, right.PermissionCode),
		cmp.Compare(left.ResourceType, right.ResourceType),
		cmp.Compare(left.ResourceKey, right.ResourceKey),
	)
}

func (r *Runtime) getFieldsMeta(ctx context.Context, appCode string, rev uint64) (map[string]setz.Set[string], error) {
	key := localKey{kind: kindFields, app: appCode, rev: rev}
	return loadLocal(ctx, r, key, true, func(loadCtx context.Context) (map[string]setz.Set[string], error) {
		rows, err := r.client.store.ListEnabledFieldsRuntime(loadCtx, appCode)
		if err != nil {
			return nil, err
		}
		fieldsByPerm := make(map[string]setz.Set[string])
		for _, row := range rows {
			fields := fieldsByPerm[row.PermissionCode]
			if fields == nil {
				fields = make(setz.Set[string])
				fieldsByPerm[row.PermissionCode] = fields
			}
			fields.Add(row.FieldCode)
		}
		return fieldsByPerm, nil
	})
}

func (r *Runtime) getMenusMeta(ctx context.Context, appCode string, rev uint64) (*menuRuntimeMeta, error) {
	key := localKey{kind: kindMenus, app: appCode, rev: rev}
	return loadLocal(ctx, r, key, true, func(loadCtx context.Context) (*menuRuntimeMeta, error) {
		menus, err := r.client.store.ListMenus(loadCtx, appCode, true)
		if err != nil {
			return nil, err
		}
		links, err := r.client.store.ListAllMenuPermissions(loadCtx, appCode)
		if err != nil {
			return nil, err
		}
		return compileMenuRuntimeMeta(menus, links), nil
	})
}

func (r *Runtime) getDataRulesMeta(ctx context.Context, appCode string, rev uint64) (*dataRuleRuntimeMeta, error) {
	key := localKey{kind: kindDataRules, app: appCode, rev: rev}
	return loadLocal(ctx, r, key, true, func(loadCtx context.Context) (*dataRuleRuntimeMeta, error) {
		rules, err := r.client.store.ListDataRules(loadCtx, appCode, false)
		if err != nil {
			return nil, err
		}
		links, err := r.client.store.ListAllPermissionDataRules(loadCtx, appCode)
		if err != nil {
			return nil, err
		}
		meta := &dataRuleRuntimeMeta{
			rules:       make(map[string]DataRule, len(rules)),
			linksByPerm: make(map[string][]string),
		}
		for _, rule := range rules {
			meta.rules[rule.RuleCode] = rule
		}
		for _, link := range links {
			meta.linksByPerm[link.PermissionCode] = append(meta.linksByPerm[link.PermissionCode], link.RuleCode)
		}
		return meta, nil
	})
}
