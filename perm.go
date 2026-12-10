// Package perm 提供多应用 RBAC、数据范围、字段策略与菜单计算门面。
//
// 源码结构导航：
//   - 门面与公共模型：perm.go（Client 入口与缓存补偿）、app_client.go（单应用视图）、types.go（枚举与事件）、
//     subject.go（Subject）、model.go（领域模型）、config.go（导入导出模型）、menu_meta.go、resource_meta.go、
//     validate.go、errors.go、cache.go、schema.go
//   - 控制平面（Admin）：admin.go（基座）、admin_app.go、admin_role.go、admin_permission.go、admin_resource.go、
//     admin_menu.go、admin_data_rule.go、admin_grant.go、admin_import.go、admin_export.go
//   - 运行时平面（Runtime）：runtime.go（无状态入口）、runtime_session.go（Session 状态机与重试）、
//     runtime_api.go（APIDecision）、runtime_scope.go（PermissionScope/GlobalDataScope）、
//     runtime_eval.go、runtime_policy.go、runtime_local_cache.go（L1）、runtime_l2.go（L2）、runtime_lease.go（L2 租约）、route.go、menutree.go
//   - 存储层（Store）：store.go（接口）、store_dialect.go、store_err.go、store_sql.go、store_sql_meta.go、
//     store_sql_def.go、store_sql_grant.go
package perm

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/welllog/golib/slicez"
)

const (
	defaultCacheTTL         = 5 * time.Minute
	defaultLocalCapacity    = 1024
	defaultLoadTimeout      = 10 * time.Second
	defaultLeaseTTL         = 4 * time.Second
	defaultCacheSyncTimeout = 3 * time.Second
)

// Options 指定 Client 依赖与运行参数：
//   - Cache：可选分布式缓存（推荐实现 [AtomicCache]，如 rediscache.Cache）；为空时仍按需启用本地 L1 缓存并仅以单条索引查询校验版本；
//   - CacheTTL：L2 缓存键过期时间（默认 5m）；
//   - LocalCacheTTL：本地 L1 元数据条目的空闲滑动过期时间（TTI，默认等于 CacheTTL）；
//   - LocalCacheCapacity：本地 L1 缓存条目上限（默认 1024）；
//   - LoadTimeout：应用级元数据与版本 singleflight 后台回源 DB 的超时上限（默认 10s）；
//   - LeaseTTL：L2 防脏填租约的占位过期时间（默认 4s）；过短会导致慢查询回源后 CAS 静默放弃回填，过长会拉长进程意外崩溃后单键持续穿透窗口；
//   - CacheSyncTimeout：管理写事务提交后异步脱钩同步缓存的超时上限（默认 3s）；
//   - Location：指定写入数据库与扫描返回时间戳所使用的时区，为空时默认使用 time.Local；
//     若使用 MySQL（DATETIME 无时区列），请务必在 DSN 中开启 parseTime=true（否则未配 loc 时按 UTC 写库却按 Location 读出无时区字符串会产生偏移），
//     若希望库内字面量也为目标时区请同步配置对应 loc 参数（如 parseTime=true&loc=Local）。
type Options struct {
	DB                 *sql.DB
	Dialect            Dialect
	Cache              Cache
	Location           *time.Location
	CacheTTL           time.Duration
	LocalCacheTTL      time.Duration
	LocalCacheCapacity int
	LoadTimeout        time.Duration
	LeaseTTL           time.Duration
	CacheSyncTimeout   time.Duration
	OnEvent            func(Event)

	store storeBackend // 仅用于内部测试注入
}

// Client 是对外唯一构造入口与聚合门面，并发安全，提供 Admin 控制平面、Runtime 运行时平面与 App 单应用绑定视图。
type Client struct {
	store            storeBackend
	cache            Cache
	atomicCache      AtomicCache
	cacheSyncTimeout time.Duration
	onEvent          func(Event)
	admin            Admin
	runtime          Runtime
}

// New 创建可并发使用的 Client 实例；默认缓存 TTL 为 5 分钟，本地缓存容量 1024。
// 本地 L1 缓存按需懒初始化，仅在首次触发运行时元数据读取时创建。
func New(opts Options) (*Client, error) {
	if opts.Location == nil {
		opts.Location = time.Local
	}
	backend := opts.store
	if backend == nil {
		if opts.DB == nil {
			return nil, fmt.Errorf("%w: DB is required", ErrInvalid)
		}
		if !validDialect(opts.Dialect) {
			return nil, fmt.Errorf("%w: unsupported dialect %q", ErrInvalid, opts.Dialect)
		}
		backend = newSQLStore(opts.DB, opts.Dialect, opts.Location)
	}
	if opts.LocalCacheCapacity == 0 {
		opts.LocalCacheCapacity = defaultLocalCapacity
	}
	if opts.LocalCacheCapacity < 1 {
		return nil, fmt.Errorf("%w: LocalCacheCapacity must be >= 1", ErrInvalid)
	}
	if opts.CacheTTL == 0 {
		opts.CacheTTL = defaultCacheTTL
	}
	if opts.CacheTTL < time.Millisecond {
		return nil, fmt.Errorf("%w: CacheTTL must be >= 1ms", ErrInvalid)
	}
	durations := []struct {
		name string
		val  *time.Duration
		def  time.Duration
	}{
		{"LocalCacheTTL", &opts.LocalCacheTTL, opts.CacheTTL},
		{"LoadTimeout", &opts.LoadTimeout, defaultLoadTimeout},
		{"LeaseTTL", &opts.LeaseTTL, defaultLeaseTTL},
		{"CacheSyncTimeout", &opts.CacheSyncTimeout, defaultCacheSyncTimeout},
	}
	for _, d := range durations {
		if *d.val == 0 {
			*d.val = d.def
		}
		if *d.val < time.Millisecond {
			return nil, fmt.Errorf("%w: %s must be >= 1ms", ErrInvalid, d.name)
		}
	}

	atomicCache, _ := opts.Cache.(AtomicCache)
	c := &Client{
		store:            backend,
		cache:            opts.Cache,
		atomicCache:      atomicCache,
		cacheSyncTimeout: opts.CacheSyncTimeout,
		onEvent:          opts.OnEvent,
	}
	c.admin = Admin{client: c}
	c.runtime = Runtime{
		client:        c,
		cacheTTL:      opts.CacheTTL,
		localTTL:      opts.LocalCacheTTL,
		localCapacity: opts.LocalCacheCapacity,
		loadTimeout:   opts.LoadTimeout,
		leaseTTL:      opts.LeaseTTL,
	}
	return c, nil
}

// Admin 返回控制平面视图，所有管理写入直接持久化到数据库并按需更新版本或清理缓存键。
func (c *Client) Admin() *Admin { return &c.admin }

// Runtime 返回运行时平面视图，走按需懒初始化的 L1 本地缓存与可选分布式缓存。
func (c *Client) Runtime() *Runtime { return &c.runtime }

// App 返回绑定固定 appCode 的单应用操作视图，免去每次调用重复传入 appCode。
func (c *Client) App(appCode string) *AppClient {
	return &AppClient{client: c, appCode: appCode}
}

// Close 释放本地缓存后台协程；外部注入的数据库与 Redis 连接由调用方管理。重复调用安全幂等。
func (c *Client) Close() {
	c.runtime.close()
}

// SyncCache 将数据库中的应用最新版本补发（或当未实现 AtomicCache 时安全失效删除）到分布式缓存，用于恢复 CacheSyncError；
// 若分布式缓存中存在高于数据库真实版本的异常值（如清库重建或回滚后残留），会自动清理异常高版本并对齐到真实版本。
func (c *Client) SyncCache(ctx context.Context, appCode string) error {
	if !validateAppCode(appCode) {
		return fmt.Errorf("%w: app_code", ErrInvalid)
	}
	rev, err := c.store.GetAppRevision(ctx, appCode)
	if err != nil {
		return c.handleSyncRevisionErr(ctx, appCode, err)
	}
	if c.cache == nil {
		c.runtime.evictLocalCache(appCode)
		return nil
	}
	verKey := cacheKeyVersion(appCode)
	if c.atomicCache != nil {
		raw, hit, getErr := c.cache.Get(ctx, verKey)
		if getErr != nil {
			return wrapCacheErr(ctx, getErr)
		}
		if hit {
			cachedRev, valid := parseCacheRevision(raw)
			if !valid {
				if err := c.atomicCache.MCompareAndDel(ctx, []string{verKey}, raw); err != nil {
					return wrapCacheErr(ctx, err)
				}
				if afterDelRev, afterErr := c.store.GetAppRevision(ctx, appCode); afterErr != nil {
					return c.handleSyncRevisionErr(ctx, appCode, afterErr)
				} else if afterDelRev > rev {
					rev = afterDelRev
				}
			} else if cachedRev > rev {
				// 先读到 cachedRev 再回查 DB：若期间并发写入已推进 DB 到 >= cachedRev，说明非异常高版本，绝不能删键。
				latestDBRev, recheckErr := c.store.GetAppRevision(ctx, appCode)
				if recheckErr != nil {
					return c.handleSyncRevisionErr(ctx, appCode, recheckErr)
				}
				rev = latestDBRev
				if rev < cachedRev {
					if err := c.atomicCache.MCompareAndDel(ctx, []string{verKey}, raw); err != nil {
						return wrapCacheErr(ctx, err)
					}
					if afterDelRev, afterErr := c.store.GetAppRevision(ctx, appCode); afterErr != nil {
						return c.handleSyncRevisionErr(ctx, appCode, afterErr)
					} else if afterDelRev > rev {
						rev = afterDelRev
					}
				}
			}
		}
	}
	if err := wrapCacheErr(ctx, c.publishOrInvalidateVersionRaw(ctx, appCode, rev)); err != nil {
		return err
	}
	c.runtime.evictLocalCache(appCode)
	return nil
}

// RecoverCacheSync 对 *CacheSyncError 执行标准补偿恢复：若存在待补发版本则执行 SyncCache，再清理待删缓存键。
// err 为 nil 时返回 nil；若 err 不包含 *CacheSyncError，则原样返回 err，便于直接包裹控制平面写调用。
// 若部分或全部补偿仍失败，返回仅保留未恢复项的新 *CacheSyncError，同时保留底层错误链（如 ErrCacheUnavailable）。
func (c *Client) RecoverCacheSync(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	var syncErr *CacheSyncError
	if !errors.As(err, &syncErr) || syncErr == nil {
		return err
	}
	var (
		errs       []error
		remainRev  uint64
		remainKeys []string
	)
	if syncErr.revision > 0 {
		if syncRecoverErr := c.SyncCache(ctx, syncErr.AppCode); syncRecoverErr != nil && !errors.Is(syncRecoverErr, ErrNotFound) {
			remainRev = syncErr.revision
			errs = append(errs, syncRecoverErr)
		}
	}
	if len(syncErr.keys) > 0 && c.cache != nil {
		if rem, delErr := deleteCacheKeysChunked(ctx, c.cache, syncErr.keys); delErr != nil {
			remainKeys = append([]string(nil), rem...)
			errs = append(errs, wrapCacheErr(ctx, delErr))
		}
	}
	if len(errs) > 0 {
		return &CacheSyncError{
			AppCode:  syncErr.AppCode,
			revision: remainRev,
			keys:     remainKeys,
			Err:      errors.Join(errs...),
		}
	}
	return nil
}

// InvalidateUserRolesCache 主动清理指定应用下若干用户的角色列表（ur:）分布式缓存。
// 适用于人工订正数据库后的运维刷新；先校验参数格式，不校验应用或用户是否存在于数据库，未配置分布式缓存或列表为空时直接返回 nil。
func (c *Client) InvalidateUserRolesCache(ctx context.Context, appCode string, userIDs ...string) error {
	if !validateAppCode(appCode) {
		return fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if err := validateCodeSlice(userIDs, "user_id", validateUserID); err != nil {
		return err
	}
	if c.cache == nil || len(userIDs) == 0 {
		return nil
	}
	keys := cacheKeysUserRoles(appCode, uniqueSorted(userIDs))
	_, err := deleteCacheKeysChunked(ctx, c.cache, keys)
	return wrapCacheErr(ctx, err)
}

// InvalidateSubjectGrantsCache 主动清理指定应用下若干主体的功能授权位图（gr:）分布式缓存。
// 适用于人工订正数据库后的运维刷新；先校验参数格式，不校验应用或主体是否存在于数据库，未配置分布式缓存或列表为空时直接返回 nil。
func (c *Client) InvalidateSubjectGrantsCache(ctx context.Context, appCode string, subjects ...Subject) error {
	if !validateAppCode(appCode) {
		return fmt.Errorf("%w: app_code", ErrInvalid)
	}
	for i, sub := range subjects {
		if !sub.Valid() {
			return fmt.Errorf("%w: subject at index %d", ErrInvalid, i)
		}
	}
	if c.cache == nil || len(subjects) == 0 {
		return nil
	}
	subStrs := slicez.Map(Subject.String, subjects)
	keys := uniqueSortedInPlace(cacheKeysSubjectGrants(appCode, subStrs))
	_, err := deleteCacheKeysChunked(ctx, c.cache, keys)
	return wrapCacheErr(ctx, err)
}

// InvalidateRolesCache 主动清理指定应用下若干角色的状态定义（role:）分布式缓存。
// 适用于人工订正数据库后的运维刷新；先校验参数格式，不校验应用或角色是否存在于数据库，未配置分布式缓存或列表为空时直接返回 nil。
func (c *Client) InvalidateRolesCache(ctx context.Context, appCode string, roleCodes ...string) error {
	if !validateAppCode(appCode) {
		return fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if err := validateCodeSlice(roleCodes, "role_code", validateRoleCode); err != nil {
		return err
	}
	if c.cache == nil || len(roleCodes) == 0 {
		return nil
	}
	keys := cacheKeysRoles(appCode, uniqueSorted(roleCodes))
	_, err := deleteCacheKeysChunked(ctx, c.cache, keys)
	return wrapCacheErr(ctx, err)
}

func (c *Client) emitEvent(kind EventKind, appCode string, err error) {
	if c.onEvent == nil {
		return
	}
	defer func() {
		_ = recover()
	}()
	c.onEvent(Event{Kind: kind, AppCode: appCode, Err: err})
}

func (c *Client) publishOrInvalidateVersionRaw(ctx context.Context, appCode string, rev uint64) error {
	if c.cache == nil {
		return nil
	}
	verKey := cacheKeyVersion(appCode)
	if c.atomicCache != nil {
		return c.atomicCache.Publish(ctx, verKey, rev)
	}
	return c.cache.Del(ctx, verKey)
}

func (c *Client) handleSyncRevisionErr(ctx context.Context, appCode string, err error) error {
	if errors.Is(err, ErrNotFound) {
		c.runtime.evictLocalCache(appCode)
		if c.cache != nil {
			if delErr := wrapCacheErr(ctx, c.cache.Del(ctx, cacheKeyVersion(appCode))); delErr != nil {
				return delErr
			}
		}
	}
	return err
}
