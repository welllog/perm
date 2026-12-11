package perm_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/welllog/perm"

	"github.com/stretchr/testify/require"
)

func TestHigherCacheVersionSelfHeals(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache)
	f.permission(t, "orders:view", "")
	f.grant(t, perm.User("u1"), "orders:view", perm.Allow)

	ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)

	require.NoError(t, cache.Publish(ctx, testVerKey("shop"), 99))

	// 第 1 次请求通过 CAS 删除异常高版本后不直接回填旧 latestRev，由第 2 次请求在 ver 缺失后回源对齐。
	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)

	f.proxy.resetCounts()
	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)
	require.EqualValues(t, 1, f.proxy.totalReads.Load())

	f.proxy.resetCounts()
	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)
	require.Zero(t, f.proxy.totalReads.Load())

	require.NoError(t, cache.Publish(ctx, testVerKey("shop"), 888))
	sess := f.r.NewSession("shop", perm.User("u1"))
	ok, err = sess.CheckPermission(ctx, "orders:view")
	require.NoError(t, err)
	require.True(t, ok)
	f.proxy.resetCounts()
	ok, err = sess.CheckPermission(ctx, "orders:view")
	require.NoError(t, err)
	require.True(t, ok)
	require.Zero(t, f.proxy.totalReads.Load())

	dbRev := f.appRevision(t, "shop")
	require.NoError(t, cache.Publish(ctx, testVerKey("shop"), dbRev+500))
	require.NoError(t, f.c.SyncCache(ctx, "shop"))
	raw, hit, err := cache.Get(ctx, testVerKey("shop"))
	require.NoError(t, err)
	require.True(t, hit)
	require.Equal(t, fmt.Sprintf("%d", dbRev), string(raw))
}

type failCompareAndDelCache struct {
	*memoryCache
	failDelErr error
}

func (c *failCompareAndDelCache) MCompareAndDel(ctx context.Context, keys []string, expected []byte) error {
	if c.failDelErr != nil {
		return c.failDelErr
	}
	return c.memoryCache.MCompareAndDel(ctx, keys, expected)
}

func TestVersionSelfHealChecksCompareAndDelError(t *testing.T) {
	base := newCache()
	fc := &failCompareAndDelCache{memoryCache: base}
	f := newFixture(t, fc)
	f.permission(t, "orders:view", "")
	f.grant(t, perm.User("u1"), "orders:view", perm.Allow)

	require.NoError(t, base.Publish(ctx, testVerKey("shop"), 999))

	fc.failDelErr = errors.New("redis eval failed")

	err := f.c.SyncCache(ctx, "shop")
	require.ErrorIs(t, err, perm.ErrCacheUnavailable)

	_, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.ErrorIs(t, err, perm.ErrCacheUnavailable)

	fc.failDelErr = nil
	require.NoError(t, f.c.SyncCache(ctx, "shop"))
	ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)
}

type corruptRaceCache struct {
	*memoryCache
	onBeforeCASDel func(key string)
}

func (c *corruptRaceCache) MCompareAndDel(ctx context.Context, keys []string, expected []byte) error {
	if c.onBeforeCASDel != nil {
		for _, k := range keys {
			c.onBeforeCASDel(k)
		}
	}
	return c.memoryCache.MCompareAndDel(ctx, keys, expected)
}

func TestCorruptCacheCleanupUsesCompareAndDel(t *testing.T) {
	base := newCache()
	hc := &corruptRaceCache{memoryCache: base}
	f := newFixture(t, hc)
	f.permission(t, "orders:view", "")
	f.grant(t, perm.User("u1"), "orders:view", perm.Allow)

	ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)

	grKey := testGRKey("shop", perm.User("u1"))
	validVal, hit, err := base.Get(ctx, grKey)
	require.NoError(t, err)
	require.True(t, hit)

	require.NoError(t, base.Set(ctx, grKey, []byte{0xff, 0x01, 0x02}, time.Minute))
	base.delCalls.Store(0)
	base.casDelCalls.Store(0)

	// 在 CAS 删除损坏值前模拟另一协程已将该键替换为有效值 validVal。
	replaced := false
	hc.onBeforeCASDel = func(key string) {
		if key == grKey && !replaced {
			replaced = true
			_ = base.Set(ctx, grKey, validVal, time.Minute)
		}
	}

	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)
	require.True(t, replaced)
	require.Zero(t, base.delCalls.Load(), "AtomicCache should use MCompareAndDel instead of unconditional Del")
	require.GreaterOrEqual(t, base.casDelCalls.Load(), int64(1))

	afterVal, hit, err := base.Get(ctx, grKey)
	require.NoError(t, err)
	require.True(t, hit)
	require.Equal(t, validVal, afterVal)
}

type shortMGetCache struct {
	perm.Cache
	shortPrefix string
	triggered   atomic.Bool
}

func (c *shortMGetCache) MGet(ctx context.Context, keys []string) ([][]byte, []bool, error) {
	if c.shortPrefix != "" {
		for _, k := range keys {
			if strings.HasPrefix(k, c.shortPrefix) {
				c.triggered.Store(true)
				return nil, nil, nil // 故意返回短切片测试越界防御
			}
		}
	}
	return c.Cache.MGet(ctx, keys)
}

func (c *shortMGetCache) Set(ctx context.Context, key string, val []byte, ttl time.Duration) error {
	return c.Cache.Set(ctx, key, val, ttl)
}

func TestCacheMGetShortSliceReturnsError(t *testing.T) {
	baseCache := newCache()
	sc := &shortMGetCache{Cache: baseCache}
	f := newFixture(t, sc)
	f.permission(t, "orders:view", "")
	f.rule(t, "stores", perm.In)
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "orders:view", []string{"stores"}))
	f.grant(t, perm.User("u1"), "orders:view", perm.Allow)

	sc.shortPrefix = "ver:"
	sc.triggered.Store(false)
	_, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.ErrorIs(t, err, perm.ErrCacheUnavailable)
	require.True(t, sc.triggered.Load())

	require.NoError(t, baseCache.Del(ctx, testVerKey("shop")))
	sc.shortPrefix = "ur:"
	sc.triggered.Store(false)
	_, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"), perm.User("u2"))
	require.ErrorIs(t, err, perm.ErrCacheUnavailable)
	require.True(t, sc.triggered.Load())

	sc.shortPrefix = "gr:"
	sc.triggered.Store(false)
	_, err = f.r.NewSession("shop", perm.User("u1")).Permission("orders:view").DataScopes(ctx)
	require.ErrorIs(t, err, perm.ErrCacheUnavailable)
	require.True(t, sc.triggered.Load())
}

func TestCacheSyncErrorSummaryWithoutKeyLeak(t *testing.T) {
	syncErr := &perm.CacheSyncError{
		AppCode: "shop",
		Err:     context.DeadlineExceeded,
	}
	msg := syncErr.Error()
	require.Contains(t, msg, "shop")
	require.Contains(t, msg, "revision_pending=false")
	require.Contains(t, msg, "pending_keys=0")
	require.ErrorIs(t, syncErr, context.DeadlineExceeded)

	cache := newCache()
	f := newFixture(t, cache)
	f.permission(t, "orders:view", "")
	f.role(t, "mgr")
	f.grant(t, perm.Role("mgr"), "orders:view", perm.Allow)
	for i := range 25 {
		require.NoError(t, f.a.SetUserRoles(ctx, "shop", fmt.Sprintf("u%02d", i), []string{"mgr"}))
	}
	cache.failPublish = true
	cache.failDel = true
	err := f.a.DeleteRole(ctx, "shop", "mgr", perm.DeleteOptions{Force: true})
	var committedErr *perm.CacheSyncError
	require.ErrorAs(t, err, &committedErr)
	require.ErrorIs(t, err, perm.ErrCacheUnavailable)
	summary := committedErr.Error()
	require.Contains(t, summary, "revision_pending=false")
	require.Contains(t, summary, "pending_keys=27")
	require.NotContains(t, summary, "role:")
	require.NotContains(t, summary, "ur:")
	require.NotContains(t, summary, "gr:")

	cache.failPublish = false
	cache.failDel = false
	require.NoError(t, f.c.RecoverCacheSync(ctx, err))
}

func TestRecoverCacheSync(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache)
	f.permission(t, "orders:view", "")
	f.grant(t, perm.User("u1"), "orders:view", perm.Allow)

	ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)

	require.NoError(t, f.c.RecoverCacheSync(ctx, nil))
	require.ErrorIs(t, f.c.RecoverCacheSync(ctx, perm.ErrNotFound), perm.ErrNotFound)
	var typedNil *perm.CacheSyncError
	require.Equal(t, typedNil, f.c.RecoverCacheSync(ctx, typedNil))

	cache.failPublish = true
	cache.failDel = true
	// SetSubjectType 切换为 Principal 同时推进 revision 并清理存量 gr: 键，覆盖双补偿路径。
	mutErr := f.a.SetSubjectType(ctx, "shop", perm.SubjectTypeInput{
		SubjectType: "USER",
		Contributor: perm.Principal,
	})
	var syncErr *perm.CacheSyncError
	require.ErrorAs(t, mutErr, &syncErr)
	require.ErrorIs(t, mutErr, perm.ErrCacheUnavailable)
	require.Contains(t, syncErr.Error(), "revision_pending=true")
	require.NotContains(t, syncErr.Error(), "pending_keys=0")

	fullFailErr := f.c.RecoverCacheSync(ctx, mutErr)
	require.ErrorIs(t, fullFailErr, perm.ErrCacheUnavailable)
	var fullRemain *perm.CacheSyncError
	require.ErrorAs(t, fullFailErr, &fullRemain)
	require.Equal(t, "shop", fullRemain.AppCode)
	require.Contains(t, fullRemain.Error(), "revision_pending=true")
	require.NotContains(t, fullRemain.Error(), "pending_keys=0")

	cache.failDel = false
	partialErr := f.c.RecoverCacheSync(ctx, fullFailErr)
	require.ErrorIs(t, partialErr, perm.ErrCacheUnavailable)
	var partialRemain *perm.CacheSyncError
	require.ErrorAs(t, partialErr, &partialRemain)
	require.Equal(t, "shop", partialRemain.AppCode)
	require.Contains(t, partialRemain.Error(), "revision_pending=true")
	require.Contains(t, partialRemain.Error(), "pending_keys=0")
	_, grHit, err := cache.Get(ctx, testGRKey("shop", perm.User("u1")))
	require.NoError(t, err)
	require.False(t, grHit, "Keys should already be invalidated even when SyncCache failed")

	cache.failPublish = false
	cache.failDel = true
	require.NoError(t, f.c.RecoverCacheSync(ctx, partialErr))
	cache.failDel = false
	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.False(t, ok)
}

type transientFailCache struct {
	*memoryCache
	publishRemaining atomic.Int32
	delRemaining     atomic.Int32
	onPublishAttempt func(attempt int32, err error)
}

func (c *transientFailCache) Publish(callCtx context.Context, key string, rev uint64) error {
	left := c.publishRemaining.Add(-1)
	if left >= 0 {
		err := errors.New("transient publish error")
		if c.onPublishAttempt != nil {
			c.onPublishAttempt(left, err)
		}
		return err
	}
	if err := callCtx.Err(); err != nil {
		return err
	}
	return c.memoryCache.Publish(callCtx, key, rev)
}

func (c *transientFailCache) Del(callCtx context.Context, keys ...string) error {
	left := c.delRemaining.Add(-1)
	if left >= 0 {
		return errors.New("transient del error")
	}
	if err := callCtx.Err(); err != nil {
		return err
	}
	return c.memoryCache.Del(callCtx, keys...)
}

func TestSyncAfterCommitWithoutCancelAndRetryOnEvent(t *testing.T) {
	proxy := newSQLProxy(t)
	require.NoError(t, perm.Migrate(ctx, proxy.rawDB, perm.SQLite))

	reqCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var (
		mu     sync.Mutex
		events []perm.Event
		armed  atomic.Bool
	)
	cache := &transientFailCache{
		memoryCache: newCache(),
		onPublishAttempt: func(_ int32, _ error) {
			if armed.Load() {
				cancel() // 第 1 次 Publish 时立刻取消调用方 ctx
			}
		},
	}

	c, err := perm.New(perm.Options{
		DB:      proxy.proxyDB,
		Dialect: perm.SQLite,
		Cache:   cache,
		OnEvent: func(ev perm.Event) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		},
	})
	require.NoError(t, err)
	defer c.Close()

	a := c.Admin()
	require.NoError(t, a.CreateApp(ctx, perm.CreateAppInput{AppCode: "shop", AppName: "Shop"}))
	require.NoError(t, a.CreatePermission(ctx, "shop", perm.CreatePermissionInput{PermissionCode: "p1", PermissionName: "p1"}))
	require.NoError(t, a.AddPermissionGrants(ctx, "shop", perm.User("u1"), []perm.Grant{{PermissionCode: "p1", Effect: perm.Allow}}))

	armed.Store(true)
	cache.publishRemaining.Store(2)
	mu.Lock()
	events = nil
	mu.Unlock()

	err = a.SetPermissionStatus(reqCtx, "shop", "p1", perm.Disabled)
	require.NoError(t, err)
	require.ErrorIs(t, reqCtx.Err(), context.Canceled)

	mu.Lock()
	retryCount := 0
	for _, ev := range events {
		if ev.Kind == perm.EventCacheSyncRetry {
			retryCount++
			require.Equal(t, "shop", ev.AppCode)
			require.ErrorIs(t, ev.Err, perm.ErrCacheUnavailable)
		}
	}
	mu.Unlock()
	require.Equal(t, 2, retryCount)

	ok, err := c.Runtime().CheckPermission(ctx, "shop", "p1", perm.User("u1"))
	require.NoError(t, err)
	require.False(t, ok)
}

type basicOnlyCache struct {
	inner perm.Cache
}

func (b basicOnlyCache) Get(c context.Context, k string) ([]byte, bool, error) {
	return b.inner.Get(c, k)
}
func (b basicOnlyCache) MGet(c context.Context, ks []string) ([][]byte, []bool, error) {
	return b.inner.MGet(c, ks)
}
func (b basicOnlyCache) Set(c context.Context, k string, v []byte, ttl time.Duration) error {
	return b.inner.Set(c, k, v, ttl)
}
func (b basicOnlyCache) MSet(c context.Context, items map[string][]byte, ttl time.Duration) error {
	return b.inner.MSet(c, items, ttl)
}
func (b basicOnlyCache) Del(c context.Context, ks ...string) error {
	return b.inner.Del(c, ks...)
}

func TestBasicCacheWithoutAtomicCacheFallback(t *testing.T) {
	mem := newCache()
	basic := basicOnlyCache{inner: mem}
	f := newFixture(t, basic)
	f.permission(t, "p1", "")
	f.grant(t, perm.User("u1"), "p1", perm.Allow)

	ok, err := f.r.CheckPermission(ctx, "shop", "p1", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)
	_, hit, err := mem.Get(ctx, testVerKey("shop"))
	require.NoError(t, err)
	require.True(t, hit)

	require.NoError(t, f.a.SetPermissionStatus(ctx, "shop", "p1", perm.Disabled))
	_, hit, err = mem.Get(ctx, testVerKey("shop"))
	require.NoError(t, err)
	require.False(t, hit)

	ok, err = f.r.CheckPermission(ctx, "shop", "p1", perm.User("u1"))
	require.NoError(t, err)
	require.False(t, ok)
	raw, hit, err := mem.Get(ctx, testVerKey("shop"))
	require.NoError(t, err)
	require.True(t, hit)
	require.Equal(t, fmt.Sprintf("%d", f.appRevision(t, "shop")), string(raw))
}

type hookGetCache struct {
	*memoryCache
	onBeforeGet func(key string)
}

func (c *hookGetCache) Get(ctx context.Context, key string) ([]byte, bool, error) {
	if c.onBeforeGet != nil {
		c.onBeforeGet(key)
	}
	return c.memoryCache.Get(ctx, key)
}

func TestSyncCacheDoesNotRollbackConcurrentPublish(t *testing.T) {
	t.Run("AtomicCache", func(t *testing.T) {
		base := newCache()
		hc := &hookGetCache{memoryCache: base}
		f := newFixture(t, hc)
		f.permission(t, "orders:view", "")
		f.grant(t, perm.User("u1"), "orders:view", perm.Allow)

		ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, ok)

		base.delCalls.Store(0)
		base.casDelCalls.Store(0)

		var bumped atomic.Bool
		var bumpErr error
		hc.onBeforeGet = func(key string) {
			if key == testVerKey("shop") && bumped.CompareAndSwap(false, true) {
				bumpErr = f.a.SetPermissionStatus(ctx, "shop", "orders:view", perm.Disabled)
			}
		}

		require.NoError(t, f.c.SyncCache(ctx, "shop"))
		require.NoError(t, bumpErr)
		require.True(t, bumped.Load())
		require.Zero(t, base.casDelCalls.Load(), "SyncCache must not MCompareAndDel concurrent new revision")
		require.Zero(t, base.delCalls.Load(), "SyncCache must not Del concurrent new revision")

		revAfter := f.appRevision(t, "shop")
		raw, hit, err := base.Get(ctx, testVerKey("shop"))
		require.NoError(t, err)
		require.True(t, hit)
		require.Equal(t, fmt.Sprintf("%d", revAfter), string(raw))

		ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.False(t, ok)
		f.proxy.resetCounts()
		ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.False(t, ok)
		require.Zero(t, f.proxy.totalReads.Load(), "L1 and L2 must remain aligned at revAfter")
	})

	t.Run("basic Cache without AtomicCache deletes version key safely", func(t *testing.T) {
		base := newCache()
		basic := basicOnlyCache{inner: base}
		f := newFixture(t, basic)
		f.permission(t, "orders:view", "")
		f.grant(t, perm.User("u1"), "orders:view", perm.Allow)

		ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, ok)

		require.NoError(t, base.Set(ctx, testVerKey("shop"), []byte("999"), time.Minute))
		require.NoError(t, f.c.SyncCache(ctx, "shop"))
		_, hit, err := base.Get(ctx, testVerKey("shop"))
		require.NoError(t, err)
		require.False(t, hit)

		ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, ok)
		f.proxy.resetCounts()
		ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, ok)
		require.Zero(t, f.proxy.totalReads.Load())
	})
}
