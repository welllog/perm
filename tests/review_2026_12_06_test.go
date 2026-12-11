package perm_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/welllog/perm"

	"github.com/stretchr/testify/require"
)

func TestReview20261206_CorruptVersionSelfHeals(t *testing.T) {
	corruptValues := []string{
		"0",
		"000099",
		"18446744073709551616",
		"999999999999999999999",
	}

	for _, raw := range corruptValues {
		t.Run("runtime_"+raw, func(t *testing.T) {
			cache := newCache()
			f := newFixture(t, cache)
			f.permission(t, "orders:view", "")
			f.grant(t, perm.User("u1"), "orders:view", perm.Allow)

			ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
			require.NoError(t, err)
			require.True(t, ok)

			dbRev := fmt.Sprintf("%d", f.appRevision(t, "shop"))
			require.NoError(t, cache.Set(ctx, testVerKey("shop"), []byte(raw), time.Minute))

			ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
			require.NoError(t, err)
			require.True(t, ok)

			gotRaw, hit, err := cache.Get(ctx, testVerKey("shop"))
			require.NoError(t, err)
			require.True(t, hit)
			require.Equal(t, dbRev, string(gotRaw))

			f.proxy.resetCounts()
			ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
			require.NoError(t, err)
			require.True(t, ok)
			require.Zero(t, f.proxy.totalReads.Load())
		})

		t.Run("syncCache_"+raw, func(t *testing.T) {
			cache := newCache()
			f := newFixture(t, cache)
			f.permission(t, "orders:view", "")
			dbRev := fmt.Sprintf("%d", f.appRevision(t, "shop"))

			require.NoError(t, cache.Set(ctx, testVerKey("shop"), []byte(raw), time.Minute))
			cache.casDelCalls.Store(0)
			require.NoError(t, f.c.SyncCache(ctx, "shop"))
			require.EqualValues(t, 1, cache.casDelCalls.Load(), "corrupt ver=%q must trigger MCompareAndDel", raw)

			gotRaw, hit, err := cache.Get(ctx, testVerKey("shop"))
			require.NoError(t, err)
			require.True(t, hit)
			require.Equal(t, dbRev, string(gotRaw))
		})
	}
}

func TestReview20261206_AddPermissionGrantsSortedOrder(t *testing.T) {
	f := newFixture(t, nil)
	for _, code := range []string{"p_a", "p_b", "p_c"} {
		f.permission(t, code, "")
	}

	var insertArgs []any
	f.proxy.beforeExec = func(_ context.Context, query string, args []any) error {
		if strings.Contains(query, "INSERT INTO auth_grant") {
			insertArgs = append([]any(nil), args...)
		}
		return nil
	}

	require.NoError(t, f.a.AddPermissionGrants(ctx, "shop", perm.User("u1"), []perm.Grant{
		{PermissionCode: "p_c", Effect: perm.Allow},
		{PermissionCode: "p_a", Effect: perm.Deny},
		{PermissionCode: "p_b", Effect: perm.Allow},
	}))

	// 每行 7 列：app_code, subject, permission_code, perm_uid, effect, created_at, updated_at。
	require.Len(t, insertArgs, 21)
	gotOrder := []any{insertArgs[2], insertArgs[9], insertArgs[16]}
	require.Equal(t, []any{"p_a", "p_b", "p_c"}, gotOrder)
}

func TestReview20261206_CreateDisabledRoleSkipsLockAppAndGetGrantsFiltersPermUID(t *testing.T) {
	f := newFixture(t, nil)
	f.permission(t, "orders:delete", "")
	f.grant(t, perm.User("u1"), "orders:delete", perm.Allow)

	f.proxy.resetCounts()
	require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{
		RoleCode: "disabled_role",
		RoleName: "Disabled Role",
		Status:   perm.Disabled,
	}))
	require.Zero(t, f.proxy.lockAppCalls.Load())
	require.Zero(t, f.proxy.bumpRevisionCalls.Load())

	_, err := f.proxy.rawDB.ExecContext(ctx,
		"UPDATE auth_grant SET perm_uid = 99999 WHERE app_code = 'shop' AND subject = 'USER:u1' AND permission_code = 'orders:delete'")
	require.NoError(t, err)

	enabledGrants, err := f.a.GetPermissionGrants(ctx, "shop", perm.User("u1"), false)
	require.NoError(t, err)
	require.Empty(t, enabledGrants)

	allGrants, err := f.a.GetPermissionGrants(ctx, "shop", perm.User("u1"), true)
	require.NoError(t, err)
	require.Empty(t, allGrants)

	f.permission(t, "orders:view", "")
	f.grant(t, perm.User("u1"), "orders:view", perm.Allow)
	require.NoError(t, f.a.SetPermissionStatus(ctx, "shop", "orders:view", perm.Disabled))

	allGrants, err = f.a.GetPermissionGrants(ctx, "shop", perm.User("u1"), true)
	require.NoError(t, err)
	require.Equal(t, []perm.Grant{{PermissionCode: "orders:view", Effect: perm.Allow}}, allGrants)
}

func TestReview20261206_L1EvictsOnNotFoundAndRollback(t *testing.T) {
	t.Run("loadLocal evicts L1 on ErrNotFound", func(t *testing.T) {
		cache := newCache()
		f := newFixture(t, cache)
		f.permission(t, "orders:view", "")
		f.grant(t, perm.User("u1"), "orders:view", perm.Allow)

		ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, ok)

		_, err = f.proxy.rawDB.ExecContext(ctx, "DELETE FROM auth_app WHERE app_code = 'shop'")
		require.NoError(t, err)

		_, err = f.r.CheckAPI(ctx, "shop", "GET", "/orders", perm.User("u1"))
		require.ErrorIs(t, err, perm.ErrNotFound)

		_, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.ErrorIs(t, err, perm.ErrNotFound)
	})

	t.Run("SyncCache evicts stale L1 on same-revision DB restore", func(t *testing.T) {
		f := newFixture(t, nil)
		f.permission(t, "orders:view", "")
		f.grant(t, perm.User("u1"), "orders:view", perm.Allow)

		ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, ok)

		_, err = f.proxy.rawDB.ExecContext(ctx, "UPDATE auth_permission SET status = 'disabled' WHERE app_code = 'shop' AND permission_code = 'orders:view'")
		require.NoError(t, err)

		require.NoError(t, f.c.SyncCache(ctx, "shop"))
		ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.False(t, ok)
	})

	t.Run("resolveLatestRevision evicts L1 on version rollback", func(t *testing.T) {
		cache := newCache()
		f := newFixture(t, cache)
		f.permission(t, "orders:view", "")
		f.grant(t, perm.User("u1"), "orders:view", perm.Allow)

		ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, ok)
		_, err = f.a.BumpRevision(ctx, "shop")
		require.NoError(t, err)
		ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, ok)

		_, err = f.proxy.rawDB.ExecContext(ctx, "UPDATE auth_permission SET status = 'disabled' WHERE app_code = 'shop' AND permission_code = 'orders:view'")
		require.NoError(t, err)
		_, err = f.proxy.rawDB.ExecContext(ctx, "UPDATE auth_app SET revision = 1 WHERE app_code = 'shop'")
		require.NoError(t, err)
		require.NoError(t, cache.Publish(ctx, testVerKey("shop"), 99))

		ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.False(t, ok, "L1 rev=1 entry must be evicted when resolveLatestRevision handles rollback")
	})
}

func TestReview20261206_PurgeSubjectTypesDoesNotSkipDeleteWhenSelectEmpty(t *testing.T) {
	f := newFixture(t, newCache())
	f.permission(t, "p1", "")

	var sawDelete atomic.Bool
	f.proxy.beforeExec = func(_ context.Context, query string, _ []any) error {
		if strings.Contains(query, "DELETE FROM auth_grant WHERE app_code = ?") {
			sawDelete.Store(true)
		}
		return nil
	}

	require.NoError(t, f.a.SetSubjectType(ctx, "shop", perm.SubjectTypeInput{
		SubjectType: "DEPT",
		Contributor: perm.Principal,
	}))
	require.True(t, sawDelete.Load())
}

type recordDelCache struct {
	*memoryCache
	mu         sync.Mutex
	delBatches [][]string
}

func (c *recordDelCache) Del(callCtx context.Context, keys ...string) error {
	c.mu.Lock()
	c.delBatches = append(c.delBatches, append([]string(nil), keys...))
	c.mu.Unlock()
	return c.memoryCache.Del(callCtx, keys...)
}

func TestReview20261206_DeleteAppDeletesVersionFirstAndChunkedResume(t *testing.T) {
	rc := &recordDelCache{memoryCache: newCache()}
	f := newFixture(t, rc)
	f.permission(t, "p1", "")
	f.role(t, "r1")
	f.grant(t, perm.Role("r1"), "p1", perm.Allow)

	// 写入 520 个用户绑定，使待删键总数（1 ver + 1 role + 1 gr + 520 ur = 523）跨过单批 500 阈值。
	users := make([]string, 520)
	for i := range users {
		users[i] = fmt.Sprintf("u%04d", i)
	}
	require.NoError(t, f.a.AddRoleUsers(ctx, "shop", "r1", users))

	require.NoError(t, rc.Publish(ctx, testVerKey("shop"), f.appRevision(t, "shop")))
	require.NoError(t, rc.Set(ctx, testRoleKey("shop", "r1"), []byte("1"), time.Minute))
	require.NoError(t, rc.Set(ctx, testURKey("shop", "u0519"), []byte("r1"), time.Minute))

	rc.mu.Lock()
	rc.delBatches = nil
	rc.mu.Unlock()

	failAfterFirst := &failAfterFirstBatchCache{recordDelCache: rc}
	c2, err := perm.New(perm.Options{DB: f.proxy.proxyDB, Dialect: perm.SQLite, Cache: failAfterFirst})
	require.NoError(t, err)
	defer c2.Close()

	delErr := c2.Admin().DeleteApp(ctx, "shop", perm.DeleteOptions{Force: true})
	var syncErr *perm.CacheSyncError
	require.ErrorAs(t, delErr, &syncErr)
	require.Contains(t, syncErr.Error(), "pending_keys=23", "already-deleted first batch must not be retried or retained")

	rc.mu.Lock()
	require.Len(t, rc.delBatches, 4)
	require.Equal(t, testVerKey("shop"), rc.delBatches[0][0])
	require.Len(t, rc.delBatches[0], 500)
	require.Len(t, rc.delBatches[1], 23)
	require.Len(t, rc.delBatches[2], 23)
	require.Len(t, rc.delBatches[3], 23)
	rc.mu.Unlock()

	_, verHit, err := rc.Get(ctx, testVerKey("shop"))
	require.NoError(t, err)
	require.False(t, verHit)

	failAfterFirst.failRemaining.Store(false)
	require.NoError(t, c2.RecoverCacheSync(ctx, delErr))
	_, roleHit, err := rc.Get(ctx, testRoleKey("shop", "r1"))
	require.NoError(t, err)
	require.False(t, roleHit)
	_, uHit, err := rc.Get(ctx, testURKey("shop", "u0519"))
	require.NoError(t, err)
	require.False(t, uHit)
}

type failAfterFirstBatchCache struct {
	*recordDelCache
	firstDone     atomic.Bool
	failRemaining atomic.Bool
}

func (c *failAfterFirstBatchCache) Del(callCtx context.Context, keys ...string) error {
	if c.firstDone.CompareAndSwap(false, true) {
		c.failRemaining.Store(true)
		return c.recordDelCache.Del(callCtx, keys...)
	}
	if c.failRemaining.Load() {
		c.recordDelCache.mu.Lock()
		c.recordDelCache.delBatches = append(c.recordDelCache.delBatches, append([]string(nil), keys...))
		c.recordDelCache.mu.Unlock()
		return errors.New("second batch failed")
	}
	return c.recordDelCache.Del(callCtx, keys...)
}

func TestReview20261206_VerMissReusesPrefetch(t *testing.T) {
	t.Run("reuses prefetched ur key without second MGet on ver miss", func(t *testing.T) {
		cache := newCache()
		f := newFixture(t, cache)
		f.permission(t, "orders:view", "")
		f.role(t, "editor")
		f.grant(t, perm.Role("editor"), "orders:view", perm.Allow)
		require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"editor"}))

		ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, ok)

		// 仅删除 ver: 键，保留热 ur:/role:/gr: 缓存。
		require.NoError(t, cache.Del(ctx, testVerKey("shop")))
		cache.mgetCalls.Store(0)
		f.proxy.resetCounts()

		ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, ok)
		// 仅 2 次 MGet：首包 [ver:, ur:]（复用 ur:）+ 二阶段 [role:, gr:]；不再为 ur: 多发一次 MGet。
		require.EqualValues(t, 2, cache.mgetCalls.Load())
		// 仅回源 1 次 auth_app revision，不回源 auth_user_role。
		require.EqualValues(t, 1, f.proxy.totalReads.Load())
	})

	t.Run("deleted app still returns ErrNotFound even with stale ur in cache", func(t *testing.T) {
		cache := newCache()
		f := newFixture(t, cache)
		f.permission(t, "orders:view", "")
		f.role(t, "editor")
		f.grant(t, perm.Role("editor"), "orders:view", perm.Allow)
		require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"editor"}))

		ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, ok)

		// 模拟 DeleteApp(Force) 已提交 DB 且优先删掉 ver:，而 ur: 尚未删完的窗口。
		_, err = f.proxy.rawDB.ExecContext(ctx, "DELETE FROM auth_app WHERE app_code = 'shop'")
		require.NoError(t, err)
		require.NoError(t, cache.Del(ctx, testVerKey("shop")))

		_, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.ErrorIs(t, err, perm.ErrNotFound)
	})
}

func TestReview20261206_SortOrderInt32Validation(t *testing.T) {
	if math.MaxInt == math.MaxInt32 {
		t.Skip("int is 32-bit on this architecture")
	}
	f := newFixture(t, nil)
	f.permission(t, "p1", "")
	require.NoError(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{MenuCode: "m1", MenuName: "M1"}))

	tooBig := math.MaxInt32 + 1
	tooSmall := math.MinInt32 - 1

	for _, bad := range []int{tooBig, tooSmall} {
		require.ErrorIs(t, f.a.CreatePermission(ctx, "shop", perm.CreatePermissionInput{
			PermissionCode: "p_bad",
			PermissionName: "Bad",
			SortOrder:      bad,
		}), perm.ErrInvalid)
		require.ErrorIs(t, f.a.UpdatePermission(ctx, "shop", perm.UpdatePermissionInput{
			PermissionCode: "p1",
			PermissionName: "P1",
			SortOrder:      bad,
		}), perm.ErrInvalid)
		require.ErrorIs(t, f.a.CreatePermissionGroup(ctx, "shop", perm.CreatePermissionGroupInput{
			GroupCode: "g_bad",
			GroupName: "Bad",
			SortOrder: bad,
		}), perm.ErrInvalid)
		require.ErrorIs(t, f.a.UpdatePermissionGroup(ctx, "shop", perm.UpdatePermissionGroupInput{
			GroupCode: "g_bad",
			GroupName: "Bad",
			SortOrder: bad,
		}), perm.ErrInvalid)
		require.ErrorIs(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
			MenuCode:  "m_bad",
			MenuName:  "Bad",
			SortOrder: bad,
		}), perm.ErrInvalid)
		require.ErrorIs(t, f.a.UpdateMenu(ctx, "shop", perm.UpdateMenuInput{
			MenuCode:  "m1",
			MenuName:  "M1",
			SortOrder: bad,
		}), perm.ErrInvalid)
		require.ErrorIs(t, f.a.MoveMenu(ctx, "shop", "m1", "", bad), perm.ErrInvalid)
		require.ErrorIs(t, f.a.ImportConfig(ctx, perm.AppConfig{
			App: perm.AppConfigInfo{AppCode: "shop", AppName: "Shop"},
			Permissions: []perm.PermissionConfig{
				{PermissionCode: "p1", PermissionName: "P1", SortOrder: bad},
			},
		}, perm.ImportOptions{}), perm.ErrInvalid)
	}
}

func TestReview20261206_SyncRetryEventNotEmittedWhenContextExpired(t *testing.T) {
	proxy := newSQLProxy(t)
	require.NoError(t, perm.Migrate(ctx, proxy.rawDB, perm.SQLite))

	var retries atomic.Int32
	slowFail := &slowFailPublishCache{
		memoryCache: newCache(),
		delay:       30 * time.Millisecond,
	}
	c, err := perm.New(perm.Options{
		DB:               proxy.proxyDB,
		Dialect:          perm.SQLite,
		Cache:            slowFail,
		CacheSyncTimeout: 20 * time.Millisecond,
		OnEvent: func(ev perm.Event) {
			if ev.Kind == perm.EventCacheSyncRetry {
				retries.Add(1)
			}
		},
	})
	require.NoError(t, err)
	defer c.Close()

	err = c.Admin().CreateApp(ctx, perm.CreateAppInput{AppCode: "shop", AppName: "Shop"})
	var syncErr *perm.CacheSyncError
	require.ErrorAs(t, err, &syncErr)
	require.Zero(t, retries.Load())
}

type slowFailPublishCache struct {
	*memoryCache
	delay time.Duration
}

func (c *slowFailPublishCache) Publish(callCtx context.Context, _ string, _ uint64) error {
	select {
	case <-callCtx.Done():
		return callCtx.Err()
	case <-time.After(c.delay):
		return errors.New("slow publish error")
	}
}

type slowReleaseCache struct {
	*memoryCache
	releaseBlock time.Duration
	casDelCalled atomic.Int32
}

func (c *slowReleaseCache) MCompareAndDel(callCtx context.Context, keys []string, expected []byte) error {
	c.casDelCalled.Add(1)
	select {
	case <-callCtx.Done():
		return callCtx.Err()
	case <-time.After(c.releaseBlock):
		return c.memoryCache.MCompareAndDel(callCtx, keys, expected)
	}
}

func TestReview20261206_LeaseReleaseRespectsCallerCtxAndShortCap(t *testing.T) {
	t.Run("expired caller ctx skips lease release immediately", func(t *testing.T) {
		rc := &slowReleaseCache{memoryCache: newCache(), releaseBlock: 5 * time.Second}
		f := newFixture(t, rc)
		f.permission(t, "orders:view", "")

		_, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u_warm"))
		require.NoError(t, err)

		f.proxy.beforeQuery = func(qCtx context.Context, query string, _ []any) error {
			if strings.Contains(query, "FROM auth_user_role") {
				<-qCtx.Done()
				return qCtx.Err()
			}
			return nil
		}

		reqCtx, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err = f.r.CheckPermission(reqCtx, "shop", "orders:view", perm.User("u1"))
		elapsed := time.Since(start)

		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Zero(t, rc.casDelCalled.Load(), "expired caller ctx must skip MCompareAndDel completely")
		require.Less(t, elapsed, 180*time.Millisecond, "must not block caller past ctx deadline")
	})

	t.Run("live ctx caps stalled Redis release at 200ms", func(t *testing.T) {
		rc := &slowReleaseCache{memoryCache: newCache(), releaseBlock: 5 * time.Second}
		f := newFixture(t, rc)
		f.permission(t, "orders:view", "")

		_, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u_warm"))
		require.NoError(t, err)

		f.proxy.beforeQuery = func(_ context.Context, query string, _ []any) error {
			if strings.Contains(query, "FROM auth_user_role") {
				return errors.New("db error")
			}
			return nil
		}

		start := time.Now()
		_, err = f.r.CheckPermission(context.Background(), "shop", "orders:view", perm.User("u1"))
		elapsed := time.Since(start)

		require.Error(t, err)
		require.EqualValues(t, 1, rc.casDelCalled.Load())
		require.Less(t, elapsed, 500*time.Millisecond, "stalled MCompareAndDel must be capped around 200ms, never 2s")
	})
}

// TestReview20261206_SessionAuthorizeAPIRetryDiscardsStalePrefetch 验证 AuthorizeAPI 在首包预取 ur: 后
// 遇到 ErrConcurrentChange 刷新版本并重试时，不会复用旧版本的 prefetched ur:；
// 跨协程共享 Session 在 refreshRevision 清空旧预取缓存后的行为由 perm_test.go 的 TestSessionEnsureEvaluatedDiscardsStalePrefetchedRev 确定性覆盖。
func TestReview20261206_SessionAuthorizeAPIRetryDiscardsStalePrefetch(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache)
	f.permission(t, "orders:view", "")
	f.resource(t, "orders:view", perm.API, "GET /orders", "")
	f.role(t, "editor")
	f.grant(t, perm.Role("editor"), "orders:view", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"editor"}))

	dec, err := f.r.AuthorizeAPI(ctx, "shop", "GET", "/orders", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, dec.Allowed())

	require.NoError(t, f.a.CreatePermission(ctx, "shop", perm.CreatePermissionInput{PermissionCode: "other", PermissionName: "other"}))
	ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)

	sess := f.r.NewSession("shop", perm.User("u1"))
	atRoutes := make(chan struct{})
	resumeRoutes := make(chan struct{})
	var hooked atomic.Bool

	f.proxy.beforeQuery = func(_ context.Context, query string, _ []any) error {
		if strings.Contains(query, "FROM auth_permission_resource") && hooked.CompareAndSwap(false, true) {
			close(atRoutes)
			<-resumeRoutes
		}
		return nil
	}

	var (
		wg  sync.WaitGroup
		d1  *perm.APIDecision
		er1 error
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		d1, er1 = sess.AuthorizeAPI(ctx, "GET", "/orders")
	}()

	<-atRoutes
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", nil))
	_, err = f.a.BumpRevision(ctx, "shop")
	require.NoError(t, err)
	close(resumeRoutes)

	wg.Wait()
	require.NoError(t, er1)
	require.False(t, d1.Allowed())
}
