package perm_test

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/welllog/perm"

	"github.com/stretchr/testify/require"
)

func TestRoleL2Cache_DecoupledFromRevisionAndL1(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache)
	f.permission(t, "orders:view", "")
	require.NoError(t, f.a.CreateResource(ctx, "shop", perm.CreateResourceInput{
		PermissionCode: "orders:view",
		ResourceType:   perm.API,
		ResourceKey:    "GET /orders",
	}))
	f.role(t, "base")
	f.grant(t, perm.Role("base"), "orders:view", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"base"}))

	// 预热 L1（core + routes）与 L2（ver + ur + role + gr）。
	ok, err := f.r.CheckAPI(ctx, "shop", "GET", "/orders", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)

	revBefore := f.appRevision(t, "shop")
	f.proxy.resetCounts()

	// 角色全生命周期变更均不得递增主 revision，也不得触发 L1 重建。
	require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "ops", RoleName: "运营"}))
	require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "off", RoleName: "禁用角色", Status: perm.Disabled}))
	require.NoError(t, f.a.UpdateRole(ctx, "shop", perm.UpdateRoleInput{RoleCode: "ops", RoleName: "运营改名"}))
	require.NoError(t, f.a.UpdateRole(ctx, "shop", perm.UpdateRoleInput{RoleCode: "ops", RoleName: "运营停用", Status: perm.Disabled}))
	require.NoError(t, f.a.SetRoleStatus(ctx, "shop", "ops", perm.Enabled))
	require.NoError(t, f.a.DeleteRole(ctx, "shop", "ops", perm.DeleteOptions{Force: true}))

	require.Equal(t, revBefore, f.appRevision(t, "shop"))
	require.Zero(t, f.proxy.bumpRevisionCalls.Load())

	f.proxy.resetCounts()
	ok, err = f.r.CheckAPI(ctx, "shop", "GET", "/orders", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)
	require.Zero(t, f.proxy.totalReads.Load(), "role mutations must keep L1 core/routes and unrelated role caches hot")
}

func TestRoleL2Cache_NegativeCacheClearedAndDisabledSkipsGrantDB(t *testing.T) {
	ic := &inspectMGetCache{memoryCache: newCache()}
	f := newFixture(t, ic)
	f.permission(t, "orders:view", "")

	// 1. 角色尚未创建时先查一次，写入负缓存 '0'。
	ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.Role("late_role"))
	require.NoError(t, err)
	require.False(t, ok)
	raw, hit, err := ic.Get(ctx, testRoleKey("shop", "late_role"))
	require.NoError(t, err)
	require.True(t, hit)
	require.Equal(t, []byte{'0'}, raw)

	// 2. 直传已负缓存的禁用/不存在角色，首包命中 '0' 直接短路（仅 1 次 MGET，不查 gr:）。
	f.proxy.resetCounts()
	ic.resetRecorded()
	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.Role("late_role"))
	require.NoError(t, err)
	require.False(t, ok)
	require.Zero(t, f.proxy.totalReads.Load())
	require.EqualValues(t, 1, ic.mgetCalls.Load())
	require.ElementsMatch(t, []string{testVerKey("shop"), testRoleKey("shop", "late_role")}, ic.snapshotMGetKeys()[0])

	// 3. 创建启用态角色必须清除 '0' 负缓存并立即生效。
	require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "late_role", RoleName: "后建角色"}))
	_, hit, err = ic.Get(ctx, testRoleKey("shop", "late_role"))
	require.NoError(t, err)
	require.False(t, hit)

	f.grant(t, perm.Role("late_role"), "orders:view", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"late_role"}))
	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)

	// 4. 停用角色并删除其 gr: 缓存：后续校验命中 role='0' 时，绝不为禁用角色回源 DB 查询 gr:。
	require.NoError(t, f.a.SetRoleStatus(ctx, "shop", "late_role", perm.Disabled))
	require.NoError(t, ic.Del(ctx, testGRKey("shop", perm.Role("late_role"))))
	// 先触发一次回填 role='0'。
	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.False(t, ok)

	f.proxy.resetCounts()
	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.False(t, ok)
	require.Zero(t, f.proxy.grantUIDsReads.Load(), "disabled role must not trigger grant DB fallback even when its gr: key misses")
}

func TestRoleL2Cache_LeaseCASPreventsStaleRefill(t *testing.T) {
	base := newCache()
	f := newFixture(t, base)
	f.permission(t, "orders:view", "")
	f.role(t, "mgr")
	f.grant(t, perm.Role("mgr"), "orders:view", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"mgr"}))

	// 先预热 L1、ur: 与 gr:，仅让 role:shop:mgr 处于 miss 状态。
	ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)
	require.NoError(t, base.Del(ctx, testRoleKey("shop", "mgr")))

	// 本次读 miss 触发并发停用；CAS 应静默放弃旧值 '1' 回填。
	var triggered atomic.Bool
	base.beforeCAS = func(key string) {
		if key == testRoleKey("shop", "mgr") && triggered.CompareAndSwap(false, true) {
			require.NoError(t, f.a.SetRoleStatus(ctx, "shop", "mgr", perm.Disabled))
		}
	}
	_, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, triggered.Load())

	_, hit, err := base.Get(ctx, testRoleKey("shop", "mgr"))
	require.NoError(t, err)
	require.False(t, hit, "stale role state must not be committed after concurrent SetRoleStatus(Disabled)")

	// 下一请求必须读到最新禁用态并回填 '0'。
	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.False(t, ok)
	raw, hit, err := base.Get(ctx, testRoleKey("shop", "mgr"))
	require.NoError(t, err)
	require.True(t, hit)
	require.Equal(t, []byte{'0'}, raw)
}

func TestRoleL2Cache_CorruptRepairNoCacheAndInvalidateAPI(t *testing.T) {
	t.Run("corrupt role cache value self-heals", func(t *testing.T) {
		cache := newCache()
		f := newFixture(t, cache)
		f.permission(t, "orders:view", "")
		f.role(t, "mgr")
		f.grant(t, perm.Role("mgr"), "orders:view", perm.Allow)
		require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"mgr"}))

		require.NoError(t, cache.Set(ctx, testRoleKey("shop", "mgr"), []byte("corrupt"), time.Minute))
		ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, ok)

		raw, hit, err := cache.Get(ctx, testRoleKey("shop", "mgr"))
		require.NoError(t, err)
		require.True(t, hit)
		require.Equal(t, []byte{'1'}, raw)
	})

	t.Run("Session reuses expanded state from evalState to GlobalData", func(t *testing.T) {
		ic := &inspectMGetCache{memoryCache: newCache()}
		f := newFixture(t, ic)
		f.permission(t, "orders:view", "")
		f.role(t, "mgr")
		f.grant(t, perm.Role("mgr"), "orders:view", perm.Allow)
		require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"mgr"}))
		require.NoError(t, f.a.CreateDataRule(ctx, "shop", perm.CreateDataRuleInput{
			RuleCode:       "store_in",
			RuleName:       "门店",
			ScopeType:      "STORE",
			ExpressionType: perm.In,
		}))
		require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("mgr"), "store_in", perm.DataScopeIDs("s1")))

		// 预热。
		_, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)

		ic.resetRecorded()
		sess := f.r.NewSession("shop", perm.User("u1"))
		ok, err := sess.CheckPermission(ctx, "orders:view")
		require.NoError(t, err)
		require.True(t, ok)
		require.EqualValues(t, 2, ic.mgetCalls.Load())

		scope, err := sess.GlobalData("store_in").Scope(ctx)
		require.NoError(t, err)
		require.Equal(t, []string{"s1"}, scope.IDs)
		require.EqualValues(t, 2, ic.mgetCalls.Load(), "GlobalData in same Session must reuse expanded state without extra role: MGET")
	})

	t.Run("InvalidateRolesCache validation and eviction", func(t *testing.T) {
		cache := newCache()
		f := newFixture(t, cache)
		require.NoError(t, cache.Set(ctx, testRoleKey("shop", "r1"), []byte{'1'}, time.Minute))
		require.NoError(t, cache.Set(ctx, testRoleKey("shop", "r2"), []byte{'2'}, time.Minute))

		require.NoError(t, f.c.InvalidateRolesCache(ctx, "shop"))
		require.NoError(t, f.c.App("shop").InvalidateRolesCache(ctx, "r1", "r1"))
		_, hit1, err := cache.Get(ctx, testRoleKey("shop", "r1"))
		require.NoError(t, err)
		require.False(t, hit1)
		_, hit2, err := cache.Get(ctx, testRoleKey("shop", "r2"))
		require.NoError(t, err)
		require.True(t, hit2)

		require.NoError(t, f.c.InvalidateRolesCache(ctx, "shop", "r2"))
		_, hit2, err = cache.Get(ctx, testRoleKey("shop", "r2"))
		require.NoError(t, err)
		require.False(t, hit2)

		require.ErrorIs(t, f.c.InvalidateRolesCache(ctx, " bad ", "r1"), perm.ErrInvalid)
		require.ErrorIs(t, f.c.InvalidateRolesCache(ctx, "shop", "r1", ""), perm.ErrInvalid)

		noCacheFixture := newFixture(t, nil)
		require.NoError(t, noCacheFixture.c.InvalidateRolesCache(ctx, "shop", "r1"))
		require.ErrorIs(t, noCacheFixture.c.InvalidateRolesCache(ctx, "shop", " bad "), perm.ErrInvalid)
	})

	t.Run("CreateRole disabled heals stale positive role cache", func(t *testing.T) {
		cache := newCache()
		f := newFixture(t, cache)
		require.NoError(t, cache.Set(ctx, testRoleKey("shop", "reborn_off"), []byte{'1'}, time.Minute))

		require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{
			RoleCode: "reborn_off",
			RoleName: "重建禁用角色",
			Status:   perm.Disabled,
		}))
		_, hit, err := cache.Get(ctx, testRoleKey("shop", "reborn_off"))
		require.NoError(t, err)
		require.False(t, hit, "CreateRole(Disabled) should evict any stale role cache key")
	})

	t.Run("no-cache mode evaluates roles directly via ListRolesByCodes", func(t *testing.T) {
		f := newFixture(t, nil)
		f.permission(t, "orders:view", "")
		f.role(t, "mgr")
		require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "super", RoleName: "超管", IsSuper: true}))
		f.grant(t, perm.Role("mgr"), "orders:view", perm.Allow)
		require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"mgr"}))
		require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u2", []string{"super"}))

		ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, ok)
		ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u2"))
		require.NoError(t, err)
		require.True(t, ok)

		require.NoError(t, f.a.SetRoleStatus(ctx, "shop", "mgr", perm.Disabled))
		ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.False(t, ok)
	})
}

func TestRoleL2Cache_DeleteRoleForceDeletesRoleKeyFirstAndBlocksOnPartialFailure(t *testing.T) {
	rc := &recordDelCache{memoryCache: newCache()}
	f := newFixture(t, rc)
	f.permission(t, "orders:view", "")
	f.role(t, "bulk_r")
	f.grant(t, perm.Role("bulk_r"), "orders:view", perm.Allow)

	// 写入 520 个用户绑定，使待删键总数（1 role + 1 gr + 520 ur = 522）跨过单批 500 阈值。
	users := make([]string, 520)
	for i := range users {
		users[i] = fmt.Sprintf("u%04d", i)
	}
	require.NoError(t, f.a.AddRoleUsers(ctx, "shop", "bulk_r", users))

	// 预热尾部用户 u0519 的鉴权缓存（包含 ver:、ur:u0519、role:bulk_r、gr:ROLE:bulk_r）。
	ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u0519"))
	require.NoError(t, err)
	require.True(t, ok)

	rc.mu.Lock()
	rc.delBatches = nil
	rc.mu.Unlock()

	failAfterFirst := &failAfterFirstBatchCache{recordDelCache: rc}
	c2, err := perm.New(perm.Options{DB: f.proxy.proxyDB, Dialect: perm.SQLite, Cache: failAfterFirst})
	require.NoError(t, err)
	defer c2.Close()

	delErr := c2.Admin().DeleteRole(ctx, "shop", "bulk_r", perm.DeleteOptions{Force: true})
	var syncErr *perm.CacheSyncError
	require.ErrorAs(t, delErr, &syncErr)
	require.Contains(t, syncErr.Error(), "pending_keys=22", "already-deleted first batch must not be retried or retained")

	rc.mu.Lock()
	require.Len(t, rc.delBatches, 4)
	require.Equal(t, testRoleKey("shop", "bulk_r"), rc.delBatches[0][0], "role: key must be deleted first")
	require.Equal(t, testGRKey("shop", perm.Role("bulk_r")), rc.delBatches[0][1])
	require.Len(t, rc.delBatches[0], 500)
	require.Len(t, rc.delBatches[1], 22)
	require.Len(t, rc.delBatches[2], 22)
	require.Len(t, rc.delBatches[3], 22)
	rc.mu.Unlock()

	// 第一批已删掉 role: 与 gr:，尾部用户 u0519 的 ur: 仍在缓存中，但权限必须已立即阻断。
	_, roleHit, err := rc.Get(ctx, testRoleKey("shop", "bulk_r"))
	require.NoError(t, err)
	require.False(t, roleHit)
	_, urHit, err := rc.Get(ctx, testURKey("shop", "u0519"))
	require.NoError(t, err)
	require.True(t, urHit)

	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u0519"))
	require.NoError(t, err)
	require.False(t, ok, "tail user with stale ur: must be blocked immediately once role: is deleted")

	// 恢复缓存后执行幂等补偿，剩余 ur: 应全部清理。
	failAfterFirst.failRemaining.Store(false)
	require.NoError(t, c2.RecoverCacheSync(ctx, delErr))
	_, urHit, err = rc.Get(ctx, testURKey("shop", "u0519"))
	require.NoError(t, err)
	require.False(t, urHit)
}

func TestRoleL2Cache_UserBoundSuperRoleColdMissShortCircuitsGrants(t *testing.T) {
	ic := &inspectMGetCache{memoryCache: newCache()}
	f := newFixture(t, ic)
	f.permission(t, "orders:view", "")
	require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{
		RoleCode: "super_r",
		RoleName: "超级管理员",
		IsSuper:  true,
	}))
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"super_r"}))

	// 先预热 L1、ver: 与 ur:u1，再删掉 role:super_r（确保 gr: 也处于冷缓存未命中状态），
	// 构造二阶段合包 MGET [role:super_r, gr:ROLE:super_r, gr:USER:u1] 全未命中的场景。
	ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)
	require.NoError(t, ic.Del(ctx, testRoleKey("shop", "super_r")))

	f.proxy.resetCounts()
	ic.resetRecorded()
	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)

	// 验证二阶段合包 MGET 包含 role:super_r 与 gr: 键，但识别超管后立即短路，不回源也不回填 gr:。
	require.EqualValues(t, 2, ic.mgetCalls.Load())
	require.ElementsMatch(t, []string{
		testRoleKey("shop", "super_r"),
		testGRKey("shop", perm.Role("super_r")),
		testGRKey("shop", perm.User("u1")),
	}, ic.snapshotMGetKeys()[1])
	require.Zero(t, f.proxy.grantUIDsReads.Load(), "super role must short-circuit without querying grant DB")

	roleRaw, roleHit, err := ic.Get(ctx, testRoleKey("shop", "super_r"))
	require.NoError(t, err)
	require.True(t, roleHit)
	require.Equal(t, []byte{'2'}, roleRaw)

	_, roleGRHit, err := ic.Get(ctx, testGRKey("shop", perm.Role("super_r")))
	require.NoError(t, err)
	require.False(t, roleGRHit, "super role grant cache must not be backfilled on short-circuit")
	_, userGRHit, err := ic.Get(ctx, testGRKey("shop", perm.User("u1")))
	require.NoError(t, err)
	require.False(t, userGRHit, "user grant cache must not be backfilled on super short-circuit")
}
