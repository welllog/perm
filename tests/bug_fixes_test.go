package perm_test

import (
	"bytes"
	"context"
	"encoding/json"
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

func TestBug1_CheckAPIRouteBypassAndMethodNormalization(t *testing.T) {
	f := newFixture(t, nil)
	f.permission(t, "wild", "")
	f.permission(t, "two_seg", "")
	f.permission(t, "single_sec", "")
	f.permission(t, "admin_sec", "")

	f.resource(t, "wild", perm.API, "/{path...}", "")
	f.resource(t, "two_seg", perm.API, "GET /files/{a}/{b}", "")
	f.resource(t, "single_sec", perm.API, "GET /files/{single}", "")
	f.resource(t, "admin_sec", perm.API, "/admin/secret", "")

	require.NoError(t, f.a.SetResourceStatus(ctx, "shop", perm.ResourceKey{
		PermissionCode: "single_sec",
		ResourceType:   perm.API,
		ResourceKey:    "GET /files/{single}",
	}, perm.Disabled))
	require.NoError(t, f.a.SetResourceStatus(ctx, "shop", perm.ResourceKey{
		PermissionCode: "admin_sec",
		ResourceType:   perm.API,
		ResourceKey:    "/admin/secret",
	}, perm.Disabled))

	f.grant(t, perm.User("u1"), "wild", perm.Allow)
	f.grant(t, perm.User("u1"), "two_seg", perm.Allow)

	for _, p := range []string{"/files/a%2Fb", "/files/a%2F中文", "/files/a%2Fb ", "/files/a%2F{x}|y"} {
		ok, err := f.r.CheckAPI(ctx, "shop", "GET", p, perm.User("u1"))
		require.NoError(t, err, "path=%q", p)
		require.False(t, ok, "path=%q must not bypass disabled single-segment route", p)
	}

	ok, err := f.r.CheckAPI(ctx, "shop", "get", "/files/a%2F中文", perm.User("u1"))
	require.NoError(t, err)
	require.False(t, ok)

	ok, err = f.r.CheckAPI(ctx, "shop", "get", "/files/dir/doc", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)

	ok, err = f.r.CheckAPI(ctx, "shop", "CONNECT", "/public/../admin/secret", perm.User("u1"))
	require.NoError(t, err)
	require.False(t, ok)

	_, err = f.r.CheckAPI(ctx, "shop", "GET", "/files/%00", perm.User("u1"))
	require.ErrorIs(t, err, perm.ErrInvalid)
}

func TestBug2_ConditionalWritesAcquireLockAppFirst(t *testing.T) {
	f := newFixture(t, nil)
	a := f.a

	require.NoError(t, a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "r1", RoleName: "r1"}))
	require.NoError(t, a.CreatePermission(ctx, "shop", perm.CreatePermissionInput{PermissionCode: "p1", PermissionName: "p1"}))
	require.NoError(t, a.CreateResource(ctx, "shop", perm.CreateResourceInput{PermissionCode: "p1", ResourceType: perm.Button, ResourceKey: "btn1"}))
	require.NoError(t, a.CreateMenu(ctx, "shop", perm.CreateMenuInput{MenuCode: "m1", MenuName: "m1"}))
	require.NoError(t, a.CreateDataRule(ctx, "shop", perm.CreateDataRuleInput{RuleCode: "d1", RuleName: "d1", ScopeType: "STORE", ExpressionType: perm.In}))

	checks := []struct {
		name string
		fn   func() error
	}{
		{"SetAppStatus", func() error { return a.SetAppStatus(ctx, "shop", perm.Disabled) }},
		{"UpdateApp with Status", func() error {
			return a.UpdateApp(ctx, "shop", perm.UpdateAppInput{AppName: "shop2", Status: perm.Enabled})
		}},
		{"SetPermissionStatus", func() error { return a.SetPermissionStatus(ctx, "shop", "p1", perm.Disabled) }},
		{"UpdatePermission with Status", func() error {
			return a.UpdatePermission(ctx, "shop", perm.UpdatePermissionInput{PermissionCode: "p1", PermissionName: "p1b", Status: perm.Enabled})
		}},
		{"MoveMenu", func() error {
			return a.MoveMenu(ctx, "shop", "m1", "", 10)
		}},
		{"SetResourceStatus", func() error {
			return a.SetResourceStatus(ctx, "shop", perm.ResourceKey{PermissionCode: "p1", ResourceType: perm.Button, ResourceKey: "btn1"}, perm.Disabled)
		}},
		{"SetMenuStatus", func() error { return a.SetMenuStatus(ctx, "shop", "m1", perm.Disabled) }},
		{"SetDataRuleStatus", func() error { return a.SetDataRuleStatus(ctx, "shop", "d1", perm.Disabled) }},
		{"DeleteResource", func() error {
			return a.DeleteResource(ctx, "shop", perm.ResourceKey{PermissionCode: "p1", ResourceType: perm.Button, ResourceKey: "btn1"})
		}},
	}

	for _, tc := range checks {
		t.Run(tc.name, func(t *testing.T) {
			f.proxy.resetCounts()
			require.NoError(t, tc.fn())
			events := f.proxy.snapshotEvents()
			require.NotEmpty(t, events)
			require.Equal(t, "LockApp", events[0], "first tx operation must lock auth_app before snapshot reads, got %v", events)
		})
	}

	// 角色全生命周期操作走独立 role: L2 缓存，均不递增 auth_app.revision 且不持应用级 LockApp：
	// CreateRole 仅普通校验应用存在；状态变更与删除以行锁 LockRoleForUpdate 保护。
	t.Run("CreateRole avoids LockApp", func(t *testing.T) {
		f.proxy.resetCounts()
		require.NoError(t, a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "r2", RoleName: "r2"}))
		require.NotContains(t, f.proxy.snapshotEvents(), "LockApp")
		require.Zero(t, f.proxy.bumpRevisionCalls.Load())
	})
	for _, tc := range []struct {
		name string
		fn   func() error
	}{
		{"SetRoleStatus", func() error { return a.SetRoleStatus(ctx, "shop", "r2", perm.Disabled) }},
		{"UpdateRole with Status", func() error {
			return a.UpdateRole(ctx, "shop", perm.UpdateRoleInput{RoleCode: "r2", RoleName: "r2b", Status: perm.Enabled})
		}},
		{"DeleteRole", func() error { return a.DeleteRole(ctx, "shop", "r1", perm.DeleteOptions{}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.proxy.resetCounts()
			require.NoError(t, tc.fn())
			events := f.proxy.snapshotEvents()
			require.NotEmpty(t, events)
			require.Equal(t, "LockRoleForUpdate", events[0], "role mutation must lock role row first without LockApp, got %v", events)
			require.NotContains(t, events, "LockApp")
			require.Zero(t, f.proxy.bumpRevisionCalls.Load())
		})
	}
}

func TestBug3_L2LeasePreventsStaleGrantAndUserRolesRefill(t *testing.T) {
	t.Run("subject grants revoke during miss refill", func(t *testing.T) {
		cache := newCache()
		f := newFixture(t, cache)
		f.permission(t, "pay:transfer", "")
		f.grant(t, perm.User("u1"), "pay:transfer", perm.Allow)

		ok, err := f.r.CheckPermission(ctx, "shop", "pay:transfer", perm.User("u2"))
		require.NoError(t, err)
		require.False(t, ok)

		// 在读者读完 DB 之后、MCompareAndSet 回填之前，并发撤权并触发 Del。
		var revoked atomic.Bool
		cache.beforeCAS = func(key string) {
			if strings.HasPrefix(key, "gr:") && strings.Contains(key, "USER:u1") && revoked.CompareAndSwap(false, true) {
				require.NoError(t, f.a.SetPermissionGrants(ctx, "shop", perm.User("u1"), nil))
			}
		}

		_, err = f.r.CheckPermission(ctx, "shop", "pay:transfer", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, revoked.Load())

		ok, err = f.r.CheckPermission(ctx, "shop", "pay:transfer", perm.User("u1"))
		require.NoError(t, err)
		require.False(t, ok)
	})

	t.Run("user roles revoke during miss refill", func(t *testing.T) {
		cache := newCache()
		f := newFixture(t, cache)
		f.permission(t, "pay:transfer", "")
		f.role(t, "cashier")
		f.grant(t, perm.Role("cashier"), "pay:transfer", perm.Allow)
		require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"cashier"}))

		// 在读者读完 ur: 的 DB 数据之后、MCompareAndSet 回填之前，并发解绑用户角色。
		var revoked atomic.Bool
		cache.beforeCAS = func(key string) {
			if strings.HasPrefix(key, "ur:") && strings.HasSuffix(key, ":u1") && revoked.CompareAndSwap(false, true) {
				require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", nil))
			}
		}

		_, err := f.r.CheckPermission(ctx, "shop", "pay:transfer", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, revoked.Load())

		ok, err := f.r.CheckPermission(ctx, "shop", "pay:transfer", perm.User("u1"))
		require.NoError(t, err)
		require.False(t, ok)
	})

	t.Run("second node seeing lease token does not delete it and falls back cleanly", func(t *testing.T) {
		cache := newCache()
		f1 := newFixture(t, cache)
		f1.permission(t, "orders:view", "")
		f1.grant(t, perm.User("u1"), "orders:view", perm.Allow)

		c2, err := perm.New(perm.Options{DB: f1.proxy.rawDB, Dialect: perm.SQLite, Cache: cache})
		require.NoError(t, err)
		defer c2.Close()

		// 节点 1 持有租约并阻塞在 DB 查询处；期间节点 2 读到租约占位符，不得删除租约，且自身仍能回源 DB 返回正确结果。
		node1InDB := make(chan struct{})
		releaseNode1 := make(chan struct{})
		var hooked atomic.Bool
		f1.proxy.onListSubjectsGrantUIDs = func() {
			if hooked.CompareAndSwap(false, true) {
				close(node1InDB)
				<-releaseNode1
			}
		}

		var wg sync.WaitGroup
		wg.Add(1)
		var ok1 bool
		var err1 error
		go func() {
			defer wg.Done()
			ok1, err1 = f1.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		}()

		<-node1InDB
		delBefore := cache.delCalls.Load()
		ok2, err2 := c2.Runtime().CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err2)
		require.True(t, ok2)
		require.Equal(t, delBefore, cache.delCalls.Load(), "reader observing lease token must not call Del")

		close(releaseNode1)
		wg.Wait()
		require.NoError(t, err1)
		require.True(t, ok1)

		f1.proxy.resetCounts()
		ok2, err2 = c2.Runtime().CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err2)
		require.True(t, ok2)
		require.Zero(t, f1.proxy.grantUIDsReads.Load())
	})

	t.Run("custom Cache without AtomicCache falls back to Set and MSet", func(t *testing.T) {
		plain := &plainOnlyCache{inner: newCache()}
		var _ perm.Cache = plain
		_, implementsAtomic := any(plain).(perm.AtomicCache)
		require.False(t, implementsAtomic)

		f := newFixture(t, plain)
		f.permission(t, "orders:view", "")
		f.role(t, "mgr")
		f.grant(t, perm.Role("mgr"), "orders:view", perm.Allow)
		require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"mgr"}))

		ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, ok)

		f.proxy.resetCounts()
		ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, ok)
		require.Zero(t, f.proxy.totalReads.Load())
	})

	t.Run("DB error during lease releases lease immediately", func(t *testing.T) {
		cache := newCache()
		f := newFixture(t, cache)
		f.permission(t, "orders:view", "")

		f.proxy.beforeQuery = func(_ context.Context, query string, _ []any) error {
			if strings.Contains(query, "SELECT subject, perm_uid, effect FROM auth_grant") {
				return errors.New("db temp error")
			}
			return nil
		}

		_, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.Error(t, err)
		require.GreaterOrEqual(t, cache.casDelCalls.Load(), int64(1), "failed DB load must release lease via MCompareAndDel")
	})
}

type plainOnlyCache struct {
	inner *memoryCache
}

func (p *plainOnlyCache) Get(c context.Context, key string) ([]byte, bool, error) {
	return p.inner.Get(c, key)
}
func (p *plainOnlyCache) MGet(c context.Context, keys []string) ([][]byte, []bool, error) {
	return p.inner.MGet(c, keys)
}
func (p *plainOnlyCache) Set(c context.Context, key string, val []byte, ttl time.Duration) error {
	return p.inner.Set(c, key, val, ttl)
}
func (p *plainOnlyCache) MSet(c context.Context, items map[string][]byte, ttl time.Duration) error {
	return p.inner.MSet(c, items, ttl)
}
func (p *plainOnlyCache) Del(c context.Context, keys ...string) error {
	return p.inner.Del(c, keys...)
}

func TestBug4_OversizedPermUIDDoesNotPanic(t *testing.T) {
	f1 := newFixture(t, nil)
	f1.permission(t, "orders:view", "")
	_, err := f1.proxy.rawDB.ExecContext(ctx, "UPDATE auth_permission SET perm_uid = 1800000000000000000 WHERE app_code = 'shop' AND permission_code = 'orders:view'")
	require.NoError(t, err)

	_, err = f1.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.ErrorIs(t, err, perm.ErrInvalid)

	for _, cached := range []bool{false, true} {
		var c perm.Cache
		if cached {
			c = newCache()
		}
		f := newFixture(t, c)
		f.permission(t, "orders:view", "")
		f.grant(t, perm.User("u1"), "orders:view", perm.Allow)

		ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u2"))
		require.NoError(t, err)
		require.False(t, ok)

		_, err = f.proxy.rawDB.ExecContext(ctx, "UPDATE auth_grant SET perm_uid = 1800000000000000000 WHERE app_code = 'shop' AND subject = 'USER:u1' AND permission_code = 'orders:view'")
		require.NoError(t, err)

		_, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.ErrorIs(t, err, perm.ErrInvalid)
	}
}

type deadlineCache struct {
	inner           *memoryCache
	deadlinePublish bool
	deadlineSet     bool
	deadlineMSet    bool
	deadlineMSetNX  bool
	deadlineMSetCAS bool
}

func (d *deadlineCache) Get(c context.Context, key string) ([]byte, bool, error) {
	return d.inner.Get(c, key)
}
func (d *deadlineCache) MGet(c context.Context, keys []string) ([][]byte, []bool, error) {
	return d.inner.MGet(c, keys)
}
func (d *deadlineCache) Set(c context.Context, key string, val []byte, ttl time.Duration) error {
	if d.deadlineSet {
		return context.DeadlineExceeded
	}
	return d.inner.Set(c, key, val, ttl)
}
func (d *deadlineCache) MSet(c context.Context, items map[string][]byte, ttl time.Duration) error {
	if d.deadlineMSet {
		return context.DeadlineExceeded
	}
	return d.inner.MSet(c, items, ttl)
}
func (d *deadlineCache) Del(c context.Context, keys ...string) error {
	return d.inner.Del(c, keys...)
}

type deadlineAtomicCache struct {
	*deadlineCache
}

func (d *deadlineAtomicCache) Publish(c context.Context, key string, rev uint64) error {
	if d.deadlinePublish {
		return context.DeadlineExceeded
	}
	return d.inner.Publish(c, key, rev)
}
func (d *deadlineAtomicCache) MSetNX(c context.Context, keys []string, val []byte, ttl time.Duration) ([]bool, error) {
	if d.deadlineMSetNX {
		return nil, context.DeadlineExceeded
	}
	return d.inner.MSetNX(c, keys, val, ttl)
}
func (d *deadlineAtomicCache) MCompareAndSet(c context.Context, items map[string][]byte, expected []byte, ttl time.Duration) error {
	if d.deadlineMSetCAS {
		return context.DeadlineExceeded
	}
	return d.inner.MCompareAndSet(c, items, expected, ttl)
}
func (d *deadlineAtomicCache) MCompareAndDel(c context.Context, keys []string, expected []byte) error {
	return d.inner.MCompareAndDel(c, keys, expected)
}

func TestBug5_BackgroundLoadTimeoutWrapsErrCacheUnavailable(t *testing.T) {
	base := newFixture(t, nil)
	base.permission(t, "orders:view", "")
	base.grant(t, perm.User("u1"), "orders:view", perm.Allow)

	cases := []struct {
		name  string
		cache perm.Cache
	}{
		{
			name:  "fetchRevision Publish timeout",
			cache: &deadlineAtomicCache{deadlineCache: &deadlineCache{inner: newCache(), deadlinePublish: true}},
		},
		{
			name:  "fetchRevision plain Set timeout",
			cache: &deadlineCache{inner: newCache(), deadlineSet: true},
		},
		{
			name: "loadUsersRoles plain Set timeout",
			cache: func() perm.Cache {
				mem := newCache()
				_ = mem.Set(context.Background(), testVerKey("shop"), []byte(fmt.Sprintf("%d", base.appRevision(t, "shop"))), time.Minute)
				return &deadlineCache{inner: mem, deadlineSet: true}
			}(),
		},
		{
			name:  "loadSubjectsPerms plain MSet timeout",
			cache: &deadlineCache{inner: newCache(), deadlineMSet: true},
		},
		{
			name:  "lease MSetNX timeout",
			cache: &deadlineAtomicCache{deadlineCache: &deadlineCache{inner: newCache(), deadlineMSetNX: true}},
		},
		{
			name:  "lease MCompareAndSet timeout",
			cache: &deadlineAtomicCache{deadlineCache: &deadlineCache{inner: newCache(), deadlineMSetCAS: true}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cli, err := perm.New(perm.Options{DB: base.proxy.rawDB, Dialect: perm.SQLite, Cache: tc.cache})
			require.NoError(t, err)
			defer cli.Close()

			_, err = cli.Runtime().CheckPermission(context.Background(), "shop", "orders:view", perm.User("u1"))
			require.ErrorIs(t, err, perm.ErrCacheUnavailable)
			require.ErrorIs(t, err, context.DeadlineExceeded)
		})
	}
}

func TestBug6_ValidationLimitsUTF8YAMLWrappingAndDeleteResource(t *testing.T) {
	f := newFixture(t, nil)
	f.permission(t, "p1", "")
	f.rule(t, "stores", perm.In)

	oversizedMeta := append(append([]byte(`{"s":"`), bytes.Repeat([]byte("a"), perm.MaxResourceMetaBytes)...), []byte(`"}`)...)
	err := f.a.CreateResource(ctx, "shop", perm.CreateResourceInput{
		PermissionCode: "p1",
		ResourceType:   perm.Button,
		ResourceKey:    "btn_big",
		MetaInfo:       perm.ResourceMetaJSON(oversizedMeta),
	})
	require.ErrorIs(t, err, perm.ErrInvalid)

	err = f.a.CreateDataRule(ctx, "shop", perm.CreateDataRuleInput{
		RuleCode:       "big_expr",
		RuleName:       "大表达式",
		ScopeType:      "STORE",
		ExpressionType: perm.Custom,
		Expression:     strings.Repeat("x", perm.MaxDataRuleExpressionBytes+1),
	})
	require.ErrorIs(t, err, perm.ErrInvalid)

	require.NoError(t, f.a.CreateDataRule(ctx, "shop", perm.CreateDataRuleInput{
		RuleCode:       "multi_line",
		RuleName:       "多行规则",
		ScopeType:      "STORE",
		ExpressionType: perm.Custom,
		Expression:     "org_id = :org\nAND\tregion = 'east'",
		Description:    "第一行\n第二行",
	}))

	require.ErrorIs(t, f.a.SetDataScopes(ctx, "shop", perm.User("u1"), "stores", perm.DataScopeIDs("s1\x00")), perm.ErrInvalid)
	require.ErrorIs(t, f.a.SetDataScopes(ctx, "shop", perm.User("u1"), "stores", perm.DataScopeIDs("s1\xff")), perm.ErrInvalid)
	require.ErrorIs(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "r_ws", RoleName: "   "}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "r,comma", RoleName: "含逗号角色"}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"r,comma"}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "r_nul", RoleName: "a\x00b"}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "r_desc", RoleName: "ok", Description: "d\x00"}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.CreateResource(ctx, "shop", perm.CreateResourceInput{PermissionCode: "p1", ResourceType: perm.Button, ResourceKey: "   "}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.CreateResource(ctx, "shop", perm.CreateResourceInput{PermissionCode: "p1", ResourceType: perm.Field, ResourceKey: "f\x00"}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.SetFieldGrants(ctx, "shop", perm.User("u1"), "p1", perm.FieldAccess{"f\x00": perm.Read}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{MenuCode: "m_ws", MenuName: "  "}), perm.ErrInvalid)
	require.False(t, perm.User("u\xff").Valid())

	for _, yml := range []string{
		"app:\n  app_code: shop\n  app_name: 商城\nmenus:\n  - menu_code: m1\n    menu_name: 菜单1\n    meta:\n      val: .inf\n",
		"app:\n  app_code: shop\n  app_name: 商城\npermissions:\n  - permission_code: p1\n    permission_name: 权限1\n    resources:\n      - type: BUTTON\n        key: btn1\n        meta:\n          nested:\n            true: 1\n",
	} {
		err = f.a.ImportYAML(ctx, strings.NewReader(yml), perm.ImportOptions{})
		require.ErrorIs(t, err, perm.ErrInvalid)
	}

	revBefore := f.appRevision(t, "shop")

	err = f.a.DeleteResource(ctx, "shop", perm.ResourceKey{
		PermissionCode: "p1",
		ResourceType:   perm.ResourceType("INVALID"),
		ResourceKey:    "k1",
	})
	require.ErrorIs(t, err, perm.ErrInvalid)

	err = f.a.DeleteResource(ctx, "shop", perm.ResourceKey{
		PermissionCode: "p1",
		ResourceType:   perm.Button,
		ResourceKey:    "does_not_exist",
	})
	require.ErrorIs(t, err, perm.ErrNotFound)

	revAfter := f.appRevision(t, "shop")
	require.Equal(t, revBefore, revAfter)
}

func TestBug7_ReviewFixesRegression(t *testing.T) {
	t.Run("GetMenuPermissionTree breaks self-cycle and disabled-ancestor cycle safely", func(t *testing.T) {
		base := newFixture(t, nil)
		base.permission(t, "p1", "")
		_, err := base.proxy.rawDB.ExecContext(ctx, `
			INSERT INTO auth_menu (app_code, parent_code, menu_code, menu_name, sort_order, is_public, status, created_at, updated_at)
			VALUES
			('shop', 'd1', 'm1', 'm1', 1, 0, 'enabled', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
			('shop', 'm1', 'd1', 'd1', 2, 0, 'disabled', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
			('shop', 'm2', 'm2', 'm2', 3, 0, 'enabled', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
		`)
		require.NoError(t, err)
		require.NoError(t, base.a.SetMenuPermissions(ctx, "shop", "m1", []string{"p1"}))

		tree, err := base.a.GetMenuPermissionTree(ctx, "shop")
		require.NoError(t, err)
		require.Len(t, tree, 1)
		require.Equal(t, perm.MenuPermissionNodePermission, tree[0].Type)
		require.Equal(t, "p1", tree[0].Code)
		_, err = json.Marshal(tree)
		require.NoError(t, err)
	})

	t.Run("MCompareAndSet failure releases lease across single-user, multi-user, and subject grants", func(t *testing.T) {
		base := newFixture(t, nil)
		base.permission(t, "orders:view", "")
		base.grant(t, perm.User("u1"), "orders:view", perm.Allow)
		base.grant(t, perm.Sub("DEPT", "d1"), "orders:view", perm.Allow)

		c1 := newCache()
		dl1 := &deadlineAtomicCache{deadlineCache: &deadlineCache{inner: c1, deadlineMSetCAS: true}}
		cli1, err := perm.New(perm.Options{DB: base.proxy.rawDB, Dialect: perm.SQLite, Cache: dl1})
		require.NoError(t, err)
		defer cli1.Close()

		_, err = cli1.Runtime().CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.ErrorIs(t, err, perm.ErrCacheUnavailable)
		require.EqualValues(t, 1, c1.casDelCalls.Load())
		_, exists, _ := c1.Get(ctx, testURKey("shop", "u1"))
		require.False(t, exists, "single-user ur: lease key must be released on MCompareAndSet error")

		c2 := newCache()
		dl2 := &deadlineAtomicCache{deadlineCache: &deadlineCache{inner: c2, deadlineMSetCAS: true}}
		cli2, err := perm.New(perm.Options{DB: base.proxy.rawDB, Dialect: perm.SQLite, Cache: dl2})
		require.NoError(t, err)
		defer cli2.Close()

		_, err = cli2.Runtime().CheckPermission(ctx, "shop", "orders:view", perm.User("u1"), perm.User("u2"))
		require.ErrorIs(t, err, perm.ErrCacheUnavailable)
		require.EqualValues(t, 1, c2.casDelCalls.Load())
		_, exists1, _ := c2.Get(ctx, testURKey("shop", "u1"))
		_, exists2, _ := c2.Get(ctx, testURKey("shop", "u2"))
		require.False(t, exists1)
		require.False(t, exists2)

		c3 := newCache()
		dl3 := &deadlineAtomicCache{deadlineCache: &deadlineCache{inner: c3, deadlineMSetCAS: true}}
		cli3, err := perm.New(perm.Options{DB: base.proxy.rawDB, Dialect: perm.SQLite, Cache: dl3})
		require.NoError(t, err)
		defer cli3.Close()

		_, err = cli3.Runtime().CheckPermission(ctx, "shop", "orders:view", perm.Sub("DEPT", "d1"))
		require.ErrorIs(t, err, perm.ErrCacheUnavailable)
		require.EqualValues(t, 1, c3.casDelCalls.Load())
		_, exists3, _ := c3.Get(ctx, testGRKey("shop", perm.Sub("DEPT", "d1")))
		require.False(t, exists3, "subject grants lease key must be released on MCompareAndSet error")
	})

	t.Run("loadUsersRoles propagates panic synchronously and releases leases", func(t *testing.T) {
		base := newFixture(t, nil)
		base.permission(t, "orders:view", "")
		base.proxy.beforeQuery = func(_ context.Context, query string, _ []any) error {
			if strings.Contains(query, "SELECT user_id, role_code FROM auth_user_role") {
				panic("boom in ListUsersRoleCodes")
			}
			return nil
		}

		c := newCache()
		cli, err := perm.New(perm.Options{
			DB:      base.proxy.proxyDB,
			Dialect: perm.SQLite,
			Cache:   c,
		})
		require.NoError(t, err)
		defer cli.Close()

		cancelCtx, cancel := context.WithCancel(context.Background())
		defer cancel()
		require.PanicsWithValue(t, "boom in ListUsersRoleCodes", func() {
			_, _ = cli.Runtime().CheckPermission(cancelCtx, "shop", "orders:view", perm.User("u1"), perm.User("u2"))
		})
		require.EqualValues(t, 1, c.casDelCalls.Load())
		_, exists1, _ := c.Get(ctx, testURKey("shop", "u1"))
		_, exists2, _ := c.Get(ctx, testURKey("shop", "u2"))
		require.False(t, exists1)
		require.False(t, exists2)
	})

	t.Run("ImportYAML nil reader returns ErrInvalid", func(t *testing.T) {
		f := newFixture(t, nil)
		err := f.a.ImportYAML(ctx, nil, perm.ImportOptions{})
		require.ErrorIs(t, err, perm.ErrInvalid)
	})

	t.Run("pre-tx validation returns ErrInvalid before ErrNotFound and skips no-op grant del", func(t *testing.T) {
		c := newCache()
		f := newFixture(t, c)
		f.permission(t, "p1", "")

		err := f.a.CreateResource(ctx, "missing_app", perm.CreateResourceInput{
			PermissionCode: "p1",
			ResourceType:   perm.ResourceType("BAD"),
			ResourceKey:    "k1",
		})
		require.ErrorIs(t, err, perm.ErrInvalid)

		err = f.a.AddPermissionGrants(ctx, "missing_app", perm.Subject{}, nil)
		require.ErrorIs(t, err, perm.ErrInvalid)

		err = f.a.AddPermissionGrants(ctx, "missing_app", perm.User("u1"), []perm.Grant{
			{PermissionCode: "p1", Effect: perm.Effect("BAD")},
		})
		require.ErrorIs(t, err, perm.ErrInvalid)

		err = f.a.SetDataScopes(ctx, "missing_app", perm.Subject{}, "r1", perm.AllDataScope())
		require.ErrorIs(t, err, perm.ErrInvalid)

		err = f.a.SetFieldGrants(ctx, "missing_app", perm.Subject{}, "p1", nil)
		require.ErrorIs(t, err, perm.ErrInvalid)

		delBefore := c.delCalls.Load()
		require.NoError(t, f.a.AddPermissionGrants(ctx, "shop", perm.User("u1"), nil))
		require.Equal(t, delBefore, c.delCalls.Load())

		err = f.a.SetFieldGrants(ctx, "shop", perm.User("u1"), "p1", perm.FieldAccess{"missing_field": perm.Read})
		require.ErrorIs(t, err, perm.ErrNotFound)
		require.NotContains(t, err.Error(), "\n")
	})

	t.Run("ResourceInput MetaInfo trims whitespace and normalizes null consistently", func(t *testing.T) {
		f := newFixture(t, nil)
		f.permission(t, "p1", "")

		require.NoError(t, f.a.CreateResource(ctx, "shop", perm.CreateResourceInput{
			PermissionCode: "p1",
			ResourceType:   perm.Button,
			ResourceKey:    "btn_meta",
			MetaInfo:       perm.ResourceMetaJSON(" null "),
		}))
		list, err := f.a.ListResources(ctx, "shop", "p1")
		require.NoError(t, err)
		require.Len(t, list, 1)
		require.Empty(t, list[0].MetaInfo)

		require.NoError(t, f.a.UpdateResource(ctx, "shop", perm.UpdateResourceInput{
			PermissionCode: "p1",
			ResourceType:   perm.Button,
			ResourceKey:    "btn_meta",
			MetaInfo:       perm.ResourceMetaJSON(`  {"k": 1}  `),
		}))
		list, err = f.a.ListResources(ctx, "shop", "p1")
		require.NoError(t, err)
		require.Equal(t, `{"k": 1}`, string(list[0].MetaInfo))

		require.NoError(t, f.a.UpdateResource(ctx, "shop", perm.UpdateResourceInput{
			PermissionCode: "p1",
			ResourceType:   perm.Button,
			ResourceKey:    "btn_meta",
			MetaInfo:       perm.ResourceMetaJSON(" null "),
		}))
		list, err = f.a.ListResources(ctx, "shop", "p1")
		require.NoError(t, err)
		require.Empty(t, list[0].MetaInfo)
	})
}
