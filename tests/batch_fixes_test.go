package perm_test

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/welllog/perm"
)

func TestLoadLocalDoesNotPoisonNewRevisionCache(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache)
	f.permission(t, "orders:view", "")
	f.grant(t, perm.User("5"), "orders:view", perm.Allow)

	// 模拟在 getCoreMeta(kindCore, rev=old) 执行 ListPermissionsRuntime 返回旧数据期间，
	// 并发管理写将权限禁用并把 revision 推进到 old+1。
	var bumped atomic.Bool
	f.proxy.onListPermissionsRun = func() {
		if bumped.CompareAndSwap(false, true) {
			require.NoError(t, f.a.SetPermissionStatus(ctx, "shop", "orders:view", perm.Disabled))
		}
	}

	ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("5"))
	require.NoError(t, err)
	require.False(t, ok, "concurrently disabled permission must not be poisoned by stale L1 data")

	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("5"))
	require.NoError(t, err)
	require.False(t, ok)
}

func TestUpdatePreservesStatusWhenOmitted(t *testing.T) {
	f := newFixture(t, nil)
	f.role(t, "r1")
	f.permission(t, "p1", "")
	f.resource(t, "p1", perm.API, "GET /orders/{id}", "")
	f.menu(t, "m1", "")
	f.rule(t, "stores", perm.In)

	require.NoError(t, f.a.SetRoleStatus(ctx, "shop", "r1", perm.Disabled))
	require.NoError(t, f.a.SetPermissionStatus(ctx, "shop", "p1", perm.Disabled))
	require.NoError(t, f.a.SetResourceStatus(ctx, "shop", perm.ResourceKey{
		PermissionCode: "p1",
		ResourceType:   perm.API,
		ResourceKey:    "GET /orders/{id}",
	}, perm.Disabled))
	require.NoError(t, f.a.SetMenuStatus(ctx, "shop", "m1", perm.Disabled))
	require.NoError(t, f.a.SetDataRuleStatus(ctx, "shop", "stores", perm.Disabled))
	require.NoError(t, f.a.SetAppStatus(ctx, "shop", perm.Disabled))

	revBefore := f.appRevision(t, "shop")

	require.NoError(t, f.a.UpdateApp(ctx, "shop", perm.UpdateAppInput{AppName: "shop-renamed"}))
	require.NoError(t, f.a.UpdateRole(ctx, "shop", perm.UpdateRoleInput{RoleCode: "r1", RoleName: "r1-renamed"}))
	require.NoError(t, f.a.UpdatePermission(ctx, "shop", perm.UpdatePermissionInput{PermissionCode: "p1", PermissionName: "p1-renamed"}))
	revAfterNonRuntime := f.appRevision(t, "shop")
	require.Equal(t, revBefore, revAfterNonRuntime)

	require.NoError(t, f.a.UpdateResource(ctx, "shop", perm.UpdateResourceInput{
		PermissionCode: "p1",
		ResourceType:   perm.API,
		ResourceKey:    "GET /orders/{id}",
		Description:    "updated desc",
		MetaInfo:       perm.ResourceMetaJSON(`{"k":"v"}`),
	}))
	require.NoError(t, f.a.UpdateMenu(ctx, "shop", perm.UpdateMenuInput{
		MenuCode: "m1",
		MenuName: "m1-renamed",
		Meta:     perm.MenuMetaJSON(`{"path":"/m1"}`),
	}))
	require.NoError(t, f.a.UpdateDataRule(ctx, "shop", perm.UpdateDataRuleInput{
		RuleCode: "stores",
		RuleName: "stores-renamed",
	}))

	app, err := f.a.GetApp(ctx, "shop")
	require.NoError(t, err)
	require.Equal(t, perm.Disabled, app.Status)

	roles, err := f.a.ListRoles(ctx, "shop", perm.RoleListOptions{IncludeDisabled: true})
	require.NoError(t, err)
	require.Len(t, roles.Items, 1)
	require.Equal(t, perm.Disabled, roles.Items[0].Status)

	perms, err := f.a.ListPermissions(ctx, "shop", true)
	require.NoError(t, err)
	require.Len(t, perms, 1)
	require.Equal(t, perm.Disabled, perms[0].Status)

	resources, err := f.a.ListResources(ctx, "shop", "p1")
	require.NoError(t, err)
	require.Len(t, resources, 1)
	require.Equal(t, perm.Disabled, resources[0].Status)

	menus, err := f.a.ListMenus(ctx, "shop", true)
	require.NoError(t, err)
	require.Len(t, menus, 1)
	require.Equal(t, perm.Disabled, menus[0].Status)

	rules, err := f.a.ListDataRules(ctx, "shop", true)
	require.NoError(t, err)
	require.Len(t, rules, 1)
	require.Equal(t, perm.Disabled, rules[0].Status)
	require.Equal(t, perm.In, rules[0].ExpressionType)
}

func TestCorruptCacheSelfHealing(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache)
	f.permission(t, "orders:view", "")
	f.role(t, "manager")
	f.grant(t, perm.Role("manager"), "orders:view", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"manager"}))

	ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)

	cache.mu.Lock()
	var verKey, urKey, grKey string
	for k := range cache.values {
		switch {
		case strings.HasPrefix(k, "ver:"):
			verKey = k
			cache.values[k] = []byte("corrupt-version")
		case strings.HasPrefix(k, "ur:"):
			urKey = k
			cache.values[k] = []byte("corrupt,,roles")
		case strings.HasPrefix(k, "gr:"):
			grKey = k
			cache.values[k] = []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
		}
	}
	cache.mu.Unlock()
	require.NotEmpty(t, verKey)
	require.NotEmpty(t, urKey)
	require.NotEmpty(t, grKey)

	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)

	cache.mu.Lock()
	require.NotEqual(t, "corrupt-version", string(cache.values[verKey]))
	require.Equal(t, "manager", string(cache.values[urKey]))
	cache.mu.Unlock()

	f.proxy.resetCounts()
	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)
	require.Zero(t, f.proxy.totalReads.Load())
}

func TestImportYAMLUpdateDataRuleForbidsScopeAndExpressionChange(t *testing.T) {
	f := newFixture(t, nil)
	f.rule(t, "stores", perm.In)

	badYAML := `app: {app_code: shop, app_name: 商城}
data_rules:
  - rule_code: stores
    rule_name: 门店
    scope_type: DEPT
    expression_type: IN
`
	err := f.a.ImportYAML(ctx, strings.NewReader(badYAML), perm.ImportOptions{})
	require.ErrorIs(t, err, perm.ErrInvalid)

	badExprYAML := `app: {app_code: shop, app_name: 商城}
data_rules:
  - rule_code: stores
    rule_name: 门店
    scope_type: STORE
    expression_type: CUSTOM
`
	err = f.a.ImportYAML(ctx, strings.NewReader(badExprYAML), perm.ImportOptions{})
	require.ErrorIs(t, err, perm.ErrInvalid)
}

func TestL2ConcurrentMissWithLeaseAndBatchMSet(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache)
	f.permission(t, "orders:view", "")
	f.role(t, "employee")
	f.grant(t, perm.Role("employee"), "orders:view", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"employee"}))

	// 先预热 L1 元数据和 USER:u1，再单独删除 ROLE:employee 模拟热点角色改权后的并发回源。
	ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)

	cache.mu.Lock()
	for k := range cache.values {
		if strings.HasPrefix(k, "gr:") && strings.Contains(k, "ROLE:employee") {
			delete(cache.values, k)
		}
	}
	cache.mu.Unlock()

	f.proxy.resetCounts()
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	f.proxy.onListSubjectsGrantUIDs = func() {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
	}

	const concurrency = 16
	var wg sync.WaitGroup
	errs := make(chan error, concurrency)
	for range concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			allowed, callErr := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
			if callErr != nil {
				errs <- callErr
				return
			}
			if !allowed {
				errs <- perm.ErrNotFound
			}
		}()
	}

	<-started
	time.Sleep(30 * time.Millisecond)
	close(release)
	wg.Wait()
	close(errs)
	for callErr := range errs {
		require.NoError(t, callErr)
	}
	require.GreaterOrEqual(t, f.proxy.grantUIDsReads.Load(), int64(1))

	f.proxy.resetCounts()
	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)
	require.Zero(t, f.proxy.grantUIDsReads.Load())
}

func TestBatchedDataScopeQueries(t *testing.T) {
	f := newFixture(t, newCache())
	f.permission(t, "orders:view", "")
	f.permission(t, "orders:export", "")
	f.resource(t, "orders:view", perm.API, "GET /orders", "")
	f.resource(t, "orders:export", perm.API, "GET /orders", "")

	f.rule(t, "r1", perm.In)
	f.rule(t, "r2", perm.In)
	f.rule(t, "r3", perm.In)
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "orders:view", []string{"r1", "r2"}))
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "orders:export", []string{"r2", "r3"}))

	f.role(t, "viewer")
	f.role(t, "exporter")
	f.grant(t, perm.Role("viewer"), "orders:view", perm.Allow)
	f.grant(t, perm.Role("exporter"), "orders:export", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"viewer", "exporter"}))

	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("viewer"), "r1", perm.DataScopeIDs("s1")))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("viewer"), "r2", perm.DataScopeIDs("s2a")))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("exporter"), "r2", perm.DataScopeIDs("s2b")))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("exporter"), "r3", perm.DataScopeIDs("s3")))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("viewer"), "r3", perm.DataScopeIDs("leak")))

	sess := f.r.NewSession("shop", perm.User("u1"))
	dec, err := sess.AuthorizeAPI(ctx, "GET", "/orders")
	require.NoError(t, err)
	require.True(t, dec.Allowed())
	_, err = dec.DataScopes(ctx)
	require.NoError(t, err)

	f.proxy.resetCounts()
	scopes, err := dec.DataScopes(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 1, f.proxy.dataGrantsReads.Load())
	require.Zero(t, f.proxy.appRevisionReads.Load())
	require.Len(t, scopes, 3)
	require.Equal(t, []string{"s1"}, scopes[0].IDs)
	require.Equal(t, []string{"s2a", "s2b"}, scopes[1].IDs)
	require.Equal(t, []string{"s3"}, scopes[2].IDs)
}

func TestSessionAutoUpgradeWritebackAndErrConcurrentChange(t *testing.T) {
	f := newFixture(t, nil)
	f.permission(t, "orders:view", "")
	f.grant(t, perm.User("5"), "orders:view", perm.Allow)

	sess := f.r.NewSession("shop", perm.User("5"))
	ok, err := sess.CheckPermission(ctx, "orders:view")
	require.NoError(t, err)
	require.True(t, ok)

	require.NoError(t, f.a.CreatePermission(ctx, "shop", perm.CreatePermissionInput{
		PermissionCode: "orders:edit",
		PermissionName: "编辑订单",
	}))
	f.proxy.resetCounts()
	ok, err = sess.CheckPermission(ctx, "orders:view")
	require.NoError(t, err)
	require.True(t, ok)
	require.Zero(t, f.proxy.appRevisionReads.Load())

	require.NoError(t, f.a.CreatePermission(ctx, "shop", perm.CreatePermissionInput{
		PermissionCode: "orders:bump",
		PermissionName: "触发未命中",
	}))
	var seq atomic.Int64
	f.proxy.beforeQuery = func(_ context.Context, query string, _ []any) error {
		if strings.Contains(query, "SELECT permission_code, status, perm_uid FROM auth_permission") {
			n := seq.Add(1)
			_ = f.a.CreatePermission(ctx, "shop", perm.CreatePermissionInput{
				PermissionCode: "p-" + time.Now().Format("150405.000000000") + "-" + string(rune('a'+n%26)),
				PermissionName: "dynamic",
			})
		}
		return nil
	}
	f.proxy.resetCounts()
	_, err = f.r.CheckPermission(context.Background(), "shop", "orders:view", perm.User("5"))
	require.ErrorIs(t, err, perm.ErrConcurrentChange)
}

func TestBatchNotFoundIncludesMissingCode(t *testing.T) {
	f := newFixture(t, nil)
	f.permission(t, "p1", "")
	f.role(t, "r1")
	f.menu(t, "m1", "")
	f.rule(t, "d1", perm.In)

	err := f.a.AddPermissionGrants(ctx, "shop", perm.User("5"), []perm.Grant{
		{PermissionCode: "p1", Effect: perm.Allow},
		{PermissionCode: "missing_perm", Effect: perm.Allow},
	})
	require.ErrorIs(t, err, perm.ErrNotFound)
	require.Contains(t, err.Error(), "missing_perm")

	err = f.a.SetUserRoles(ctx, "shop", "5", []string{"r1", "missing_role"})
	require.ErrorIs(t, err, perm.ErrNotFound)
	require.Contains(t, err.Error(), "missing_role")

	err = f.a.AddUserRoles(ctx, "shop", "5", []string{"missing_role_2"})
	require.ErrorIs(t, err, perm.ErrNotFound)
	require.Contains(t, err.Error(), "missing_role_2")

	err = f.a.SetMenuPermissions(ctx, "shop", "m1", []string{"p1", "missing_menu_perm"})
	require.ErrorIs(t, err, perm.ErrNotFound)
	require.Contains(t, err.Error(), "missing_menu_perm")

	err = f.a.SetPermissionDataRules(ctx, "shop", "p1", []string{"d1", "missing_rule"})
	require.ErrorIs(t, err, perm.ErrNotFound)
	require.Contains(t, err.Error(), "missing_rule")
}

func TestSetAppStatusIdempotentAndSubjectValidation(t *testing.T) {
	f := newFixture(t, nil)

	rev1 := f.appRevision(t, "shop")
	require.NoError(t, f.a.SetAppStatus(ctx, "shop", perm.Enabled))
	rev2 := f.appRevision(t, "shop")
	require.Equal(t, rev1, rev2)

	require.NoError(t, f.a.SetAppStatus(ctx, "shop", perm.Disabled))
	rev3 := f.appRevision(t, "shop")
	require.Equal(t, rev1+1, rev3)

	for _, bad := range []perm.Subject{
		perm.User(" 5"),
		perm.User("5 "),
		perm.User("5\n"),
		perm.User("5\t1"),
		perm.User("5\x00"),
		perm.Sub("DEPT", " d1 "),
		perm.Sub("DEPT\x00", "d1"),
	} {
		require.False(t, bad.Valid(), "subject %q should be invalid", bad.String())
	}
	for _, badUID := range []string{"", " u1", "u1 ", "u1\r\n", "u1\t2", "u1\x00"} {
		err := f.a.SetUserRoles(ctx, "shop", badUID, nil)
		require.ErrorIs(t, err, perm.ErrInvalid)
	}
}
