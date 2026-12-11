package perm_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/welllog/perm"

	"github.com/stretchr/testify/require"
)

var ctx = context.Background()

func TestAuthorization(t *testing.T) {
	for _, cached := range []bool{false, true} {
		t.Run(fmt.Sprint("cached=", cached), func(t *testing.T) {
			var cache perm.Cache
			if cached {
				cache = newCache()
			}
			f := newFixture(t, cache)
			f.permission(t, "orders", "")
			f.permission(t, "orders:view", "")
			f.role(t, "manager")
			f.grant(t, perm.Role("manager"), "orders:view", perm.Allow)
			require.NoError(t, f.a.SetUserRoles(ctx, "shop", "5", []string{"manager"}))

			ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("5"))
			require.NoError(t, err)
			require.True(t, ok)

			f.grant(t, perm.User("5"), "orders:view", perm.Deny)
			ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("5"), perm.Role("manager"))
			require.NoError(t, err)
			require.False(t, ok)

			require.NoError(t, f.a.SetPermissionGrants(ctx, "shop", perm.User("5"), nil))
			require.NoError(t, f.a.SetPermissionStatus(ctx, "shop", "orders", perm.Disabled))
			ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("5"))
			require.NoError(t, err)
			require.True(t, ok)

			require.NoError(t, f.a.SetRoleStatus(ctx, "shop", "manager", perm.Disabled))
			ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("5"), perm.Role("manager"))
			require.NoError(t, err)
			require.False(t, ok)

			require.NoError(t, f.a.SetRoleStatus(ctx, "shop", "manager", perm.Enabled))
			ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("5"))
			require.NoError(t, err)
			require.True(t, ok)

			require.NoError(t, f.a.SetSubjectType(ctx, "shop", perm.SubjectTypeInput{SubjectType: "ROLE", Contributor: perm.Principal}))
			ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("5"))
			require.NoError(t, err)
			require.False(t, ok)

			require.ErrorIs(t, f.a.AddPermissionGrants(ctx, "shop", perm.Role("manager"), []perm.Grant{{PermissionCode: "orders:view", Effect: perm.Allow}}), perm.ErrInvalid)
		})
	}
}

func TestQualifiedDataAndFields(t *testing.T) {
	f := newFixture(t, newCache())
	f.permission(t, "orders", "")
	f.permission(t, "shipping", "")
	f.rule(t, "stores", perm.In)
	f.rule(t, "global", perm.In)
	f.rule(t, "custom", perm.Custom)
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "orders", []string{"stores", "custom"}))
	for _, role := range []string{"a", "b", "unrelated"} {
		f.role(t, role)
	}
	f.grant(t, perm.Role("a"), "orders", perm.Allow)
	f.grant(t, perm.Role("b"), "orders", perm.Allow)
	f.grant(t, perm.Role("unrelated"), "shipping", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "5", []string{"a", "b", "unrelated"}))
	for role, ids := range map[string][]string{"a": {"a", "b"}, "b": {"b", "c"}, "unrelated": {"d", "e"}} {
		require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role(role), "stores", perm.DataScopeIDs(ids...)))
	}
	require.NoError(t, f.a.SetSubjectType(ctx, "shop", perm.SubjectTypeInput{SubjectType: "DEPT", Contributor: perm.Principal}))
	dept := perm.Sub("DEPT", "10")
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", dept, "stores", perm.DataScopeIDs("z")))

	ds, err := f.r.NewSession("shop", perm.User("5"), dept).Permission("orders").DataScopes(ctx)
	require.NoError(t, err)
	require.Len(t, ds, 2)
	require.Equal(t, []string{"a", "b", "c", "z"}, ds[1].IDs)
	require.Equal(t, "business expression", ds[0].Rule.Expression)

	ok, err := f.r.NewSession("shop", perm.User("5"), dept).Permission("orders").CheckData(ctx, "stores", "d")
	require.NoError(t, err)
	require.False(t, ok)

	ok, err = f.r.NewSession("shop", perm.User("5"), dept).Permission("orders").CheckSingleInData(ctx, "z")
	require.NoError(t, err)
	require.True(t, ok)

	_, err = f.r.NewSession("shop", perm.User("5")).Permission("orders").CheckData(ctx, "custom", "x")
	require.ErrorIs(t, err, perm.ErrCustomRule)
	boundGlobalScope, err := f.r.NewSession("shop", perm.User("5"), dept).GlobalData("stores").Scope(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{"a", "b", "c", "d", "e", "z"}, boundGlobalScope.IDs)

	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("unrelated"), "global", perm.AllDataScope()))
	scope, err := f.r.NewSession("shop", perm.User("5")).GlobalData("global").Scope(ctx)
	require.NoError(t, err)
	require.True(t, scope.All)
	require.Empty(t, scope.IDs)

	f.resource(t, "orders", perm.Field, "phone", "")
	f.resource(t, "orders", perm.Field, "price", "")
	require.NoError(t, f.a.SetFieldGrants(ctx, "shop", perm.Role("a"), "orders", perm.FieldAccess{"phone": perm.Mask, "price": perm.Write}))
	require.NoError(t, f.a.SetFieldGrants(ctx, "shop", perm.Role("b"), "orders", perm.FieldAccess{"phone": perm.Read}))
	require.NoError(t, f.a.SetFieldGrants(ctx, "shop", dept, "orders", perm.FieldAccess{"phone": perm.Write, "price": perm.FieldDeny}))

	fields, err := f.r.NewSession("shop", perm.User("5"), dept).Permission("orders").FieldAccess(ctx)
	require.NoError(t, err)
	require.Equal(t, perm.FieldAccess{"phone": perm.Write}, fields)
	require.True(t, fields.CanWrite("phone"))
	require.True(t, fields.CanRead("phone"))
	require.False(t, perm.FieldAccess{"phone": perm.Mask}.CanRead("phone"))

	f.grant(t, perm.User("5"), "orders", perm.Deny)
	denySess := f.r.NewSession("shop", perm.User("5"), dept)
	ds, err = denySess.Permission("orders").DataScopes(ctx)
	require.NoError(t, err)
	require.Empty(t, ds)
	fields, err = denySess.Permission("orders").FieldAccess(ctx)
	require.NoError(t, err)
	require.Empty(t, fields)
}

func TestSingleInContract(t *testing.T) {
	f := newFixture(t, nil)
	f.permission(t, "p", "")
	f.grant(t, perm.User("5"), "p", perm.Allow)

	_, err := f.r.NewSession("shop", perm.User("5")).Permission("p").CheckSingleInData(ctx, "a")
	require.ErrorIs(t, err, perm.ErrNotSingleInRule)
	ok, err := f.r.NewSession("shop", perm.User("unknown")).Permission("p").CheckSingleInData(ctx, "a")
	require.NoError(t, err)
	require.False(t, ok)

	for _, code := range []string{"a", "b"} {
		f.rule(t, code, perm.In)
	}
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "p", []string{"a", "b"}))
	_, err = f.r.NewSession("shop", perm.User("5")).Permission("p").CheckSingleInData(ctx, "x")
	require.ErrorIs(t, err, perm.ErrNotSingleInRule)

	require.NoError(t, f.a.SetDataRuleStatus(ctx, "shop", "b", perm.Disabled))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.User("5"), "a", perm.AllDataScope()))
	ok, err = f.r.NewSession("shop", perm.User("5")).Permission("p").CheckSingleInData(ctx, "x")
	require.NoError(t, err)
	require.True(t, ok)
}

func TestRoutes(t *testing.T) {
	f := newFixture(t, newCache())
	for _, p := range []string{"wild", "detail", "static", "shared"} {
		f.permission(t, p, "")
	}
	f.resource(t, "wild", perm.API, "GET /orders/{path...}", "")
	f.resource(t, "detail", perm.API, "GET /orders/{id}", "")
	f.resource(t, "static", perm.API, "GET /orders/export", "")
	f.resource(t, "shared", perm.API, "GET /orders/export", "")
	f.grant(t, perm.User("5"), "wild", perm.Allow)

	for _, path := range []string{"/orders/5", "/orders/export"} {
		ok, err := f.r.CheckAPI(ctx, "shop", "GET", path, perm.User("5"))
		require.NoError(t, err)
		require.False(t, ok)
	}
	f.grant(t, perm.User("5"), "shared", perm.Allow)
	ok, err := f.r.CheckAPI(ctx, "shop", "HEAD", "/orders/export", perm.User("5"))
	require.NoError(t, err)
	require.True(t, ok)

	require.NoError(t, f.a.SetPermissionStatus(ctx, "shop", "static", perm.Disabled))
	require.NoError(t, f.a.SetPermissionStatus(ctx, "shop", "shared", perm.Disabled))
	ok, err = f.r.CheckAPI(ctx, "shop", "GET", "/orders/export", perm.User("5"))
	require.NoError(t, err)
	require.False(t, ok)

	bad := perm.CreateResourceInput{PermissionCode: "wild", ResourceType: perm.API, ResourceKey: "GET /orders/:id"}
	require.ErrorIs(t, f.a.CreateResource(ctx, "shop", bad), perm.ErrInvalid)
	bad.ResourceKey = "GET /orders/{other}"
	require.ErrorIs(t, f.a.CreateResource(ctx, "shop", bad), perm.ErrInvalid)

	f.rule(t, "stores", perm.In)
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "wild", []string{"stores"}))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.User("5"), "stores", perm.DataScopeIDs("s1")))
	dec, err := f.r.NewSession("shop", perm.User("5")).AuthorizeAPI(ctx, "GET", "/orders/a/b")
	require.NoError(t, err)
	require.True(t, dec.Allowed())
	ok, err = dec.CheckSingleInData(ctx, "s1")
	require.NoError(t, err)
	require.True(t, ok)
	ds, err := dec.DataScopes(ctx)
	require.NoError(t, err)
	require.Len(t, ds, 1)
}

func TestColonRoutes(t *testing.T) {
	f := newFixture(t, nil)
	f.permission(t, "p", "")
	f.permission(t, "export", "")
	f.permission(t, "any", "")
	f.permission(t, "root", "")
	f.permission(t, "slash", "")
	f.resource(t, "p", perm.API, "GET /orders/:id", "")
	f.resource(t, "export", perm.API, "GET /orders/export", "")
	f.resource(t, "any", perm.API, "/any/:id", "")
	f.resource(t, "root", perm.API, "GET /", "")
	f.resource(t, "slash", perm.API, "GET /reports/", "")
	f.grant(t, perm.User("5"), "p", perm.Allow)
	f.grant(t, perm.User("5"), "any", perm.Allow)
	f.grant(t, perm.User("5"), "root", perm.Allow)
	f.grant(t, perm.User("5"), "slash", perm.Allow)

	ok, err := f.r.CheckAPI(ctx, "shop", "GET", "/orders/5", perm.User("5"))
	require.NoError(t, err)
	require.True(t, ok)

	ok, err = f.r.CheckAPI(ctx, "shop", "DELETE", "/any/9", perm.User("5"))
	require.NoError(t, err)
	require.True(t, ok)

	ok, err = f.r.CheckAPI(ctx, "shop", "GET", "/", perm.User("5"))
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = f.r.CheckAPI(ctx, "shop", "GET", "/reports/", perm.User("5"))
	require.NoError(t, err)
	require.True(t, ok)
	for _, unmatched := range []string{"/unregistered", "/reports", "/reports/123"} {
		dec, err := f.r.NewSession("shop", perm.User("5")).AuthorizeAPI(ctx, "GET", unmatched)
		require.NoError(t, err)
		require.False(t, dec.Matched(), "path %s should not match trailing-slash prefix", unmatched)
	}

	ok, err = f.r.CheckAPI(ctx, "shop", "GET", "/orders/export", perm.User("5"))
	require.NoError(t, err)
	require.False(t, ok)

	f.grant(t, perm.User("5"), "export", perm.Allow)
	ok, err = f.r.CheckAPI(ctx, "shop", "GET", "/orders/export", perm.User("5"))
	require.NoError(t, err)
	require.True(t, ok)

	for _, key := range []string{"GET /orders/:other", "GET /bad/{id}", "GET /orders/:id/{sub}", "GET /{$}", "GET /reports/{$}"} {
		err = f.a.CreateResource(ctx, "shop", perm.CreateResourceInput{PermissionCode: "p", ResourceType: perm.API, ResourceKey: key})
		require.ErrorIs(t, err, perm.ErrInvalid, "key=%q", key)
	}

	require.NoError(t, f.a.CreateApp(ctx, perm.CreateAppInput{AppCode: "mall", AppName: "商城B"}))
	require.NoError(t, f.a.CreatePermission(ctx, "mall", perm.CreatePermissionInput{PermissionCode: "view", PermissionName: "查看"}))
	require.NoError(t, f.a.CreateResource(ctx, "mall", perm.CreateResourceInput{PermissionCode: "view", ResourceType: perm.API, ResourceKey: "GET /goods/{id}"}))
	require.NoError(t, f.a.CreateResource(ctx, "mall", perm.CreateResourceInput{PermissionCode: "view", ResourceType: perm.API, ResourceKey: "GET /goods/"}))
	require.NoError(t, f.a.AddPermissionGrants(ctx, "mall", perm.User("5"), []perm.Grant{{PermissionCode: "view", Effect: perm.Allow}}))

	ok, err = f.r.CheckAPI(ctx, "mall", "GET", "/goods/100", perm.User("5"))
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = f.r.CheckAPI(ctx, "mall", "GET", "/goods/", perm.User("5"))
	require.NoError(t, err)
	require.True(t, ok)
	dec, err := f.r.NewSession("mall", perm.User("5")).AuthorizeAPI(ctx, "GET", "/goods/100/extra")
	require.NoError(t, err)
	require.False(t, dec.Matched())
	err = f.a.CreateResource(ctx, "mall", perm.CreateResourceInput{PermissionCode: "view", ResourceType: perm.API, ResourceKey: "GET /other/:id"})
	require.ErrorIs(t, err, perm.ErrInvalid)
}

func TestMenuDerivationAndPublicMenus(t *testing.T) {
	f := newFixture(t, newCache())
	f.permission(t, "orders", "")
	f.permission(t, "orders:view", "")
	f.permission(t, "orders:refund", "")

	err := f.a.CreateResource(ctx, "shop", perm.CreateResourceInput{
		PermissionCode: "orders:view",
		ResourceType:   perm.ResourceType("MENU"),
		ResourceKey:    "old",
	})
	require.ErrorIs(t, err, perm.ErrInvalid)

	f.menu(t, "pub_dir", "")
	homeMeta, err := perm.EncodeMenuMeta(perm.MenuMeta{Path: "/home"})
	require.NoError(t, err)
	require.NoError(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
		MenuCode:   "home",
		ParentCode: "pub_dir",
		MenuName:   "工作台",
		IsPublic:   true,
		SortOrder:  1,
		Meta:       homeMeta,
	}))
	f.menu(t, "disabled_pub_dir", "")
	require.NoError(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
		MenuCode:   "hidden_home",
		ParentCode: "disabled_pub_dir",
		MenuName:   "被父禁用公共页",
		IsPublic:   true,
	}))
	require.NoError(t, f.a.SetMenuStatus(ctx, "shop", "disabled_pub_dir", perm.Disabled))

	f.menu(t, "order_dir", "")
	require.NoError(t, f.a.MoveMenu(ctx, "shop", "order_dir", "", 2))
	f.menu(t, "order_list", "order_dir")
	detailMeta, err := perm.EncodeMenuMeta(perm.MenuMeta{Path: "/orders/:id", Hidden: true})
	require.NoError(t, err)
	require.NoError(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
		MenuCode:   "order_detail",
		ParentCode: "order_dir",
		MenuName:   "订单详情",
		SortOrder:  2,
		Meta:       detailMeta,
	}))

	require.NoError(t, f.a.SetMenuPermissions(ctx, "shop", "order_list", []string{"orders:view", "orders:refund"}))
	require.NoError(t, f.a.SetMenuPermissions(ctx, "shop", "order_detail", []string{"orders:view"}))

	tree, err := f.r.GetMenuTree(ctx, "shop", perm.User("guest"))
	require.NoError(t, err)
	require.Len(t, tree, 1)
	require.Equal(t, "pub_dir", tree[0].MenuCode)
	require.Len(t, tree[0].Children, 1)
	require.Equal(t, "home", tree[0].Children[0].MenuCode)
	require.True(t, tree[0].Children[0].IsPublic)

	f.grant(t, perm.User("refund_only"), "orders:refund", perm.Allow)
	tree, err = f.r.GetMenuTree(ctx, "shop", perm.User("refund_only"))
	require.NoError(t, err)
	require.Len(t, tree, 2)
	require.Equal(t, "order_dir", tree[1].MenuCode)
	require.Len(t, tree[1].Children, 1)
	require.Equal(t, "order_list", tree[1].Children[0].MenuCode)

	f.grant(t, perm.User("5"), "orders:view", perm.Allow)
	tree, err = f.r.GetMenuTree(ctx, "shop", perm.User("5"))
	require.NoError(t, err)
	require.Len(t, tree, 2)
	require.Len(t, tree[1].Children, 2)
	require.Equal(t, "order_list", tree[1].Children[0].MenuCode)
	require.Equal(t, "order_detail", tree[1].Children[1].MenuCode)
	gotDetailMeta, err := perm.DecodeMenuMeta[perm.MenuMeta](tree[1].Children[1].Meta)
	require.NoError(t, err)
	require.Equal(t, "/orders/:id", gotDetailMeta.Path)
	require.True(t, gotDetailMeta.Hidden)

	f.proxy.resetCounts()
	tree, err = f.r.GetMenuTree(ctx, "shop", perm.User("5"))
	require.NoError(t, err)
	require.Len(t, tree, 2)
	require.Zero(t, f.proxy.totalReads.Load())

	require.NoError(t, f.a.SetMenuStatus(ctx, "shop", "order_dir", perm.Disabled))
	tree, err = f.r.GetMenuTree(ctx, "shop", perm.User("5"))
	require.NoError(t, err)
	require.Len(t, tree, 1)
	require.Equal(t, "pub_dir", tree[0].MenuCode)
	ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("5"))
	require.NoError(t, err)
	require.True(t, ok)

	require.NoError(t, f.a.SetMenuStatus(ctx, "shop", "home", perm.Disabled))
	tree, err = f.r.GetMenuTree(ctx, "shop", perm.User("guest"))
	require.NoError(t, err)
	require.Empty(t, tree)

	require.NoError(t, f.a.SetMenuStatus(ctx, "shop", "home", perm.Enabled))
	require.NoError(t, f.a.SetAppStatus(ctx, "shop", perm.Disabled))
	tree, err = f.r.GetMenuTree(ctx, "shop", perm.User("guest"))
	require.NoError(t, err)
	require.Empty(t, tree)
}

func TestDisabledApplication(t *testing.T) {
	f := newFixture(t, newCache())
	f.permission(t, "p", "")
	f.grant(t, perm.User("5"), "p", perm.Allow)
	require.NoError(t, f.a.SetAppStatus(ctx, "shop", perm.Disabled))

	sess := f.r.NewSession("shop", perm.User("5"))
	ok, err := sess.CheckAPI(ctx, "GET", "/any")
	require.NoError(t, err)
	require.False(t, ok)

	ds, err := sess.GlobalData("missing").Scope(ctx)
	require.NoError(t, err)
	require.Empty(t, ds.IDs)

	fields, err := sess.Permission("p").FieldAccess(ctx)
	require.NoError(t, err)
	require.Empty(t, fields)

	require.NoError(t, f.a.SetAppStatus(ctx, "shop", perm.Enabled))
	ok, err = f.r.CheckPermission(ctx, "shop", "p", perm.User("5"))
	require.NoError(t, err)
	require.True(t, ok)
}

func TestMenuOrderAndListMenuPermissions(t *testing.T) {
	f := newFixture(t, newCache())
	user := perm.User("5")
	for _, code := range []string{"b", "a"} {
		f.permission(t, code, "")
		f.menu(t, code, "")
		require.NoError(t, f.a.SetMenuPermissions(ctx, "shop", code, []string{code}))
		f.grant(t, user, code, perm.Allow)
	}
	require.NoError(t, f.a.SetMenuPermissions(ctx, "shop", "a", []string{"b", "a"}))
	require.NoError(t, f.a.MoveMenu(ctx, "shop", "a", "", 20))

	tree, err := f.r.GetMenuTree(ctx, "shop", user)
	require.NoError(t, err)
	require.Len(t, tree, 2)
	require.Equal(t, "b", tree[0].MenuCode)
	require.Zero(t, tree[0].SortOrder)
	require.Equal(t, "a", tree[1].MenuCode)
	require.Equal(t, 20, tree[1].SortOrder)

	_, err = f.a.ListMenuPermissions(ctx, "")
	require.ErrorIs(t, err, perm.ErrInvalid)

	links, err := f.a.ListMenuPermissions(ctx, "shop")
	require.NoError(t, err)
	require.Equal(t, []perm.MenuPermission{
		{MenuCode: "a", PermissionCode: "a"},
		{MenuCode: "a", PermissionCode: "b"},
		{MenuCode: "b", PermissionCode: "b"},
	}, links)
}

func TestDeletionAndUIDs(t *testing.T) {
	f := newFixture(t, newCache())
	f.permission(t, "root", "")
	f.permission(t, "leaf", "")
	f.role(t, "r")
	f.grant(t, perm.Role("r"), "leaf", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "5", []string{"r"}))
	require.ErrorIs(t, f.a.DeleteRole(ctx, "shop", "r", perm.DeleteOptions{}), perm.ErrProtected)

	beforePerms := f.permUIDs(t, "shop")
	require.NoError(t, f.a.DeletePermission(ctx, "shop", "leaf"))

	grants, err := f.a.GetPermissionGrants(ctx, "shop", perm.Role("r"), true)
	require.NoError(t, err)
	require.Empty(t, grants)

	f.permission(t, "new", "")
	afterPerms := f.permUIDs(t, "shop")
	require.Len(t, afterPerms, 2)
	require.Greater(t, afterPerms["new"], beforePerms["leaf"])

	require.NoError(t, f.a.DeleteRole(ctx, "shop", "r", perm.DeleteOptions{Force: true}))
	f.role(t, "r")
	ok, err := f.r.CheckPermission(ctx, "shop", "new", perm.User("5"))
	require.NoError(t, err)
	require.False(t, ok)
}

func TestCacheAndRecovery(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache)
	f.permission(t, "p", "")
	f.grant(t, perm.User("5"), "p", perm.Allow)

	ok, err := f.r.CheckPermission(ctx, "shop", "p", perm.User("5"))
	require.NoError(t, err)
	require.True(t, ok)

	f.proxy.resetCounts()
	for range 10 {
		ok, err = f.r.CheckPermission(ctx, "shop", "p", perm.User("5"))
		require.NoError(t, err)
		require.True(t, ok)
	}
	require.Zero(t, f.proxy.totalReads.Load())

	cache.mu.Lock()
	cache.failDel = true
	cache.mu.Unlock()
	err = f.a.SetPermissionGrants(ctx, "shop", perm.User("5"), nil)
	var syncError *perm.CacheSyncError
	require.ErrorAs(t, err, &syncError)
	require.ErrorIs(t, err, perm.ErrCacheUnavailable)
	require.Contains(t, syncError.Error(), "pending_keys=1")

	grants, err := f.a.GetPermissionGrants(ctx, "shop", perm.User("5"), true)
	require.NoError(t, err)
	require.Empty(t, grants)

	cache.mu.Lock()
	cache.failDel = false
	cache.mu.Unlock()
	require.NoError(t, f.c.RecoverCacheSync(ctx, syncError))

	ok, err = f.r.CheckPermission(ctx, "shop", "p", perm.User("5"))
	require.NoError(t, err)
	require.False(t, ok)
}

func TestColdPermissionReadRefreshesRevision(t *testing.T) {
	for _, cached := range []bool{false, true} {
		t.Run(fmt.Sprint("cached=", cached), func(t *testing.T) {
			var cache perm.Cache
			if cached {
				cache = newCache()
			}
			f := newFixture(t, cache)
			f.permission(t, "view", "")
			role := perm.Role("viewer")
			f.role(t, "viewer")
			f.grant(t, role, "view", perm.Allow)

			changed := false
			f.proxy.onListPermissionsRun = func() {
				if !changed {
					changed = true
					require.NoError(t, f.a.SetAppStatus(ctx, "shop", perm.Disabled))
				}
			}
			allowed, err := f.r.CheckPermission(ctx, "shop", "view", role)
			require.NoError(t, err)
			require.True(t, changed)
			require.False(t, allowed)
		})
	}
}

func TestGlobalDataScopeReadsOnlyRelevantGrants(t *testing.T) {
	f := newFixture(t, nil)
	f.role(t, "viewer")
	role, user := perm.Role("viewer"), perm.User("5")
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", user.Key(), []string{role.Key()}))
	f.rule(t, "stores", perm.In)
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", role, "stores", perm.DataScopeIDs("a")))

	f.proxy.resetCounts()
	scope, err := f.r.NewSession("shop", user).GlobalData("stores").Scope(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{"a"}, scope.IDs)

	require.Zero(t, f.proxy.grantUIDsReads.Load())
	require.EqualValues(t, 1, f.proxy.appRuntimeReads.Load())
}

func TestGlobalScopeSeesDisabledRuleAfterRevisionChange(t *testing.T) {
	f := newFixture(t, newCache())
	f.permission(t, "view", "")
	f.rule(t, "stores", perm.In)
	user := perm.User("5")
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", user, "stores", perm.DataScopeIDs("a")))

	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "view", []string{"stores"}))
	scope, err := f.r.NewSession("shop", user).GlobalData("stores").Scope(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{"a"}, scope.IDs)

	// 直查路径不回查版本校验：并发禁用规则期间本次请求沿用开始时刻快照，
	// 禁用提交发布新版本后，下一次请求立即感知并返回 ErrNotFound。
	changed := false
	f.proxy.onListSubjectsDataGrant = func() {
		if !changed {
			changed = true
			require.NoError(t, f.a.SetDataRuleStatus(ctx, "shop", "stores", perm.Disabled))
		}
	}
	scope, err = f.r.NewSession("shop", user).GlobalData("stores").Scope(ctx)
	require.True(t, changed)
	require.NoError(t, err)
	require.Equal(t, []string{"a"}, scope.IDs)

	scope, err = f.r.NewSession("shop", user).GlobalData("stores").Scope(ctx)
	require.ErrorIs(t, err, perm.ErrNotFound)
	require.Empty(t, scope.IDs)
}

func TestConcurrentUIDAllocation(t *testing.T) {
	f := newFixture(t, nil)
	errs := make(chan error, 12)
	for i := range 12 {
		go func() {
			errs <- f.a.CreatePermission(ctx, "shop", perm.CreatePermissionInput{
				PermissionCode: fmt.Sprint("p", i),
				PermissionName: "p",
			})
		}()
	}
	for range 12 {
		require.NoError(t, <-errs)
	}
	uids := f.permUIDs(t, "shop")
	require.Len(t, uids, 12)
	seen := make(map[uint64]bool, 12)
	for _, uid := range uids {
		require.False(t, seen[uid])
		seen[uid] = true
	}
	rt := f.appRuntime(t, "shop")
	require.EqualValues(t, 12, rt.PermUIDSeq)
}

func TestAppIsolationAndRollback(t *testing.T) {
	f := newFixture(t, newCache())
	f.permission(t, "p", "")
	f.grant(t, perm.User("5"), "p", perm.Allow)
	require.NoError(t, f.a.CreateApp(ctx, perm.CreateAppInput{AppCode: "other", AppName: "other"}))
	require.NoError(t, f.a.CreatePermission(ctx, "other", perm.CreatePermissionInput{PermissionCode: "p", PermissionName: "p"}))

	ok, err := f.r.CheckPermission(ctx, "other", "p", perm.User("5"))
	require.NoError(t, err)
	require.False(t, ok)

	before := f.appRuntime(t, "shop")
	err = f.a.CreatePermissions(ctx, "shop", []perm.CreatePermissionInput{
		{PermissionCode: "q", PermissionName: "q"},
		{PermissionCode: "bad", PermissionName: "bad", GroupCode: "missing"},
	})
	require.ErrorIs(t, err, perm.ErrNotFound)

	after := f.appRuntime(t, "shop")
	require.Equal(t, before.PermUIDSeq, after.PermUIDSeq)
	require.Equal(t, before.Revision, after.Revision)

	ps, err := f.a.ListPermissions(ctx, "shop", true)
	require.NoError(t, err)
	require.Len(t, ps, 1)
}

func TestNonRuntimeMetadataEditsDoNotBumpRevision(t *testing.T) {
	f := newFixture(t, newCache())
	f.permission(t, "orders:view", "")
	f.role(t, "manager")
	f.grant(t, perm.Role("manager"), "orders:view", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"manager"}))

	ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)

	revBefore := f.appRevision(t, "shop")

	require.NoError(t, f.a.CreatePermissionGroup(ctx, "shop", perm.CreatePermissionGroupInput{GroupCode: "grp_order", GroupName: "订单分组", SortOrder: 1}))
	require.NoError(t, f.a.UpdatePermissionGroup(ctx, "shop", perm.UpdatePermissionGroupInput{GroupCode: "grp_order", GroupName: "订单分组2", SortOrder: 2}))
	require.NoError(t, f.a.UpdateApp(ctx, "shop", perm.UpdateAppInput{AppName: "新商城名", Status: perm.Enabled}))
	require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "disabled_role", RoleName: "禁用", Status: perm.Disabled}))
	require.NoError(t, f.a.UpdateRole(ctx, "shop", perm.UpdateRoleInput{RoleCode: "manager", RoleName: "高级店长", Description: "desc", Status: perm.Enabled}))
	require.NoError(t, f.a.UpdatePermission(ctx, "shop", perm.UpdatePermissionInput{
		PermissionCode: "orders:view",
		PermissionName: "查看订单新名",
		Description:    "new desc",
		GroupCode:      "grp_order",
		DependsOn:      []string{"orders:base"},
		SortOrder:      10,
		Status:         perm.Enabled,
	}))
	require.NoError(t, f.a.DeletePermissionGroup(ctx, "shop", "grp_order"))

	revAfter := f.appRevision(t, "shop")
	require.Equal(t, revBefore, revAfter)

	f.proxy.resetCounts()
	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)
	require.Zero(t, f.proxy.totalReads.Load())

	require.NoError(t, f.a.UpdatePermission(ctx, "shop", perm.UpdatePermissionInput{
		PermissionCode: "orders:view",
		PermissionName: "查看订单新名",
		Status:         perm.Disabled,
	}))
	revStatusChanged := f.appRevision(t, "shop")
	require.Equal(t, revBefore+1, revStatusChanged)
}

func TestSubjectMutationDoesNotInvalidateMetaOrOtherUsers(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache)
	f.permission(t, "orders:view", "")
	f.role(t, "r1")
	f.role(t, "r2")
	f.grant(t, perm.Role("r1"), "orders:view", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"r1"}))
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u2", []string{"r1"}))

	ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u2"))
	require.NoError(t, err)
	require.True(t, ok)

	revBefore := f.appRevision(t, "shop")

	require.NoError(t, f.a.AddUserRoles(ctx, "shop", "u1", []string{"r2"}))
	require.NoError(t, f.a.AddPermissionGrants(ctx, "shop", perm.User("u1"), []perm.Grant{{PermissionCode: "orders:view", Effect: perm.Deny}}))

	revAfter := f.appRevision(t, "shop")
	require.Equal(t, revBefore, revAfter)

	f.proxy.resetCounts()
	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u2"))
	require.NoError(t, err)
	require.True(t, ok)
	require.Zero(t, f.proxy.totalReads.Load())

	f.proxy.resetCounts()
	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.False(t, ok)
	require.EqualValues(t, 1, f.proxy.userRolesReads.Load())
	require.EqualValues(t, 1, f.proxy.grantUIDsReads.Load())
	require.Zero(t, f.proxy.appRuntimeReads.Load())
	require.Zero(t, f.proxy.enabledRolesReads.Load())
	require.Zero(t, f.proxy.permRuntimeReads.Load())
}

func TestLocalCacheLazySplitting(t *testing.T) {
	f := newFixture(t, newCache())
	f.permission(t, "orders:view", "")
	f.resource(t, "orders:view", perm.API, "GET /orders", "")
	f.menu(t, "m1", "")
	f.rule(t, "r1", perm.In)
	f.grant(t, perm.User("5"), "orders:view", perm.Allow)

	f.proxy.resetCounts()
	ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("5"))
	require.NoError(t, err)
	require.True(t, ok)

	require.Zero(t, f.proxy.resourceReads.Load())
	require.Zero(t, f.proxy.menuReads.Load())
	require.Zero(t, f.proxy.dataRuleReads.Load())

	_, err = f.r.GetMenuTree(ctx, "shop", perm.User("5"))
	require.NoError(t, err)
	require.EqualValues(t, 1, f.proxy.menuReads.Load())
	require.Zero(t, f.proxy.resourceReads.Load())
	require.Zero(t, f.proxy.dataRuleReads.Load())

	ok, err = f.r.CheckAPI(ctx, "shop", "GET", "/orders", perm.User("5"))
	require.NoError(t, err)
	require.True(t, ok)
	require.EqualValues(t, 1, f.proxy.resourceReads.Load())
	require.Zero(t, f.proxy.dataRuleReads.Load())
}

func TestNoRedisModeUsesLocalCache(t *testing.T) {
	f := newFixture(t, nil)
	f.permission(t, "orders:view", "")
	f.resource(t, "orders:view", perm.API, "GET /orders/{id}", "")
	f.role(t, "manager")
	f.grant(t, perm.Role("manager"), "orders:view", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "5", []string{"manager"}))

	ok, err := f.r.CheckAPI(ctx, "shop", "GET", "/orders/100", perm.User("5"))
	require.NoError(t, err)
	require.True(t, ok)

	f.proxy.resetCounts()
	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("5"))
	require.NoError(t, err)
	require.True(t, ok)
	require.EqualValues(t, 1, f.proxy.appRevisionReads.Load())
	require.EqualValues(t, 1, f.proxy.userRolesReads.Load())
	require.EqualValues(t, 1, f.proxy.grantUIDsReads.Load())
	require.Zero(t, f.proxy.appRuntimeReads.Load())
	require.Zero(t, f.proxy.enabledRolesReads.Load())
	require.Zero(t, f.proxy.permRuntimeReads.Load())
	require.Zero(t, f.proxy.resourceReads.Load())
	require.Zero(t, f.proxy.menuReads.Load())
	require.Zero(t, f.proxy.dataRuleReads.Load())

	sess := f.r.NewSession("shop", perm.User("5"))
	ok, err = sess.CheckAPI(ctx, "GET", "/orders/100")
	require.NoError(t, err)
	require.True(t, ok)
	f.proxy.resetCounts()
	ok, err = sess.CheckPermission(ctx, "orders:view")
	require.NoError(t, err)
	require.True(t, ok)
	require.Zero(t, f.proxy.totalReads.Load())
}

type lagVersionCache struct {
	*memoryCache
	appCode string
	lagRev  uint64
	lagging atomic.Bool
}

func (l *lagVersionCache) Get(callCtx context.Context, key string) ([]byte, bool, error) {
	if l.lagging.Load() && key == testVerKey(l.appCode) {
		return []byte(strconv.FormatUint(l.lagRev, 10)), true, nil
	}
	return l.memoryCache.Get(callCtx, key)
}

func (l *lagVersionCache) MGet(callCtx context.Context, keys []string) ([][]byte, []bool, error) {
	values, hits, err := l.memoryCache.MGet(callCtx, keys)
	if err != nil || !l.lagging.Load() {
		return values, hits, err
	}
	verKey := testVerKey(l.appCode)
	for i, key := range keys {
		if key == verKey {
			values[i] = []byte(strconv.FormatUint(l.lagRev, 10))
			hits[i] = true
		}
	}
	return values, hits, nil
}

func TestGrantLoadImmuneToLaggingL1Revision(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache)
	f.permission(t, "old_perm", "")
	f.role(t, "r1")
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"r1"}))

	// 副本客户端看到的 ver:shop 暂时滞后于旧版本号，先预热旧版 L1。
	lagCache := &lagVersionCache{
		memoryCache: cache,
		appCode:     "shop",
		lagRev:      f.appRevision(t, "shop"),
	}
	lagCache.lagging.Store(true)
	cLag, err := perm.New(perm.Options{
		DB:      f.proxy.proxyDB,
		Dialect: perm.SQLite,
		Cache:   lagCache,
	})
	require.NoError(t, err)
	defer cLag.Close()

	ok, err := cLag.Runtime().CheckPermission(ctx, "shop", "old_perm", perm.User("u1"))
	require.NoError(t, err)
	require.False(t, ok)

	// 主管理员新增权限并授给 r1（此时 cLag 的 L1 kindCore 停留在旧版，尚未包含 new_perm）。
	f.permission(t, "new_perm", "")
	f.grant(t, perm.Role("r1"), "new_perm", perm.Allow)

	// 删除 r1 在 Redis 的缓存，强迫通过 cLag 的滞后副本冷路径查询 auth_grant 覆盖索引回源并回填共享 Redis。
	require.NoError(t, cache.Del(ctx, testGRKey("shop", perm.Role("r1"))))

	// 用滞后 L1 检查：即使 L1 停留在旧版（所以这里返回 false），回源 gr: 直接读取 auth_grant 冗余存储的 perm_uid，仍已把 new_perm 的 perm_uid 写入共享 Redis。
	ok, err = cLag.Runtime().CheckPermission(ctx, "shop", "new_perm", perm.User("u1"))
	require.NoError(t, err)
	require.False(t, ok)

	// 主客户端拿到最新版本，直接命中刚才写入 Redis 的 gr: 缓存即可立即放行，绝不被旧 L1 毒化！
	f.proxy.resetCounts()
	ok, err = f.r.CheckPermission(ctx, "shop", "new_perm", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)
	require.Zero(t, f.proxy.grantUIDsReads.Load())
}

func TestDeleteRoleForceCleansBoundUserCachesAndPreventsRevival(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache)
	f.permission(t, "secret", "")
	f.role(t, "temp_admin")
	f.grant(t, perm.Role("temp_admin"), "secret", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"temp_admin"}))
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u2", []string{"temp_admin"}))

	for _, u := range []string{"u1", "u2"} {
		ok, err := f.r.CheckPermission(ctx, "shop", "secret", perm.User(u))
		require.NoError(t, err)
		require.True(t, ok)
	}

	require.NoError(t, f.a.DeleteRole(ctx, "shop", "temp_admin", perm.DeleteOptions{Force: true}))
	f.role(t, "temp_admin")

	for _, u := range []string{"u1", "u2"} {
		ok, err := f.r.CheckPermission(ctx, "shop", "secret", perm.User(u))
		require.NoError(t, err)
		require.False(t, ok)
	}
	ok, err := f.r.CheckPermission(ctx, "shop", "secret", perm.Role("temp_admin"))
	require.NoError(t, err)
	require.False(t, ok)
}

type memoryCache struct {
	mu          sync.Mutex
	values      map[string][]byte
	failPublish bool
	failDel     bool
	getCalls    atomic.Int64
	delCalls    atomic.Int64
	mgetCalls   atomic.Int64
	casDelCalls atomic.Int64
	beforeSet   func(string)
	beforeCAS   func(string)
}

var (
	_ perm.Cache       = (*memoryCache)(nil)
	_ perm.AtomicCache = (*memoryCache)(nil)
)

func (m *memoryCache) deletePrefix(prefix string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.values {
		if strings.HasPrefix(k, prefix) {
			delete(m.values, k)
		}
	}
}

func newCache() *memoryCache {
	return &memoryCache{values: make(map[string][]byte)}
}

func (m *memoryCache) Get(_ context.Context, key string) ([]byte, bool, error) {
	m.getCalls.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	val, ok := m.values[key]
	return append([]byte(nil), val...), ok, nil
}

func (m *memoryCache) MGet(_ context.Context, keys []string) ([][]byte, []bool, error) {
	m.mgetCalls.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	values := make([][]byte, len(keys))
	hits := make([]bool, len(keys))
	for i, key := range keys {
		if val, ok := m.values[key]; ok {
			values[i] = append([]byte(nil), val...)
			hits[i] = true
		}
	}
	return values, hits, nil
}

func (m *memoryCache) Set(_ context.Context, key string, val []byte, _ time.Duration) error {
	if m.beforeSet != nil {
		m.beforeSet(key)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.values[key] = append([]byte(nil), val...)
	return nil
}

func (m *memoryCache) MSet(_ context.Context, items map[string][]byte, _ time.Duration) error {
	for key, val := range items {
		if m.beforeSet != nil {
			m.beforeSet(key)
		}
		m.mu.Lock()
		m.values[key] = append([]byte(nil), val...)
		m.mu.Unlock()
	}
	return nil
}

func (m *memoryCache) MSetNX(_ context.Context, keys []string, val []byte, _ time.Duration) ([]bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	acquired := make([]bool, len(keys))
	for i, key := range keys {
		if _, exists := m.values[key]; !exists {
			m.values[key] = append([]byte(nil), val...)
			acquired[i] = true
		}
	}
	return acquired, nil
}

func (m *memoryCache) MCompareAndSet(_ context.Context, items map[string][]byte, expected []byte, _ time.Duration) error {
	for key, val := range items {
		if m.beforeCAS != nil {
			m.beforeCAS(key)
		}
		m.mu.Lock()
		if cur, ok := m.values[key]; ok && bytes.Equal(cur, expected) {
			m.values[key] = append([]byte(nil), val...)
		}
		m.mu.Unlock()
	}
	return nil
}

func (m *memoryCache) MCompareAndDel(_ context.Context, keys []string, expected []byte) error {
	m.casDelCalls.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, key := range keys {
		if cur, ok := m.values[key]; ok && bytes.Equal(cur, expected) {
			delete(m.values, key)
		}
	}
	return nil
}

func (m *memoryCache) Del(_ context.Context, keys ...string) error {
	m.delCalls.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failDel {
		return errors.New("redis del unavailable")
	}
	for _, key := range keys {
		delete(m.values, key)
	}
	return nil
}

func (m *memoryCache) Publish(_ context.Context, key string, rev uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failPublish {
		return errors.New("redis unavailable")
	}
	old, _ := strconv.ParseUint(string(m.values[key]), 10, 64)
	if rev >= old {
		m.values[key] = []byte(strconv.FormatUint(rev, 10))
	}
	return nil
}

func testVerKey(appCode string) string {
	return "ver:" + appCode
}

func testURKey(appCode, userID string) string {
	return "ur:" + appCode + ":" + userID
}

func testRoleKey(appCode, roleCode string) string {
	return "role:" + appCode + ":" + roleCode
}

func testGRKey(appCode string, sub perm.Subject) string {
	return "gr:" + appCode + ":" + sub.String()
}

type fixture struct {
	c     *perm.Client
	a     *perm.Admin
	r     *perm.Runtime
	proxy *sqlProxy
}

func newFixture(t testing.TB, cache perm.Cache) *fixture {
	t.Helper()
	proxy := newSQLProxy(t)
	proxy.proxyDB.SetMaxOpenConns(4)
	proxy.rawDB.SetMaxOpenConns(4)
	require.NoError(t, perm.Migrate(ctx, proxy.rawDB, perm.SQLite))
	c, err := perm.New(perm.Options{
		DB:      proxy.proxyDB,
		Dialect: perm.SQLite,
		Cache:   cache,
	})
	require.NoError(t, err)
	t.Cleanup(c.Close)

	f := &fixture{c: c, a: c.Admin(), r: c.Runtime(), proxy: proxy}
	require.NoError(t, f.a.CreateApp(ctx, perm.CreateAppInput{AppCode: "shop", AppName: "商城"}))
	f.proxy.resetCounts()
	return f
}

func (f *fixture) appRevision(t testing.TB, appCode string) uint64 {
	t.Helper()
	var rev uint64
	require.NoError(t, f.proxy.rawDB.QueryRowContext(ctx, "SELECT revision FROM auth_app WHERE app_code = ?", appCode).Scan(&rev))
	return rev
}

type testAppRuntime struct {
	Status     perm.Status
	PermUIDSeq uint64
	Revision   uint64
}

func (f *fixture) appRuntime(t testing.TB, appCode string) testAppRuntime {
	t.Helper()
	var rt testAppRuntime
	require.NoError(t, f.proxy.rawDB.QueryRowContext(ctx, "SELECT status, perm_uid_seq, revision FROM auth_app WHERE app_code = ?", appCode).Scan(&rt.Status, &rt.PermUIDSeq, &rt.Revision))
	return rt
}

func (f *fixture) permUIDs(t testing.TB, appCode string) map[string]uint64 {
	t.Helper()
	rows, err := f.proxy.rawDB.QueryContext(ctx, "SELECT permission_code, perm_uid FROM auth_permission WHERE app_code = ?", appCode)
	require.NoError(t, err)
	defer rows.Close()
	out := make(map[string]uint64)
	for rows.Next() {
		var code string
		var uid uint64
		require.NoError(t, rows.Scan(&code, &uid))
		out[code] = uid
	}
	require.NoError(t, rows.Err())
	return out
}

func (f *fixture) permission(t testing.TB, code, groupCode string) {
	t.Helper()
	require.NoError(t, f.a.CreatePermission(ctx, "shop", perm.CreatePermissionInput{
		PermissionCode: code,
		PermissionName: code,
		GroupCode:      groupCode,
	}))
}

func (f *fixture) role(t testing.TB, code string) {
	t.Helper()
	require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{
		RoleCode: code,
		RoleName: code,
	}))
}

func (f *fixture) grant(t testing.TB, sub perm.Subject, code string, effect perm.Effect) {
	t.Helper()
	require.NoError(t, f.a.AddPermissionGrants(ctx, "shop", sub, []perm.Grant{{PermissionCode: code, Effect: effect}}))
}

func (f *fixture) rule(t testing.TB, code string, typ perm.ExpressionType) {
	t.Helper()
	require.NoError(t, f.a.CreateDataRule(ctx, "shop", perm.CreateDataRuleInput{
		RuleCode:       code,
		RuleName:       code,
		ScopeType:      "STORE",
		ExpressionType: typ,
		Expression:     "business expression",
	}))
}

func (f *fixture) resource(t testing.TB, code string, typ perm.ResourceType, key, meta string) {
	t.Helper()
	require.NoError(t, f.a.CreateResource(ctx, "shop", perm.CreateResourceInput{
		PermissionCode: code,
		ResourceType:   typ,
		ResourceKey:    key,
		MetaInfo:       []byte(meta),
	}))
}

func (f *fixture) menu(t testing.TB, code, parent string) {
	t.Helper()
	require.NoError(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
		MenuCode:   code,
		ParentCode: parent,
		MenuName:   code,
	}))
}
