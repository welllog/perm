package perm_test

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/welllog/perm"
)

func TestAppClientConvenienceView(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache)

	app := f.c.App("orders_app")
	require.Equal(t, "orders_app", app.AppCode())
	require.Equal(t, "orders_app", app.Admin().AppCode())
	require.Equal(t, "orders_app", app.Runtime().AppCode())

	require.NoError(t, f.c.Admin().CreateApp(ctx, perm.CreateAppInput{AppCode: "orders_app", AppName: "订单服务"}))
	a := app.Admin()
	r := app.Runtime()

	require.NoError(t, a.CreatePermission(ctx, perm.CreatePermissionInput{
		PermissionCode: "orders:view",
		PermissionName: "查看订单",
		GroupCode:      "",
		SortOrder:      7,
		Description:    "订单只读",
	}))
	p, err := a.GetPermission(ctx, "orders:view")
	require.NoError(t, err)
	require.Equal(t, "orders_app", p.AppCode)
	require.Equal(t, 7, p.SortOrder)
	require.Equal(t, "订单只读", p.Description)

	require.NoError(t, a.CreateRole(ctx, perm.CreateRoleInput{RoleCode: "auditor", RoleName: "审计"}))
	require.NoError(t, a.CreateResource(ctx, perm.CreateResourceInput{
		PermissionCode: "orders:view",
		ResourceType:   perm.API,
		ResourceKey:    "GET /api/orders/{id}",
	}))
	require.NoError(t, a.CreateResource(ctx, perm.CreateResourceInput{
		PermissionCode: "orders:view",
		ResourceType:   perm.Field,
		ResourceKey:    "amount",
	}))
	require.NoError(t, a.CreateDataRule(ctx, perm.CreateDataRuleInput{
		RuleCode:       "stores",
		RuleName:       "门店",
		ScopeType:      "STORE",
		ExpressionType: perm.In,
	}))
	require.NoError(t, a.SetPermissionDataRules(ctx, "orders:view", []string{"stores"}))
	require.NoError(t, a.AddPermissionGrants(ctx, perm.Role("auditor"), []perm.Grant{{PermissionCode: "orders:view", Effect: perm.Allow}}))
	require.NoError(t, a.SetDataScopes(ctx, perm.Role("auditor"), "stores", perm.DataScopeIDs("s1")))
	require.NoError(t, a.SetFieldGrants(ctx, perm.Role("auditor"), "orders:view", perm.FieldAccess{"amount": perm.Read}))
	require.NoError(t, a.AddRoleUsers(ctx, "auditor", []string{"u1"}))

	sess := r.NewSession(perm.User("u1"))
	dec, err := sess.AuthorizeAPI(ctx, "GET", "/api/orders/42")
	require.NoError(t, err)
	require.True(t, dec.Allowed())
	require.Equal(t, []string{"orders:view"}, dec.Permissions())

	ok, err := dec.CheckSingleInData(ctx, "s1")
	require.NoError(t, err)
	require.True(t, ok)

	fields, err := dec.FieldAccess(ctx)
	require.NoError(t, err)
	require.Equal(t, perm.FieldAccess{"amount": perm.Read}, fields)

	require.NoError(t, app.InvalidateUserRolesCache(ctx, "u1"))
	require.NoError(t, app.InvalidateSubjectGrantsCache(ctx, perm.Role("auditor")))
	require.NoError(t, app.SyncCache(ctx))

	gotApp, err := a.Get(ctx)
	require.NoError(t, err)
	require.Equal(t, "订单服务", gotApp.AppName)
}

func TestSessionReuseContextPropagationAndConcurrency(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache)
	f.permission(t, "orders:view", "")
	f.resource(t, "orders:view", perm.API, "GET /orders/{id}", "")
	f.resource(t, "orders:view", perm.Field, "phone", "")
	f.rule(t, "stores", perm.In)
	f.rule(t, "global_orgs", perm.In)
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "orders:view", []string{"stores"}))

	f.role(t, "mgr")
	f.grant(t, perm.Role("mgr"), "orders:view", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"mgr"}))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("mgr"), "stores", perm.DataScopeIDs("s1", "s2")))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("mgr"), "global_orgs", perm.DataScopeIDs("org1")))
	require.NoError(t, f.a.SetFieldGrants(ctx, "shop", perm.Role("mgr"), "orders:view", perm.FieldAccess{"phone": perm.Read}))

	_, ok := perm.SessionFromContext(nil)
	require.False(t, ok)
	_, ok = perm.SessionFromContext(ctx)
	require.False(t, ok)

	sess := f.r.NewSession("shop", perm.User("u1"))
	reqCtx := perm.WithSession(ctx, sess)
	gotSess, ok := perm.SessionFromContext(reqCtx)
	require.True(t, ok)
	require.Equal(t, sess, gotSess)

	f.proxy.resetCounts()
	cache.mgetCalls.Store(0)

	dec, err := gotSess.AuthorizeAPI(reqCtx, "GET", "/orders/100")
	require.NoError(t, err)
	require.True(t, dec.Allowed())

	ds, err := dec.DataScopes(reqCtx)
	require.NoError(t, err)
	require.Len(t, ds, 1)
	require.Equal(t, []string{"s1", "s2"}, ds[0].IDs)

	fields, err := dec.FieldAccess(reqCtx)
	require.NoError(t, err)
	require.Equal(t, perm.FieldAccess{"phone": perm.Read}, fields)

	ok, err = gotSess.Permission("orders:view").CheckData(reqCtx, "stores", "s2")
	require.NoError(t, err)
	require.True(t, ok)

	ok, err = gotSess.Permission("orders:view").CheckSingleInData(reqCtx, "s1")
	require.NoError(t, err)
	require.True(t, ok)

	ok, err = gotSess.GlobalData("global_orgs").Check(reqCtx, "org1")
	require.NoError(t, err)
	require.True(t, ok)

	require.EqualValues(t, 1, f.proxy.userRolesReads.Load())
	require.EqualValues(t, 1, f.proxy.grantUIDsReads.Load())
	require.LessOrEqual(t, cache.mgetCalls.Load(), int64(2))

	sess2 := f.r.NewSession("shop", perm.User("u1"))
	require.NoError(t, cache.Del(ctx, testURKey("shop", "u1"), testGRKey("shop", perm.Role("mgr"))))
	f.proxy.resetCounts()
	ok, err = sess2.GlobalData("global_orgs").Check(ctx, "org1")
	require.NoError(t, err)
	require.True(t, ok)
	require.EqualValues(t, 1, f.proxy.userRolesReads.Load())
	require.Zero(t, f.proxy.grantUIDsReads.Load())

	ok, err = sess2.CheckPermission(ctx, "orders:view")
	require.NoError(t, err)
	require.True(t, ok)
	require.EqualValues(t, 1, f.proxy.userRolesReads.Load())
	require.EqualValues(t, 1, f.proxy.grantUIDsReads.Load())

	shared := f.r.NewSession("shop", perm.User("u1"))
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d, callErr := shared.AuthorizeAPI(ctx, "GET", "/orders/100")
			require.NoError(t, callErr)
			require.True(t, d.Allowed())
			_, callErr = d.DataScopes(ctx)
			require.NoError(t, callErr)
			_, callErr = d.FieldAccess(ctx)
			require.NoError(t, callErr)
			_, callErr = shared.GlobalData("global_orgs").Check(ctx, "org1")
			require.NoError(t, callErr)
		}()
	}
	wg.Wait()
}

func TestAPIDecisionMultiPermissionMergeAndFieldDenyIsolation(t *testing.T) {
	f := newFixture(t, newCache())
	f.permission(t, "orders:view", "")
	f.permission(t, "orders:audit", "")
	f.permission(t, "orders:disabled", "")
	require.NoError(t, f.a.SetPermissionStatus(ctx, "shop", "orders:disabled", perm.Disabled))

	for _, p := range []string{"orders:view", "orders:audit", "orders:disabled"} {
		f.resource(t, p, perm.API, "GET /orders/{id}", "")
		f.resource(t, p, perm.Field, "phone", "")
	}
	f.resource(t, "orders:view", perm.Field, "price", "")
	f.resource(t, "orders:audit", perm.Field, "audit_note", "")

	f.rule(t, "stores", perm.In)
	f.rule(t, "regions", perm.In)
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "orders:view", []string{"stores"}))
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "orders:audit", []string{"stores", "regions"}))

	f.role(t, "viewer")
	f.role(t, "blocker")
	f.role(t, "auditor")
	f.grant(t, perm.Role("viewer"), "orders:view", perm.Allow)
	f.grant(t, perm.Role("blocker"), "orders:view", perm.Allow)
	f.grant(t, perm.Role("auditor"), "orders:audit", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"viewer", "blocker", "auditor"}))

	// orders:view 下：viewer 允许 MASK phone + WRITE price；blocker 显式 DENY phone（仅应否决 orders:view 上的 phone，不能污染 orders:audit！）。
	require.NoError(t, f.a.SetFieldGrants(ctx, "shop", perm.Role("viewer"), "orders:view", perm.FieldAccess{
		"phone": perm.Mask,
		"price": perm.Write,
	}))
	require.NoError(t, f.a.SetFieldGrants(ctx, "shop", perm.Role("blocker"), "orders:view", perm.FieldAccess{
		"phone": perm.FieldDeny,
	}))
	require.NoError(t, f.a.SetFieldGrants(ctx, "shop", perm.Role("auditor"), "orders:audit", perm.FieldAccess{
		"phone":      perm.Read,
		"audit_note": perm.Read,
	}))

	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("viewer"), "stores", perm.DataScopeIDs("s1")))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("auditor"), "stores", perm.DataScopeIDs("s2")))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("auditor"), "regions", perm.DataScopeIDs("east")))

	sess := f.r.NewSession("shop", perm.User("u1"))
	dec, err := sess.AuthorizeAPI(ctx, "GET", "/orders/123")
	require.NoError(t, err)
	require.True(t, dec.Matched())
	require.Same(t, sess, dec.Session())
	require.True(t, dec.Allowed())
	require.Equal(t, []string{"orders:audit", "orders:view"}, dec.MatchedPermissions())
	require.Equal(t, []string{"orders:audit", "orders:view"}, dec.Permissions())

	// FieldAccess 验证：orders:view 中的 blocker FieldDeny 仅否定 orders:view 的 phone，
	// 并不阻断另一独立命中权限 orders:audit 对 phone=READ 的暴露！
	fields, err := dec.FieldAccess(ctx)
	require.NoError(t, err)
	require.Equal(t, perm.FieldAccess{
		"phone":      perm.Read,
		"price":      perm.Write,
		"audit_note": perm.Read,
	}, fields)

	viewFields, err := sess.Permission("orders:view").FieldAccess(ctx)
	require.NoError(t, err)
	require.Equal(t, perm.FieldAccess{"price": perm.Write}, viewFields)

	ds, err := dec.DataScopes(ctx)
	require.NoError(t, err)
	require.Len(t, ds, 2)
	require.Equal(t, "regions", ds[0].Rule.RuleCode)
	require.Equal(t, []string{"east"}, ds[0].IDs)
	require.Equal(t, "stores", ds[1].Rule.RuleCode)
	require.Equal(t, []string{"s1", "s2"}, ds[1].IDs)

	batchOK, err := dec.CheckDataBatch(ctx, "stores", []string{"s1", "s2", "s3"})
	require.NoError(t, err)
	require.Equal(t, map[string]bool{"s1": true, "s2": true, "s3": false}, batchOK)

	unmatched, err := sess.AuthorizeAPI(ctx, "DELETE", "/orders/123")
	require.NoError(t, err)
	require.False(t, unmatched.Matched())
	require.Same(t, sess, unmatched.Session())
	require.False(t, unmatched.Allowed())
	require.Equal(t, []string{}, unmatched.MatchedPermissions())
	require.Equal(t, []string{}, unmatched.Permissions())
	uScopes, err := unmatched.DataScopes(ctx)
	require.NoError(t, err)
	require.Empty(t, uScopes)
	uFields, err := unmatched.FieldAccess(ctx)
	require.NoError(t, err)
	require.Empty(t, uFields)
	uData, err := unmatched.CheckData(ctx, "stores", "s1")
	require.NoError(t, err)
	require.False(t, uData)
	uSingle, err := unmatched.CheckSingleInData(ctx, "s1")
	require.NoError(t, err)
	require.False(t, uSingle)
	uBatch, err := unmatched.CheckDataBatch(ctx, "stores", []string{"s1"})
	require.NoError(t, err)
	require.Equal(t, map[string]bool{"s1": false}, uBatch)
}

func TestRemovePermissionGrantsPurgeSubjectAndDeleteApp(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache)
	f.permission(t, "p1", "")
	f.permission(t, "p2", "")
	f.permission(t, "p3", "")
	f.role(t, "r1")
	f.resource(t, "p1", perm.Field, "f1", "")
	f.rule(t, "stores", perm.In)
	f.menu(t, "m1", "")
	require.NoError(t, f.a.SetMenuPermissions(ctx, "shop", "m1", []string{"p1"}))
	require.NoError(t, f.a.SetSubjectType(ctx, "shop", perm.SubjectTypeInput{SubjectType: "DEPT", Contributor: perm.Qualified}))

	_, err := f.a.GetPermission(ctx, "", "p1")
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = f.a.GetPermission(ctx, "shop", "missing")
	require.ErrorIs(t, err, perm.ErrNotFound)
	gp, err := f.a.GetPermission(ctx, "shop", "p1")
	require.NoError(t, err)
	require.Equal(t, "p1", gp.PermissionCode)

	require.NoError(t, f.a.SetPermissionGrants(ctx, "shop", perm.User("u1"), []perm.Grant{
		{PermissionCode: "p1", Effect: perm.Allow},
		{PermissionCode: "p2", Effect: perm.Allow},
		{PermissionCode: "p3", Effect: perm.Deny},
	}))
	ok, err := f.r.CheckPermission(ctx, "shop", "p1", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)

	delBefore := cache.delCalls.Load()
	require.NoError(t, f.a.RemovePermissionGrants(ctx, "shop", perm.User("u1"), nil))
	require.Equal(t, delBefore, cache.delCalls.Load())
	require.ErrorIs(t, f.a.RemovePermissionGrants(ctx, "shop", perm.User("u1"), []string{" bad "}), perm.ErrInvalid)

	require.NoError(t, f.a.RemovePermissionGrants(ctx, "shop", perm.User("u1"), []string{"p1", "not_granted"}))
	ok, err = f.r.CheckPermission(ctx, "shop", "p1", perm.User("u1"))
	require.NoError(t, err)
	require.False(t, ok)
	ok, err = f.r.CheckPermission(ctx, "shop", "p2", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)

	require.ErrorIs(t, f.a.PurgeSubject(ctx, "shop", perm.Role("r1")), perm.ErrInvalid)
	require.ErrorIs(t, f.a.PurgeSubject(ctx, "shop", perm.Subject{}), perm.ErrInvalid)

	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"r1"}))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.User("u1"), "stores", perm.DataScopeIDs("s1")))
	require.NoError(t, f.a.SetFieldGrants(ctx, "shop", perm.User("u1"), "p1", perm.FieldAccess{"f1": perm.Read}))
	_, err = f.r.CheckPermission(ctx, "shop", "p2", perm.User("u1"))
	require.NoError(t, err)

	dept := perm.Sub("DEPT", "d1")
	require.NoError(t, f.a.SetPermissionGrants(ctx, "shop", dept, []perm.Grant{{PermissionCode: "p1", Effect: perm.Allow}}))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", dept, "stores", perm.DataScopeIDs("s2")))
	require.NoError(t, f.a.SetFieldGrants(ctx, "shop", dept, "p1", perm.FieldAccess{"f1": perm.Write}))
	_, err = f.r.CheckPermission(ctx, "shop", "p1", dept)
	require.NoError(t, err)

	require.NoError(t, f.a.PurgeSubject(ctx, "shop", perm.User("u1")))
	u1Roles, err := f.a.GetUserRoles(ctx, "shop", "u1")
	require.NoError(t, err)
	require.Empty(t, u1Roles)
	u1Grants, err := f.a.GetPermissionGrants(ctx, "shop", perm.User("u1"), true)
	require.NoError(t, err)
	require.Empty(t, u1Grants)
	u1Scopes, err := f.a.ListDataScopes(ctx, "shop", perm.User("u1"))
	require.NoError(t, err)
	require.Empty(t, u1Scopes)
	u1Fields, err := f.a.ListFieldGrants(ctx, "shop", perm.User("u1"))
	require.NoError(t, err)
	require.Empty(t, u1Fields)
	ok, err = f.r.CheckPermission(ctx, "shop", "p2", perm.User("u1"))
	require.NoError(t, err)
	require.False(t, ok)

	require.NoError(t, f.a.PurgeSubject(ctx, "shop", dept))
	deptGrants, err := f.a.GetPermissionGrants(ctx, "shop", dept, true)
	require.NoError(t, err)
	require.Empty(t, deptGrants)
	ok, err = f.r.CheckPermission(ctx, "shop", "p1", dept)
	require.NoError(t, err)
	require.False(t, ok)

	require.ErrorIs(t, f.a.DeleteApp(ctx, " bad ", perm.DeleteOptions{}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.DeleteApp(ctx, "missing_app", perm.DeleteOptions{}), perm.ErrNotFound)
	require.ErrorIs(t, f.a.DeleteApp(ctx, "shop", perm.DeleteOptions{}), perm.ErrProtected)

	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u2", []string{"r1"}))
	require.NoError(t, f.a.SetPermissionGrants(ctx, "shop", perm.Role("r1"), []perm.Grant{{PermissionCode: "p1", Effect: perm.Allow}}))
	ok, err = f.r.CheckPermission(ctx, "shop", "p1", perm.User("u2"))
	require.NoError(t, err)
	require.True(t, ok)

	require.NoError(t, f.a.DeleteApp(ctx, "shop", perm.DeleteOptions{Force: true}))
	_, err = f.a.GetApp(ctx, "shop")
	require.ErrorIs(t, err, perm.ErrNotFound)

	tables := []string{
		"auth_app", "auth_subject_type", "auth_role", "auth_permission_group", "auth_permission",
		"auth_permission_resource", "auth_menu", "auth_menu_permission",
		"auth_data_rule", "auth_permission_data_rule", "auth_user_role",
		"auth_grant", "auth_grant_data_scope", "auth_grant_field_rule",
	}
	for _, tbl := range tables {
		var cnt int
		require.NoError(t, f.proxy.rawDB.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+tbl+" WHERE app_code = 'shop'").Scan(&cnt), "table=%s", tbl)
		require.Zero(t, cnt, "table=%s should have 0 rows after Force DeleteApp", tbl)
	}
	_, verHit, err := cache.Get(ctx, testVerKey("shop"))
	require.NoError(t, err)
	require.False(t, verHit)
	_, urHit, err := cache.Get(ctx, testURKey("shop", "u2"))
	require.NoError(t, err)
	require.False(t, urHit)
	_, grHit, err := cache.Get(ctx, testGRKey("shop", perm.Role("r1")))
	require.NoError(t, err)
	require.False(t, grHit)

	require.NoError(t, f.a.CreateApp(ctx, perm.CreateAppInput{AppCode: "shop", AppName: "重建商城"}))
	rt := f.appRuntime(t, "shop")
	require.EqualValues(t, 1, rt.Revision)
	require.EqualValues(t, 0, rt.PermUIDSeq)
	ok, err = f.r.CheckPermission(ctx, "shop", "p1", perm.User("u2"))
	require.NoError(t, err)
	require.False(t, ok)
}
