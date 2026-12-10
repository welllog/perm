package perm_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/welllog/perm"

	"github.com/stretchr/testify/require"
)

func TestRouteErrorSanitized(t *testing.T) {
	f := newFixture(t, nil)
	f.permission(t, "p1", "")
	f.permission(t, "p2", "")
	require.NoError(t, f.a.CreateResource(ctx, "shop", perm.CreateResourceInput{
		PermissionCode: "p1",
		ResourceType:   perm.API,
		ResourceKey:    "GET /orders/{id}",
	}))

	conflictErr := f.a.CreateResource(ctx, "shop", perm.CreateResourceInput{
		PermissionCode: "p2",
		ResourceType:   perm.API,
		ResourceKey:    "GET /orders/{orderId}",
	})
	require.ErrorIs(t, conflictErr, perm.ErrInvalid)
	require.Contains(t, conflictErr.Error(), "conflict")
	require.NotContains(t, conflictErr.Error(), "registered at")
	require.NotContains(t, conflictErr.Error(), ".go:")

	syntaxErr := f.a.CreateResource(ctx, "shop", perm.CreateResourceInput{
		PermissionCode: "p1",
		ResourceType:   perm.API,
		ResourceKey:    "GET /orders/{id",
	})
	require.ErrorIs(t, syntaxErr, perm.ErrInvalid)
	require.NotContains(t, syntaxErr.Error(), "conflict")
	require.NotContains(t, syntaxErr.Error(), "registered at")
}

func TestDirectDataFieldSingleReadAndBatchDataScopes(t *testing.T) {
	f := newFixture(t, newCache())
	f.permission(t, "orders:view", "")
	f.resource(t, "orders:view", perm.Field, "phone", "")
	f.rule(t, "stores", perm.In)
	f.rule(t, "custom_r", perm.Custom)
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "orders:view", []string{"stores", "custom_r"}))

	f.role(t, "mgr")
	require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "super", RoleName: "超管", IsSuper: true}))
	f.grant(t, perm.Role("mgr"), "orders:view", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"mgr"}))
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u-super", []string{"super"}))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("mgr"), "stores", perm.DataScopeIDs("s1", "s3")))
	require.NoError(t, f.a.SetFieldGrants(ctx, "shop", perm.Role("mgr"), "orders:view", perm.FieldAccess{"phone": perm.Read}))

	sess := f.r.NewSession("shop", perm.User("u1"))
	pScope := sess.Permission("orders:view")

	_, err := pScope.CheckData(ctx, "stores", "s1")
	require.NoError(t, err)
	_, err = pScope.FieldAccess(ctx)
	require.NoError(t, err)

	f.proxy.resetCounts()
	ok, err := pScope.CheckData(ctx, "stores", "s1")
	require.NoError(t, err)
	require.True(t, ok)
	require.EqualValues(t, 1, f.proxy.totalReads.Load())
	require.Zero(t, f.proxy.appRevisionReads.Load())

	f.proxy.resetCounts()
	fields, err := pScope.FieldAccess(ctx)
	require.NoError(t, err)
	require.Equal(t, perm.FieldAccess{"phone": perm.Read}, fields)
	require.EqualValues(t, 1, f.proxy.totalReads.Load())
	require.Zero(t, f.proxy.appRevisionReads.Load())

	f.proxy.resetCounts()
	batchRes, err := pScope.CheckDataBatch(ctx, "stores", []string{"s1", "s2", "s3", "s4"})
	require.NoError(t, err)
	require.Equal(t, map[string]bool{"s1": true, "s2": false, "s3": true, "s4": false}, batchRes)
	require.EqualValues(t, 1, f.proxy.totalReads.Load())
	require.EqualValues(t, 1, f.proxy.dataGrantScopeChecks.Load())

	_, err = pScope.CheckDataBatch(ctx, "stores", []string{"s1", ""})
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = pScope.CheckDataBatch(ctx, "stores", []string{"*"})
	require.ErrorIs(t, err, perm.ErrInvalid)

	_, err = pScope.CheckDataBatch(ctx, "custom_r", []string{"s1"})
	require.ErrorIs(t, err, perm.ErrCustomRule)
	_, err = pScope.CheckDataBatch(ctx, "custom_r", nil)
	require.ErrorIs(t, err, perm.ErrCustomRule)

	f.proxy.resetCounts()
	emptyRes, err := pScope.CheckDataBatch(ctx, "stores", nil)
	require.NoError(t, err)
	require.Empty(t, emptyRes)
	require.Zero(t, f.proxy.totalReads.Load())

	missingRes, err := pScope.CheckDataBatch(ctx, "missing_rule", []string{"s1", "s2"})
	require.NoError(t, err)
	require.Equal(t, map[string]bool{"s1": false, "s2": false}, missingRes)
	noPermRes, err := f.r.NewSession("shop", perm.User("guest")).Permission("orders:view").CheckDataBatch(ctx, "stores", []string{"s1"})
	require.NoError(t, err)
	require.Equal(t, map[string]bool{"s1": false}, noPermRes)

	superSess := f.r.NewSession("shop", perm.User("u-super"))
	_, err = superSess.Permission("orders:view").CheckDataBatch(ctx, "stores", []string{"s1"})
	require.NoError(t, err)
	f.proxy.resetCounts()
	superRes, err := superSess.Permission("orders:view").CheckDataBatch(ctx, "stores", []string{"s1", "s999"})
	require.NoError(t, err)
	require.Equal(t, map[string]bool{"s1": true, "s999": true}, superRes)
	require.Zero(t, f.proxy.totalReads.Load())

	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("mgr"), "stores", perm.AllDataScope()))
	allRes, err := f.r.NewSession("shop", perm.User("u1")).Permission("orders:view").CheckDataBatch(ctx, "stores", []string{"a", "b", "c"})
	require.NoError(t, err)
	require.Equal(t, map[string]bool{"a": true, "b": true, "c": true}, allRes)
}

func TestCheckPermissionDataScopesValidationOrderAndDedup(t *testing.T) {
	f := newFixture(t, nil)
	f.permission(t, "orders:view", "")
	f.rule(t, "stores", perm.In)
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "orders:view", []string{"stores"}))
	f.grant(t, perm.User("u1"), "orders:view", perm.Allow)
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.User("u1"), "stores", perm.DataScopeIDs("s1", "s3")))

	_, err := f.r.NewSession(" bad app ", perm.User("u1")).Permission("orders:view").CheckDataBatch(ctx, "stores", []string{""})
	require.ErrorIs(t, err, perm.ErrInvalid)
	require.Contains(t, err.Error(), "app_code")

	f.proxy.resetCounts()
	got, err := f.r.NewSession("shop", perm.User("u1")).Permission("orders:view").CheckDataBatch(ctx, "stores", []string{"s1", "s2", "s1", "s3", "s2"})
	require.NoError(t, err)
	require.Equal(t, map[string]bool{"s1": true, "s2": false, "s3": true}, got)
	batches := f.proxy.recordedScopes()
	require.Len(t, batches, 1)
	require.Equal(t, []string{"*", "s1", "s2", "s3"}, batches[0])
}

func TestRuntimeEdgeConsistencyAndDeleteSubjectType(t *testing.T) {
	f := newFixture(t, newCache())
	f.permission(t, "orders:view", "")
	f.resource(t, "orders:view", perm.Button, "btn_export", "")
	f.rule(t, "global_stores", perm.In)
	f.rule(t, "bound_stores", perm.In)
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "orders:view", []string{"bound_stores"}))
	f.grant(t, perm.User("u1"), "orders:view", perm.Allow)
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Sub("DEPT", "d1"), "bound_stores", perm.DataScopeIDs("s1")))

	_, err := f.r.GetResources(ctx, "shop", []perm.ResourceType{"api"}, perm.User("u1"))
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = f.r.GetResources(ctx, "shop", []perm.ResourceType{""}, perm.User("u1"))
	require.ErrorIs(t, err, perm.ErrInvalid)
	res, err := f.r.GetResources(ctx, "shop", []perm.ResourceType{perm.Button}, perm.User("u1"))
	require.NoError(t, err)
	require.Len(t, res, 1)

	require.NoError(t, f.a.SetSubjectType(ctx, "shop", perm.SubjectTypeInput{
		SubjectType: "DEPT",
		Contributor: perm.Principal,
	}))
	scopes, err := f.r.NewSession("shop", perm.User("u1"), perm.Sub("DEPT", "d1")).Permission("orders:view").DataScopes(ctx)
	require.NoError(t, err)
	require.Len(t, scopes, 1)
	require.Equal(t, []string{"s1"}, scopes[0].IDs)

	revBeforeDel := f.appRevision(t, "shop")
	require.NoError(t, f.a.DeleteSubjectType(ctx, "shop", "DEPT"))
	revAfterDel := f.appRevision(t, "shop")
	require.Equal(t, revBeforeDel+1, revAfterDel)

	scopes, err = f.r.NewSession("shop", perm.User("u1"), perm.Sub("DEPT", "d1")).Permission("orders:view").DataScopes(ctx)
	require.NoError(t, err)
	require.Len(t, scopes, 1)
	require.Empty(t, scopes[0].IDs)

	require.NoError(t, f.a.DeleteSubjectType(ctx, "shop", "DEPT"))
	revAfterIdempotent := f.appRevision(t, "shop")
	require.Equal(t, revAfterDel, revAfterIdempotent)

	require.NoError(t, f.a.SetAppStatus(ctx, "shop", perm.Disabled))
	ds, err := f.r.NewSession("shop", perm.User("u1")).GlobalData("global_stores").Scope(ctx)
	require.NoError(t, err)
	require.NotNil(t, ds.IDs)
	require.Empty(t, ds.IDs)
	rawJSON, err := json.Marshal(ds)
	require.NoError(t, err)
	require.Contains(t, string(rawJSON), `"ids":[]`)
}

func TestCheckPermissionsBatch(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache)
	for _, code := range []string{"p:allow", "p:deny", "p:none", "p:disabled"} {
		f.permission(t, code, "")
	}
	require.NoError(t, f.a.SetPermissionStatus(ctx, "shop", "p:disabled", perm.Disabled))

	f.role(t, "editor")
	require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "super", RoleName: "超管", IsSuper: true}))
	f.grant(t, perm.Role("editor"), "p:allow", perm.Allow)
	f.grant(t, perm.Role("editor"), "p:deny", perm.Allow)
	f.grant(t, perm.Role("editor"), "p:disabled", perm.Allow)
	f.grant(t, perm.User("u1"), "p:deny", perm.Deny)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"editor"}))
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u-super", []string{"super"}))

	_, err := f.r.CheckPermission(ctx, "shop", "p:allow", perm.User("u1"))
	require.NoError(t, err)
	cache.getCalls.Store(0)
	cache.mgetCalls.Store(0)

	got, err := f.r.CheckPermissions(ctx, "shop", []string{"p:allow", "p:deny", "p:none", "p:disabled", "p:ghost", "p:allow"}, perm.User("u1"))
	require.NoError(t, err)
	require.Equal(t, map[string]bool{
		"p:allow":    true,
		"p:deny":     false,
		"p:none":     false,
		"p:disabled": false,
		"p:ghost":    false,
	}, got)
	require.Zero(t, cache.getCalls.Load())
	require.EqualValues(t, 2, cache.mgetCalls.Load())

	emptyRes, err := f.r.CheckPermissions(ctx, "shop", nil, perm.User("u1"))
	require.NoError(t, err)
	require.NotNil(t, emptyRes)
	require.Empty(t, emptyRes)

	superRes, err := f.r.CheckPermissions(ctx, "shop", []string{"p:allow", "p:none", "p:disabled", "p:ghost"}, perm.User("u-super"))
	require.NoError(t, err)
	require.Equal(t, map[string]bool{
		"p:allow":    true,
		"p:none":     true,
		"p:disabled": false,
		"p:ghost":    false,
	}, superRes)

	require.NoError(t, f.a.SetAppStatus(ctx, "shop", perm.Disabled))
	disabledRes, err := f.r.CheckPermissions(ctx, "shop", []string{"p:allow", "p:none"}, perm.User("u-super"))
	require.NoError(t, err)
	require.Equal(t, map[string]bool{"p:allow": false, "p:none": false}, disabledRes)

	_, err = f.r.CheckPermissions(ctx, " bad ", []string{"p:allow"}, perm.User("u1"))
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = f.r.CheckPermissions(ctx, "shop", []string{"p:allow"}, perm.User("u1"), perm.Sub("", "bad"))
	require.ErrorIs(t, err, perm.ErrInvalid)
	require.Contains(t, err.Error(), "index 1")
}

func TestDetailedErrorMessages(t *testing.T) {
	f := newFixture(t, nil)
	f.permission(t, "p1", "")
	f.resource(t, "p1", perm.API, "GET /orders/{id}", "")
	f.grant(t, perm.User("u1"), "p1", perm.Allow)

	_, err := perm.New(perm.Options{DB: f.proxy.proxyDB, Dialect: perm.SQLite, CacheTTL: time.Microsecond})
	require.ErrorIs(t, err, perm.ErrInvalid)
	require.Contains(t, err.Error(), "CacheTTL")

	_, err = perm.New(perm.Options{DB: f.proxy.proxyDB, Dialect: perm.SQLite, LocalCacheTTL: time.Microsecond})
	require.ErrorIs(t, err, perm.ErrInvalid)
	require.Contains(t, err.Error(), "LocalCacheTTL")

	_, err = perm.New(perm.Options{DB: f.proxy.proxyDB, Dialect: perm.SQLite, LocalCacheCapacity: -5})
	require.ErrorIs(t, err, perm.ErrInvalid)
	require.Contains(t, err.Error(), "LocalCacheCapacity")

	const dupYAML = `
app:
  app_code: dup_res_app
  app_name: 重复资源测试
permissions:
  - permission_code: orders:view
    permission_name: 看单
    resources:
      - type: BUTTON
        key: btn_export
      - type: BUTTON
        key: btn_export
`
	err = f.a.ImportYAML(ctx, strings.NewReader(dupYAML), perm.ImportOptions{})
	require.ErrorIs(t, err, perm.ErrInvalid)
	require.Contains(t, err.Error(), "BUTTON")
	require.Contains(t, err.Error(), "btn_export")
	require.Contains(t, err.Error(), "orders:view")

	_, err = f.r.CheckAPI(ctx, "shop", "GET1", "/orders/1", perm.User("u1"))
	require.ErrorIs(t, err, perm.ErrInvalid)
	require.Contains(t, err.Error(), "method")

	_, err = f.r.CheckAPI(ctx, "shop", "GET", "orders/1", perm.User("u1"))
	require.ErrorIs(t, err, perm.ErrInvalid)
	require.Contains(t, err.Error(), "path")

	_, err = f.r.CheckAPI(ctx, "shop", "GET", "/orders/1?a=1", perm.User("u1"))
	require.ErrorIs(t, err, perm.ErrInvalid)
	require.Contains(t, err.Error(), "path")
}

func TestGlobalDataStandaloneAndBatchAPIs(t *testing.T) {
	f := newFixture(t, newCache())
	appRT := f.c.App("shop").Runtime()

	f.permission(t, "orders:view", "")
	f.permission(t, "shipping:view", "")
	f.role(t, "order_mgr")
	f.role(t, "ship_mgr")
	require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "super", RoleName: "超管", IsSuper: true}))
	require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "off_role", RoleName: "禁用角色", Status: perm.Disabled}))

	f.rule(t, "stores", perm.In)
	f.rule(t, "channels", perm.In)
	f.rule(t, "empty_rule", perm.In)
	f.rule(t, "custom_rule", perm.Custom)
	require.NoError(t, f.a.CreateDataRule(ctx, "shop", perm.CreateDataRuleInput{
		RuleCode:       "disabled_rule",
		RuleName:       "禁用规则",
		ScopeType:      "STORE",
		ExpressionType: perm.In,
		Status:         perm.Disabled,
	}))
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "orders:view", []string{"stores"}))

	f.grant(t, perm.Role("order_mgr"), "orders:view", perm.Allow)
	f.grant(t, perm.Role("ship_mgr"), "shipping:view", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"order_mgr", "ship_mgr", "off_role"}))
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u-super", []string{"super"}))

	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("order_mgr"), "stores", perm.DataScopeIDs("s1", "s2")))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("ship_mgr"), "stores", perm.DataScopeIDs("s2", "s3")))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("off_role"), "stores", perm.DataScopeIDs("s_disabled")))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Sub("DEPT", "d1"), "stores", perm.DataScopeIDs("s4")))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("ship_mgr"), "channels", perm.AllDataScope()))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.User("u1"), "channels", perm.DataScopeIDs("c1")))

	boundScopes, err := f.r.NewSession("shop", perm.User("u1"), perm.Sub("DEPT", "d1")).Permission("orders:view").DataScopes(ctx)
	require.NoError(t, err)
	require.Len(t, boundScopes, 1)
	require.Equal(t, []string{"s1", "s2"}, boundScopes[0].IDs)

	warmSess := f.r.NewSession("shop", perm.User("u1"), perm.Sub("DEPT", "d1"))
	_, err = warmSess.GlobalData("stores").Scope(ctx)
	require.NoError(t, err)

	f.proxy.resetCounts()
	freshSess := f.r.NewSession("shop", perm.User("u1"), perm.Sub("DEPT", "d1"))
	scopes, err := freshSess.GlobalDataScopes(ctx, "stores", "channels", "empty_rule", "custom_rule", "stores")
	require.NoError(t, err)
	require.EqualValues(t, 0, f.proxy.grantUIDsReads.Load(), "GlobalDataScopes must not query auth_grant")
	require.EqualValues(t, 1, f.proxy.dataGrantsReads.Load(), "GlobalDataScopes must batch multiple rules into a single SQL query")
	require.Len(t, scopes, 4)

	require.False(t, scopes["stores"].All)
	require.Equal(t, []string{"s1", "s2", "s3", "s4"}, scopes["stores"].IDs)
	require.True(t, scopes["stores"].Contains("s3"))
	require.True(t, scopes["stores"].Contains("s4"))
	require.False(t, scopes["stores"].Contains("s_disabled"))

	require.True(t, scopes["channels"].All)
	require.NotNil(t, scopes["channels"].IDs)
	require.Empty(t, scopes["channels"].IDs)

	require.False(t, scopes["empty_rule"].All)
	require.NotNil(t, scopes["empty_rule"].IDs)
	require.Empty(t, scopes["empty_rule"].IDs)
	require.True(t, scopes["empty_rule"].IsEmpty())

	require.True(t, scopes["custom_rule"].IsCustom())
	require.False(t, scopes["custom_rule"].IsEmpty())
	require.Equal(t, "business expression", scopes["custom_rule"].Rule.Expression)

	f.proxy.resetCounts()
	emptyMap, err := freshSess.GlobalDataScopes(ctx)
	require.NoError(t, err)
	require.NotNil(t, emptyMap)
	require.Empty(t, emptyMap)
	require.Zero(t, f.proxy.dataGrantsReads.Load())

	_, err = freshSess.GlobalDataScopes(ctx, "stores", "missing_rule")
	require.ErrorIs(t, err, perm.ErrNotFound)
	_, err = freshSess.GlobalDataScopes(ctx, "stores", "disabled_rule")
	require.ErrorIs(t, err, perm.ErrNotFound)

	f.proxy.resetCounts()
	noSubScopes, err := f.r.GetGlobalDataScopes(ctx, "shop", []string{"stores", "channels"}, perm.Role("off_role"))
	require.NoError(t, err)
	require.Zero(t, f.proxy.dataGrantsReads.Load())
	require.True(t, noSubScopes["stores"].IsEmpty())
	require.True(t, noSubScopes["channels"].IsEmpty())

	gotScope, err := appRT.GetGlobalDataScope(ctx, "stores", perm.User("u1"), perm.Sub("DEPT", "d1"))
	require.NoError(t, err)
	require.Equal(t, []string{"s1", "s2", "s3", "s4"}, gotScope.IDs)

	gotScopes, err := appRT.GetGlobalDataScopes(ctx, []string{"stores", "channels"}, perm.User("u1"))
	require.NoError(t, err)
	require.Equal(t, []string{"s1", "s2", "s3"}, gotScopes["stores"].IDs)
	require.True(t, gotScopes["channels"].All)

	ok, err := appRT.CheckGlobalData(ctx, "stores", "s4", perm.User("u1"), perm.Sub("DEPT", "d1"))
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = appRT.CheckGlobalData(ctx, "stores", "s_disabled", perm.User("u1"), perm.Sub("DEPT", "d1"))
	require.NoError(t, err)
	require.False(t, ok)

	batchRes, err := appRT.CheckGlobalDataBatch(ctx, "stores", []string{"s1", "s3", "s4", "s99", "s1"}, perm.User("u1"), perm.Sub("DEPT", "d1"))
	require.NoError(t, err)
	require.Equal(t, map[string]bool{"s1": true, "s3": true, "s4": true, "s99": false}, batchRes)

	f.proxy.resetCounts()
	superScopes, err := appRT.GetGlobalDataScopes(ctx, []string{"stores", "custom_rule"}, perm.User("u-super"))
	require.NoError(t, err)
	require.Zero(t, f.proxy.dataGrantsReads.Load())
	require.True(t, superScopes["stores"].All)
	require.True(t, superScopes["custom_rule"].All)
	_, err = appRT.GetGlobalDataScopes(ctx, []string{"stores", "missing_rule"}, perm.User("u-super"))
	require.ErrorIs(t, err, perm.ErrNotFound)

	_, err = f.r.GetGlobalDataScope(ctx, "bad:app", "stores", perm.User("u1"))
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = f.r.GetGlobalDataScopes(ctx, "shop", []string{"stores"}, perm.Sub("BAD:TYPE", "1"))
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = appRT.CheckGlobalData(ctx, "custom_rule", "x", perm.User("u1"))
	require.ErrorIs(t, err, perm.ErrCustomRule)
	_, err = appRT.CheckGlobalDataBatch(ctx, "custom_rule", []string{"x"}, perm.User("u1"))
	require.ErrorIs(t, err, perm.ErrCustomRule)
	_, err = appRT.CheckGlobalData(ctx, "stores", "*", perm.User("u1"))
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = appRT.CheckGlobalDataBatch(ctx, "stores", []string{" s1 "}, perm.User("u1"))
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = f.r.GetGlobalDataScopes(ctx, "ghost_app", []string{"stores"}, perm.User("u1"))
	require.ErrorIs(t, err, perm.ErrNotFound)
	_, err = f.r.GetGlobalDataScopes(ctx, "ghost_app", nil, perm.User("u1"))
	require.ErrorIs(t, err, perm.ErrNotFound)

	require.NoError(t, f.a.SetAppStatus(ctx, "shop", perm.Disabled))
	disabledScopes, err := appRT.GetGlobalDataScopes(ctx, []string{"stores", "missing_rule", "stores"}, perm.User("u1"))
	require.NoError(t, err)
	require.Len(t, disabledScopes, 2)
	for _, code := range []string{"stores", "missing_rule"} {
		ds := disabledScopes[code]
		require.False(t, ds.All)
		require.NotNil(t, ds.IDs)
		require.Empty(t, ds.IDs)
		rawJSON, mErr := json.Marshal(ds)
		require.NoError(t, mErr)
		require.Contains(t, string(rawJSON), `"ids":[]`)
	}
	ok, err = appRT.CheckGlobalData(ctx, "stores", "s1", perm.User("u1"))
	require.NoError(t, err)
	require.False(t, ok)
	disabledBatch, err := appRT.CheckGlobalDataBatch(ctx, "stores", []string{"s1", "s2"}, perm.User("u1"))
	require.NoError(t, err)
	require.Equal(t, map[string]bool{"s1": false, "s2": false}, disabledBatch)
}
