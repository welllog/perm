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

	"github.com/stretchr/testify/require"
	"github.com/welllog/perm"
)

func TestSubjectTypeSwitchToPrincipalPurgesGrantsAndInvalidatesCache(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache)

	f.permission(t, "p1", "")
	f.resource(t, "p1", perm.Field, "phone", "")
	f.rule(t, "stores", perm.In)

	require.NoError(t, f.a.SetSubjectType(ctx, "shop", perm.SubjectTypeInput{
		SubjectType: "DEPT_A",
		Contributor: perm.Qualified,
	}))
	require.NoError(t, f.a.SetSubjectType(ctx, "shop", perm.SubjectTypeInput{
		SubjectType: "DEPTXA",
		Contributor: perm.Qualified,
	}))

	subA1 := perm.Sub("DEPT_A", "s1")
	subA2 := perm.Sub("DEPT_A", "s2")
	subX := perm.Sub("DEPTXA", "s2")

	f.grant(t, subA1, "p1", perm.Allow)
	f.grant(t, subA2, "p1", perm.Allow)
	f.grant(t, subX, "p1", perm.Allow)
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", subA1, "stores", perm.DataScopeIDs("store-1")))
	require.NoError(t, f.a.SetFieldGrants(ctx, "shop", subA1, "p1", perm.FieldAccess{"phone": perm.Read}))

	_, err := f.proxy.rawDB.ExecContext(ctx,
		`INSERT INTO auth_grant (app_code, subject, permission_code, perm_uid, effect) VALUES ('shop', 'dept_a:s3', 'p1', 0, 'ALLOW')`)
	require.NoError(t, err)

	for _, sub := range []perm.Subject{subA1, subA2, subX} {
		ok, checkErr := f.r.CheckPermission(ctx, "shop", "p1", sub)
		require.NoError(t, checkErr)
		require.True(t, ok)
		_, hit, cacheErr := cache.Get(ctx, testGRKey("shop", sub))
		require.NoError(t, cacheErr)
		require.True(t, hit)
	}

	require.NoError(t, f.a.SetSubjectType(ctx, "shop", perm.SubjectTypeInput{
		SubjectType: "DEPT_A",
		Contributor: perm.Principal,
	}))

	for _, sub := range []perm.Subject{subA1, subA2} {
		grants, gErr := f.a.GetPermissionGrants(ctx, "shop", sub, true)
		require.NoError(t, gErr)
		require.Empty(t, grants)

		_, hit, cErr := cache.Get(ctx, testGRKey("shop", sub))
		require.NoError(t, cErr)
		require.False(t, hit, "expected gr: cache invalidated for %s", sub)

		ok, chkErr := f.r.CheckPermission(ctx, "shop", "p1", sub)
		require.NoError(t, chkErr)
		require.False(t, ok)
	}

	xGrants, err := f.a.GetPermissionGrants(ctx, "shop", subX, true)
	require.NoError(t, err)
	require.Len(t, xGrants, 1)
	_, xHit, err := cache.Get(ctx, testGRKey("shop", subX))
	require.NoError(t, err)
	require.True(t, xHit)
	ok, err := f.r.CheckPermission(ctx, "shop", "p1", subX)
	require.NoError(t, err)
	require.True(t, ok)

	var lowerCnt int
	require.NoError(t, f.proxy.rawDB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM auth_grant WHERE app_code = 'shop' AND subject = 'dept_a:s3'`).Scan(&lowerCnt))
	require.Equal(t, 1, lowerCnt)
	_, err = f.proxy.rawDB.ExecContext(ctx, `DELETE FROM auth_grant WHERE app_code = 'shop' AND subject = 'dept_a:s3'`)
	require.NoError(t, err)

	dsGrant, err := f.a.GetDataScopes(ctx, "shop", subA1, "stores")
	require.NoError(t, err)
	require.Equal(t, perm.DataScopeGrant{All: false, IDs: []string{"store-1"}}, dsGrant)
	fg, err := f.a.GetFieldGrants(ctx, "shop", subA1, "p1")
	require.NoError(t, err)
	require.Equal(t, perm.FieldAccess{"phone": perm.Read}, fg)

	require.NoError(t, f.a.RemovePermissionGrants(ctx, "shop", subA1, []string{"p1"}))
	require.NoError(t, f.a.SetPermissionGrants(ctx, "shop", subA1, nil))
	require.ErrorIs(t, f.a.SetPermissionGrants(ctx, "shop", subA1, []perm.Grant{
		{PermissionCode: "p1", Effect: perm.Allow},
	}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.AddPermissionGrants(ctx, "shop", subA1, []perm.Grant{
		{PermissionCode: "p1", Effect: perm.Allow},
	}), perm.ErrInvalid)

	require.NoError(t, f.a.SetSubjectType(ctx, "shop", perm.SubjectTypeInput{
		SubjectType: "ORG_B",
		Contributor: perm.Qualified,
	}))
	require.NoError(t, f.a.SetSubjectType(ctx, "shop", perm.SubjectTypeInput{
		SubjectType: "ORGXB",
		Contributor: perm.Qualified,
	}))
	subOrgB := perm.Sub("ORG_B", "o1")
	subOrgX := perm.Sub("ORGXB", "o1")
	f.grant(t, subOrgB, "p1", perm.Allow)
	f.grant(t, subOrgX, "p1", perm.Allow)
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", subOrgB, "stores", perm.DataScopeIDs("store-2")))

	ok, err = f.r.CheckPermission(ctx, "shop", "p1", subOrgB)
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = f.r.CheckPermission(ctx, "shop", "p1", subOrgX)
	require.NoError(t, err)
	require.True(t, ok)

	yamlDoc := `
app:
  app_code: shop
  app_name: 商城
subject_types:
  - subject_type: DEPT_A
    contributor: PRINCIPAL
  - subject_type: DEPTXA
    contributor: QUALIFIED
  - subject_type: ORG_B
    contributor: PRINCIPAL
  - subject_type: ORGXB
    contributor: QUALIFIED
data_rules:
  - rule_code: stores
    rule_name: stores
    scope_type: STORE
    expression_type: IN
    expression: business expression
permissions:
  - permission_code: p1
    permission_name: p1
    resources:
      - type: FIELD
        key: phone
`
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(yamlDoc), perm.ImportOptions{}))

	orgBGrants, err := f.a.GetPermissionGrants(ctx, "shop", subOrgB, true)
	require.NoError(t, err)
	require.Empty(t, orgBGrants)
	_, orgBHit, err := cache.Get(ctx, testGRKey("shop", subOrgB))
	require.NoError(t, err)
	require.False(t, orgBHit)
	ok, err = f.r.CheckPermission(ctx, "shop", "p1", subOrgB)
	require.NoError(t, err)
	require.False(t, ok)

	orgBScopes, err := f.a.GetDataScopes(ctx, "shop", subOrgB, "stores")
	require.NoError(t, err)
	require.Equal(t, perm.DataScopeGrant{All: false, IDs: []string{"store-2"}}, orgBScopes)

	orgXGrants, err := f.a.GetPermissionGrants(ctx, "shop", subOrgX, true)
	require.NoError(t, err)
	require.Len(t, orgXGrants, 1)
	_, orgXHit, err := cache.Get(ctx, testGRKey("shop", subOrgX))
	require.NoError(t, err)
	require.True(t, orgXHit)
}

func TestSessionConcurrentQueriesDoNotHoldSessionMutex(t *testing.T) {
	f := newFixture(t, nil)
	f.permission(t, "orders:view", "")
	f.resource(t, "orders:view", perm.Field, "phone", "")
	f.rule(t, "stores", perm.In)
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "orders:view", []string{"stores"}))
	f.role(t, "mgr")
	f.grant(t, perm.Role("mgr"), "orders:view", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"mgr"}))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("mgr"), "stores", perm.DataScopeIDs("s1")))
	require.NoError(t, f.a.SetFieldGrants(ctx, "shop", perm.Role("mgr"), "orders:view", perm.FieldAccess{"phone": perm.Read}))

	sess := f.r.NewSession("shop", perm.User("u1"))
	ok, err := sess.CheckPermission(ctx, "orders:view")
	require.NoError(t, err)
	require.True(t, ok)

	var entered atomic.Int32
	bothInSQL := make(chan struct{})
	var closeOnce sync.Once

	f.proxy.mu.Lock()
	f.proxy.beforeQuery = func(qCtx context.Context, query string, args []any) error {
		if strings.Contains(query, "FROM auth_grant_data_scope") || strings.Contains(query, "FROM auth_grant_field_rule") {
			if entered.Add(1) >= 2 {
				closeOnce.Do(func() { close(bothInSQL) })
			}
			select {
			case <-bothInSQL:
				return nil
			case <-time.After(2 * time.Second):
				return errors.New("deadlock: Session.mu serialized concurrent SQL queries")
			}
		}
		return nil
	}
	f.proxy.mu.Unlock()
	defer func() {
		f.proxy.mu.Lock()
		f.proxy.beforeQuery = nil
		f.proxy.mu.Unlock()
	}()

	var (
		wg        sync.WaitGroup
		ds        []perm.DataScope
		dsErr     error
		fields    perm.FieldAccess
		fieldsErr error
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		ds, dsErr = sess.Permission("orders:view").DataScopes(ctx)
	}()
	go func() {
		defer wg.Done()
		fields, fieldsErr = sess.Permission("orders:view").FieldAccess(ctx)
	}()
	wg.Wait()

	require.NoError(t, dsErr)
	require.NoError(t, fieldsErr)
	require.Len(t, ds, 1)
	require.Equal(t, []string{"s1"}, ds[0].IDs)
	require.Equal(t, perm.FieldAccess{"phone": perm.Read}, fields)
}

func TestAPIDecisionCompletenessAndConcurrentRetry(t *testing.T) {
	f := newFixture(t, nil)
	f.permission(t, "p_disabled", "")
	require.NoError(t, f.a.SetPermissionStatus(ctx, "shop", "p_disabled", perm.Disabled))
	f.resource(t, "p_disabled", perm.API, "GET /only-disabled", "")

	f.permission(t, "p_old", "")
	f.permission(t, "p_new", "")
	f.rule(t, "stores", perm.In)
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "p_old", []string{"stores"}))
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "p_new", []string{"stores"}))
	f.resource(t, "p_old", perm.API, "GET /items/{id}", "")

	f.role(t, "r1")
	f.grant(t, perm.Role("r1"), "p_disabled", perm.Allow)
	f.grant(t, perm.Role("r1"), "p_old", perm.Allow)
	f.grant(t, perm.Role("r1"), "p_new", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"r1"}))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("r1"), "stores", perm.DataScopeIDs("s1")))

	sess := f.r.NewSession("shop", perm.User("u1"))

	disabledPermDec, err := sess.AuthorizeAPI(ctx, "GET", "/only-disabled")
	require.NoError(t, err)
	require.True(t, disabledPermDec.Matched())
	require.False(t, disabledPermDec.Allowed())
	require.Equal(t, []string{}, disabledPermDec.MatchedPermissions())
	require.Equal(t, []string{}, disabledPermDec.Permissions())
	require.Same(t, sess, disabledPermDec.Session())

	unregDec, err := sess.AuthorizeAPI(ctx, "POST", "/unregistered")
	require.NoError(t, err)
	require.False(t, unregDec.Matched())
	require.False(t, unregDec.Allowed())
	require.Equal(t, []string{}, unregDec.MatchedPermissions())
	require.Equal(t, []string{}, unregDec.Permissions())

	reqCtx := perm.WithSession(ctx, disabledPermDec.Session())
	gotSess, ok := perm.SessionFromContext(reqCtx)
	require.True(t, ok)
	require.Same(t, sess, gotSess)

	var nilDec *perm.APIDecision
	require.False(t, nilDec.Matched())
	require.False(t, nilDec.Allowed())
	require.Nil(t, nilDec.Session())
	require.Equal(t, []string{}, nilDec.MatchedPermissions())
	require.Equal(t, []string{}, nilDec.Permissions())

	_, err = nilDec.DataScopes(ctx)
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = nilDec.FieldAccess(ctx)
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = nilDec.CheckData(ctx, "stores", "s1")
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = nilDec.CheckSingleInData(ctx, "s1")
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = nilDec.CheckDataBatch(ctx, "stores", []string{"s1"})
	require.ErrorIs(t, err, perm.ErrInvalid)

	allowedDec, err := sess.AuthorizeAPI(ctx, "GET", "/items/1")
	require.NoError(t, err)
	require.True(t, allowedDec.Matched())
	require.True(t, allowedDec.Allowed())

	for _, decItem := range []*perm.APIDecision{allowedDec, unregDec} {
		for _, badID := range []string{"", "*"} {
			_, err = decItem.CheckData(ctx, "stores", badID)
			require.ErrorIs(t, err, perm.ErrInvalid)
			_, err = decItem.CheckSingleInData(ctx, badID)
			require.ErrorIs(t, err, perm.ErrInvalid)
		}
	}

	f.permission(t, "p_nodata", "")
	f.grant(t, perm.Role("r1"), "p_nodata", perm.Allow)

	retrySess := f.r.NewSession("shop", perm.User("u1"))
	retryDec, err := retrySess.AuthorizeAPI(ctx, "GET", "/items/42")
	require.NoError(t, err)
	require.Equal(t, []string{"p_old"}, retryDec.Permissions())

	require.NoError(t, f.a.DeleteResource(ctx, "shop", perm.ResourceKey{
		PermissionCode: "p_old",
		ResourceType:   perm.API,
		ResourceKey:    "GET /items/{id}",
	}))
	require.NoError(t, f.a.CreateResource(ctx, "shop", perm.CreateResourceInput{
		PermissionCode: "p_nodata",
		ResourceType:   perm.API,
		ResourceKey:    "GET /items/{id}",
	}))

	f.proxy.resetCounts()
	scopesAfterRetry, err := retryDec.DataScopes(ctx)
	require.NoError(t, err)
	require.Empty(t, scopesAfterRetry)
	require.GreaterOrEqual(t, f.proxy.apiRouteReads.Load(), int64(1))
}

type failSyncOpsCache struct {
	*memoryCache
	fail atomic.Bool
}

func (c *failSyncOpsCache) Publish(ctx context.Context, key string, version uint64) error {
	if c.fail.Load() {
		return errors.New("injected publish failure")
	}
	return c.memoryCache.Publish(ctx, key, version)
}

func (c *failSyncOpsCache) Del(ctx context.Context, keys ...string) error {
	if c.fail.Load() {
		return errors.New("injected del failure")
	}
	return c.memoryCache.Del(ctx, keys...)
}

func TestAdminGettersRecoverCacheSyncAndEdgeCases(t *testing.T) {
	mem := newCache()
	flakyCache := &failSyncOpsCache{memoryCache: mem}
	f := newFixture(t, flakyCache)
	appClient := f.c.App("shop")
	appAdmin := appClient.Admin()

	f.permission(t, "orders:view", "")
	f.resource(t, "orders:view", perm.Button, "btn_export", `{"icon":"download"}`)
	f.menu(t, "order_menu", "")
	f.rule(t, "stores", perm.In)

	resKey := perm.ResourceKey{PermissionCode: "orders:view", ResourceType: perm.Button, ResourceKey: "btn_export"}
	res1, err := f.a.GetResource(ctx, "shop", resKey)
	require.NoError(t, err)
	res2, err := appAdmin.GetResource(ctx, resKey)
	require.NoError(t, err)
	require.Equal(t, res1, res2)
	require.Equal(t, "btn_export", res1.ResourceKey)
	_, err = appAdmin.GetResource(ctx, perm.ResourceKey{PermissionCode: "orders:view", ResourceType: perm.Button, ResourceKey: "missing"})
	require.ErrorIs(t, err, perm.ErrNotFound)
	_, err = appAdmin.GetResource(ctx, perm.ResourceKey{})
	require.ErrorIs(t, err, perm.ErrInvalid)

	menu1, err := f.a.GetMenu(ctx, "shop", "order_menu")
	require.NoError(t, err)
	menu2, err := appAdmin.GetMenu(ctx, "order_menu")
	require.NoError(t, err)
	require.Equal(t, menu1, menu2)
	require.Equal(t, "order_menu", menu1.MenuCode)
	_, err = appAdmin.GetMenu(ctx, "missing_menu")
	require.ErrorIs(t, err, perm.ErrNotFound)
	_, err = appAdmin.GetMenu(ctx, " ")
	require.ErrorIs(t, err, perm.ErrInvalid)

	rule1, err := f.a.GetDataRule(ctx, "shop", "stores")
	require.NoError(t, err)
	rule2, err := appAdmin.GetDataRule(ctx, "stores")
	require.NoError(t, err)
	require.Equal(t, rule1, rule2)
	require.Equal(t, "stores", rule1.RuleCode)
	_, err = appAdmin.GetDataRule(ctx, "missing_rule")
	require.ErrorIs(t, err, perm.ErrNotFound)
	_, err = appAdmin.GetDataRule(ctx, " ")
	require.ErrorIs(t, err, perm.ErrInvalid)

	require.NoError(t, appClient.RecoverCacheSync(ctx, nil))
	plainErr := errors.New("plain error")
	require.ErrorIs(t, appClient.RecoverCacheSync(ctx, plainErr), plainErr)

	require.NoError(t, appAdmin.CreateRole(ctx, perm.CreateRoleInput{RoleCode: "r_sync", RoleName: "同步测试角色"}))
	flakyCache.fail.Store(true)
	syncFailErr := appAdmin.CreatePermission(ctx, perm.CreatePermissionInput{PermissionCode: "p_sync", PermissionName: "同步测试权限"})
	var csErr *perm.CacheSyncError
	require.ErrorAs(t, syncFailErr, &csErr)
	flakyCache.fail.Store(false)
	require.NoError(t, appClient.RecoverCacheSync(ctx, syncFailErr))
	verBytes, hit, err := mem.Get(ctx, testVerKey("shop"))
	require.NoError(t, err)
	require.True(t, hit)
	require.Equal(t, fmt.Sprintf("%d", f.appRevision(t, "shop")), string(verBytes))

	require.NoError(t, appAdmin.SetUserRoles(ctx, "u_sync", []string{"r_sync"}))
	_, err = appClient.Runtime().CheckPermission(ctx, "orders:view", perm.User("u_sync"))
	require.NoError(t, err)
	_, urHit, err := mem.Get(ctx, testURKey("shop", "u_sync"))
	require.NoError(t, err)
	require.True(t, urHit)

	flakyCache.fail.Store(true)
	delFailErr := appAdmin.SetUserRoles(ctx, "u_sync", nil)
	require.ErrorAs(t, delFailErr, &csErr)
	flakyCache.fail.Store(false)
	require.NoError(t, appClient.RecoverCacheSync(ctx, delFailErr))
	_, urHit, err = mem.Get(ctx, testURKey("shop", "u_sync"))
	require.NoError(t, err)
	require.False(t, urHit)

	require.NoError(t, f.a.CreateApp(ctx, perm.CreateAppInput{AppCode: "other", AppName: "其他应用"}))

	f.proxy.resetCounts()
	var exported bytes.Buffer
	require.NoError(t, f.a.ExportYAML(ctx, "shop", &exported))
	require.NotEmpty(t, exported.Bytes())
	require.EqualValues(t, 1, f.proxy.txBegins.Load())
	require.EqualValues(t, 1, f.proxy.txCommits.Load())

	require.ErrorIs(t, f.a.UpdateApp(ctx, "no_such_app", perm.UpdateAppInput{AppName: "x"}), perm.ErrNotFound)
	require.NoError(t, f.a.UpdateApp(ctx, "shop", perm.UpdateAppInput{AppName: "商城同名"}))
	require.NoError(t, f.a.UpdateApp(ctx, "shop", perm.UpdateAppInput{AppName: "商城同名"}))

	require.ErrorIs(t, f.a.UpdateRole(ctx, "shop", perm.UpdateRoleInput{RoleCode: "no_such_role", RoleName: "x"}), perm.ErrNotFound)
	require.NoError(t, f.a.UpdateRole(ctx, "shop", perm.UpdateRoleInput{RoleCode: "r_sync", RoleName: "同角色名"}))
	require.NoError(t, f.a.UpdateRole(ctx, "shop", perm.UpdateRoleInput{RoleCode: "r_sync", RoleName: "同角色名"}))

	f.permission(t, "other_p", "")
	require.NoError(t, f.a.CreatePermission(ctx, "other", perm.CreatePermissionInput{
		PermissionCode: "p_other",
		PermissionName: "p_other",
	}))
	require.NoError(t, f.a.AddPermissionGrants(ctx, "other", perm.User("u1"), []perm.Grant{
		{PermissionCode: "p_other", Effect: perm.Allow},
	}))
	ok, err := f.r.CheckPermission(ctx, "other", "p_other", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)
	_, verHit, err := mem.Get(ctx, testVerKey("other"))
	require.NoError(t, err)
	require.True(t, verHit)

	for _, tbl := range []string{"auth_grant", "auth_permission", "auth_app"} {
		_, execErr := f.proxy.rawDB.ExecContext(ctx, "DELETE FROM "+tbl+" WHERE app_code = 'other'")
		require.NoError(t, execErr)
	}
	err = f.c.SyncCache(ctx, "other")
	if err != nil {
		require.ErrorIs(t, err, perm.ErrNotFound)
	}
	_, verHit, err = mem.Get(ctx, testVerKey("other"))
	require.NoError(t, err)
	require.False(t, verHit)
	ok, err = f.r.CheckPermission(ctx, "other", "p_other", perm.User("u1"))
	if err == nil {
		require.False(t, ok)
	} else {
		require.ErrorIs(t, err, perm.ErrNotFound)
	}

	f.rule(t, "custom_expr", perm.Custom)
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "orders:view", []string{"stores", "custom_expr"}))
	f.grant(t, perm.User("u_custom"), "orders:view", perm.Allow)

	customScopes, err := f.r.NewSession("shop", perm.User("u_custom")).Permission("orders:view").DataScopes(ctx)
	require.NoError(t, err)
	require.Len(t, customScopes, 2)
	require.Equal(t, "custom_expr", customScopes[0].Rule.RuleCode)
	require.True(t, customScopes[0].IsCustom())
	require.False(t, customScopes[0].IsEmpty())
	require.Equal(t, "stores", customScopes[1].Rule.RuleCode)
	require.False(t, customScopes[1].IsCustom())
	require.True(t, customScopes[1].IsEmpty())

	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.User("u_custom"), "custom_expr", perm.DataScopeIDs("cid-1")))
	customScopes2, err := f.r.NewSession("shop", perm.User("u_custom")).Permission("orders:view").DataScopes(ctx)
	require.NoError(t, err)
	require.True(t, customScopes2[0].IsCustom())
	require.False(t, customScopes2[0].IsEmpty())
	require.Equal(t, []string{"cid-1"}, customScopes2[0].IDs)

	emptyRoles, err := f.a.GetUserRoles(ctx, "shop", "nobody")
	require.NoError(t, err)
	rawRolesJSON, err := json.Marshal(emptyRoles)
	require.NoError(t, err)
	require.Equal(t, "[]", string(rawRolesJSON))

	unmatchedDec, err := f.r.NewSession("shop", perm.User("nobody")).AuthorizeAPI(ctx, "GET", "/missing")
	require.NoError(t, err)
	rawPermsJSON, err := json.Marshal(unmatchedDec.Permissions())
	require.NoError(t, err)
	require.Equal(t, "[]", string(rawPermsJSON))

	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.User("u_all"), "stores", perm.AllDataScope()))
	f.grant(t, perm.User("u_all"), "orders:view", perm.Allow)
	sessAll := f.r.NewSession("shop", perm.User("u_all"))
	ok, err = sessAll.CheckPermission(ctx, "orders:view")
	require.NoError(t, err)
	require.True(t, ok)

	candidateIDs := make([]string, 1200)
	for i := range candidateIDs {
		candidateIDs[i] = fmt.Sprintf("store-%04d", i)
	}
	f.proxy.resetCounts()
	batchRes, err := sessAll.Permission("orders:view").CheckDataBatch(ctx, "stores", candidateIDs)
	require.NoError(t, err)
	require.Len(t, batchRes, 1200)
	require.True(t, batchRes["store-0000"])
	require.True(t, batchRes["store-1199"])
	require.EqualValues(t, 1, f.proxy.dataGrantScopeChecks.Load())
}

func TestRound3ReviewFixes(t *testing.T) {
	mem := newCache()
	flakyCache := &failSyncOpsCache{memoryCache: mem}
	f := newFixture(t, flakyCache)

	require.NoError(t, f.a.CreateApp(ctx, perm.CreateAppInput{AppCode: "gone_app", AppName: "待删应用"}))
	flakyCache.fail.Store(true)
	staleSyncErr := f.c.App("gone_app").Admin().CreatePermission(ctx, perm.CreatePermissionInput{PermissionCode: "p1", PermissionName: "权限1"})
	var csErr *perm.CacheSyncError
	require.ErrorAs(t, staleSyncErr, &csErr)
	flakyCache.fail.Store(false)

	require.ErrorIs(t, f.c.App("shop").RecoverCacheSync(ctx, staleSyncErr), perm.ErrInvalid)
	require.ErrorIs(t, f.c.App(" bad ").RecoverCacheSync(ctx, staleSyncErr), perm.ErrInvalid)

	require.NoError(t, f.a.DeleteApp(ctx, "gone_app", perm.DeleteOptions{Force: true}))
	require.NoError(t, f.c.RecoverCacheSync(ctx, staleSyncErr))
	_, verHit, err := mem.Get(ctx, testVerKey("gone_app"))
	require.NoError(t, err)
	require.False(t, verHit)

	noCacheClient, err := perm.New(perm.Options{
		DB:      f.proxy.proxyDB,
		Dialect: perm.SQLite,
	})
	require.NoError(t, err)
	defer noCacheClient.Close()

	require.NoError(t, noCacheClient.Admin().CreateApp(ctx, perm.CreateAppInput{AppCode: "race_app", AppName: "并发测试"}))
	require.NoError(t, noCacheClient.Admin().CreatePermission(ctx, "race_app", perm.CreatePermissionInput{
		PermissionCode: "old_perm",
		PermissionName: "旧权限",
	}))
	require.NoError(t, noCacheClient.Admin().AddPermissionGrants(ctx, "race_app", perm.User("u1"), []perm.Grant{
		{PermissionCode: "old_perm", Effect: perm.Allow},
	}))

	ok, err := noCacheClient.Runtime().CheckPermission(ctx, "race_app", "old_perm", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)

	for _, tbl := range []string{"auth_grant", "auth_permission", "auth_app"} {
		_, delErr := f.proxy.rawDB.ExecContext(ctx, "DELETE FROM "+tbl+" WHERE app_code = 'race_app'")
		require.NoError(t, delErr)
	}
	_, err = noCacheClient.Runtime().CheckPermission(ctx, "race_app", "old_perm", perm.User("u1"))
	require.ErrorIs(t, err, perm.ErrNotFound)

	// 绕过 Admin 直接插入同名 rev=1 应用，验证旧 L1 已被 ErrNotFound 驱逐。
	_, err = f.proxy.rawDB.ExecContext(ctx,
		`INSERT INTO auth_app (app_code, app_name, status, perm_uid_seq, revision) VALUES ('race_app', '重建', 'enabled', 0, 1)`)
	require.NoError(t, err)
	_, err = f.proxy.rawDB.ExecContext(ctx,
		`INSERT INTO auth_grant (app_code, subject, permission_code, perm_uid, effect) VALUES ('race_app', 'USER:u1', 'old_perm', 0, 'ALLOW')`)
	require.NoError(t, err)
	ok, err = noCacheClient.Runtime().CheckPermission(ctx, "race_app", "old_perm", perm.User("u1"))
	require.NoError(t, err)
	require.False(t, ok)
	require.NoError(t, noCacheClient.Admin().DeleteApp(ctx, "race_app", perm.DeleteOptions{Force: true}))

	f.permission(t, "orders:view", "")
	f.resource(t, "orders:view", perm.API, "GET /orders/{id}", "")
	f.rule(t, "stores", perm.In)
	f.rule(t, "global_tenants", perm.In)
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "orders:view", []string{"stores"}))
	f.grant(t, perm.User("u1"), "orders:view", perm.Allow)
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.User("u1"), "stores", perm.DataScopeIDs("s1")))

	sess := noCacheClient.Runtime().NewSession("shop", perm.User("u1"))
	dec, err := sess.AuthorizeAPI(ctx, "GET", "/orders/1")
	require.NoError(t, err)
	require.True(t, dec.Allowed())

	_, err = noCacheClient.Admin().BumpRevision(ctx, "shop")
	require.NoError(t, err)

	// 第 1 次 GetAppRevision（loadLocal 内部校验）放行以触发 ErrConcurrentChange，第 2 次（resolveLatestRevision）注入瞬时错误。
	var revQueryCount atomic.Int32
	f.proxy.mu.Lock()
	f.proxy.beforeQuery = func(qCtx context.Context, query string, args []any) error {
		if strings.Contains(query, "SELECT revision FROM auth_app WHERE app_code = ?") {
			if revQueryCount.Add(1) == 2 {
				return errors.New("injected transient revision read error")
			}
		}
		return nil
	}
	f.proxy.mu.Unlock()

	_, err = sess.Permission("orders:view").DataScopes(ctx)
	require.ErrorContains(t, err, "injected transient revision read error")

	f.proxy.mu.Lock()
	f.proxy.beforeQuery = nil
	f.proxy.mu.Unlock()

	f.proxy.resetCounts()
	ds, err := sess.Permission("orders:view").DataScopes(ctx)
	require.NoError(t, err)
	require.Len(t, ds, 1)
	require.Equal(t, []string{"s1"}, ds[0].IDs)

	unauthSess := f.r.NewSession("shop", perm.User("unauth"))
	_, err = unauthSess.Permission("orders:view").CheckData(ctx, "stores", "")
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = unauthSess.Permission("orders:view").CheckData(ctx, "stores", "*")
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = unauthSess.Permission("orders:view").CheckSingleInData(ctx, "")
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = unauthSess.Permission("orders:view").CheckSingleInData(ctx, "*")
	require.ErrorIs(t, err, perm.ErrInvalid)

	require.NoError(t, f.a.SetAppStatus(ctx, "shop", perm.Disabled))
	_, err = f.r.CheckAPI(ctx, "shop", "BAD1", "/orders/1", perm.User("u1"))
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = f.r.CheckAPI(ctx, "shop", "GET", "orders/1", perm.User("u1"))
	require.ErrorIs(t, err, perm.ErrInvalid)
	disabledSess := f.r.NewSession("shop", perm.User("u1"))
	_, err = disabledSess.AuthorizeAPI(ctx, "", "/orders/1")
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = disabledSess.AuthorizeAPI(ctx, "GET", "/orders/1?x=1")
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = disabledSess.Permission("orders:view").CheckData(ctx, "stores", "")
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = disabledSess.Permission("orders:view").CheckSingleInData(ctx, "*")
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = disabledSess.GlobalData("global_tenants").Check(ctx, "")
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = disabledSess.GlobalData("global_tenants").Check(ctx, "*")
	require.ErrorIs(t, err, perm.ErrInvalid)
	require.NoError(t, f.a.SetAppStatus(ctx, "shop", perm.Enabled))

	f.role(t, "dup_role")
	f.menu(t, "m_parent", "")
	f.menu(t, "m_child", "m_parent")
	f.proxy.resetCounts()
	require.ErrorIs(t, f.a.DeleteMenu(ctx, "shop", "m_parent", perm.DeleteOptions{}), perm.ErrProtected)
	require.ErrorIs(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "dup_role", RoleName: "重名"}), perm.ErrAlreadyExists)
	require.Zero(t, f.proxy.bumpRevisionCalls.Load())
}

func TestFinalReviewFixes(t *testing.T) {
	t.Run("SyncCache heals rolled-back DB revision in L1-only and basic Cache modes", func(t *testing.T) {
		f := newFixture(t, nil)
		f.permission(t, "orders:view", "")
		f.grant(t, perm.User("u1"), "orders:view", perm.Allow)
		for range 5 {
			_, err := f.a.BumpRevision(ctx, "shop")
			require.NoError(t, err)
		}
		ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, ok)

		_, err = f.proxy.rawDB.ExecContext(ctx, `UPDATE auth_app SET revision = 2 WHERE app_code = 'shop'`)
		require.NoError(t, err)
		require.NoError(t, f.c.SyncCache(ctx, "shop"))

		ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, ok)
		f.proxy.resetCounts()
		ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, ok)
		require.Zero(t, f.proxy.permRuntimeReads.Load(), "L1 must cache rev=2 after SyncCache rollback healing")

		mem := newCache()
		basic := basicOnlyCache{inner: mem}
		basicClient, err := perm.New(perm.Options{
			DB:      f.proxy.proxyDB,
			Dialect: perm.SQLite,
			Cache:   basic,
		})
		require.NoError(t, err)
		defer basicClient.Close()

		require.NoError(t, mem.Set(ctx, testVerKey("shop"), []byte("99"), time.Minute))
		require.NoError(t, basicClient.SyncCache(ctx, "shop"))
		_, hit, err := mem.Get(ctx, testVerKey("shop"))
		require.NoError(t, err)
		require.False(t, hit)

		ok, err = basicClient.Runtime().CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, ok)
		rawVer, hit, err := mem.Get(ctx, testVerKey("shop"))
		require.NoError(t, err)
		require.True(t, hit)
		require.Equal(t, "2", string(rawVer))
	})

	t.Run("SQLite Transaction discards connection via ErrBadConn when ROLLBACK fails", func(t *testing.T) {
		proxy := newSQLProxy(t)
		proxy.proxyDB.SetMaxOpenConns(1)
		proxy.proxyDB.SetMaxIdleConns(1)
		require.NoError(t, perm.Migrate(ctx, proxy.rawDB, perm.SQLite))

		cli, err := perm.New(perm.Options{
			DB:      proxy.proxyDB,
			Dialect: perm.SQLite,
		})
		require.NoError(t, err)
		defer cli.Close()

		require.NoError(t, cli.Admin().CreateApp(ctx, perm.CreateAppInput{AppCode: "shop", AppName: "商城"}))
		require.NoError(t, cli.Admin().CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "r1", RoleName: "角色1"}))

		var failRollback atomic.Bool
		failRollback.Store(true)
		proxy.mu.Lock()
		proxy.beforeExec = func(_ context.Context, query string, _ []any) error {
			if strings.EqualFold(strings.TrimSpace(query), "ROLLBACK") && failRollback.CompareAndSwap(true, false) {
				return errors.New("injected rollback IO failure")
			}
			return nil
		}
		proxy.mu.Unlock()

		err = cli.Admin().CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "r1", RoleName: "重复角色"})
		require.ErrorIs(t, err, perm.ErrAlreadyExists)

		// 若坏连接未被 ErrBadConn 驱逐，MaxOpenConns=1 下复用该未完成事务的连接将直接报错或死锁。
		require.NoError(t, cli.Admin().CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "r2", RoleName: "新角色"}))
		r2, err := cli.Admin().GetRole(ctx, "shop", "r2")
		require.NoError(t, err)
		require.Equal(t, "r2", r2.RoleCode)
	})

	t.Run("APIDecision.FieldAccess batches multi-permission field grants into single SQL", func(t *testing.T) {
		f := newFixture(t, newCache())
		for _, p := range []string{"u:basic", "u:contact", "u:finance"} {
			f.permission(t, p, "")
			f.resource(t, p, perm.API, "GET /users/{id}", "")
		}
		f.resource(t, "u:basic", perm.Field, "name", "")
		f.resource(t, "u:basic", perm.Field, "phone", "")
		f.resource(t, "u:contact", perm.Field, "phone", "")
		f.resource(t, "u:finance", perm.Field, "salary", "")

		f.role(t, "r_staff")
		f.role(t, "r_fin")
		f.grant(t, perm.Role("r_staff"), "u:basic", perm.Allow)
		f.grant(t, perm.Role("r_staff"), "u:contact", perm.Allow)
		f.grant(t, perm.Role("r_fin"), "u:finance", perm.Allow)
		require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"r_staff", "r_fin"}))

		require.NoError(t, f.a.SetFieldGrants(ctx, "shop", perm.Role("r_staff"), "u:basic", perm.FieldAccess{
			"name":  perm.Read,
			"phone": perm.FieldDeny,
		}))
		require.NoError(t, f.a.SetFieldGrants(ctx, "shop", perm.Role("r_staff"), "u:contact", perm.FieldAccess{
			"phone": perm.Mask,
		}))
		require.NoError(t, f.a.SetFieldGrants(ctx, "shop", perm.Role("r_fin"), "u:basic", perm.FieldAccess{
			"phone": perm.Write,
		}))
		require.NoError(t, f.a.SetFieldGrants(ctx, "shop", perm.Role("r_fin"), "u:finance", perm.FieldAccess{
			"salary": perm.Write,
		}))

		sess := f.r.NewSession("shop", perm.User("u1"))
		dec, err := sess.AuthorizeAPI(ctx, "GET", "/users/100")
		require.NoError(t, err)
		require.True(t, dec.Allowed())

		_, err = dec.FieldAccess(ctx)
		require.NoError(t, err)

		f.proxy.resetCounts()
		fa, err := dec.FieldAccess(ctx)
		require.NoError(t, err)
		require.EqualValues(t, 1, f.proxy.fieldGrantsReads.Load(), "3 permissions must batch into 1 SQL query")
		require.Equal(t, perm.FieldAccess{
			"name":   perm.Read,
			"phone":  perm.Mask,
			"salary": perm.Write,
		}, fa)
	})

	t.Run("DeleteRole avoids COUNT(*) and Cache==nil skips subject table scans", func(t *testing.T) {
		f := newFixture(t, nil)
		f.permission(t, "p1", "")
		f.role(t, "r1")
		require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"r1"}))
		require.NoError(t, f.a.SetSubjectType(ctx, "shop", perm.SubjectTypeInput{
			SubjectType: "DEPT",
			Contributor: perm.Qualified,
		}))
		f.grant(t, perm.Sub("DEPT", "d1"), "p1", perm.Allow)

		f.proxy.resetCounts()
		require.ErrorIs(t, f.a.DeleteRole(ctx, "shop", "r1", perm.DeleteOptions{}), perm.ErrProtected)
		require.Zero(t, f.proxy.countRoleUsersCalls.Load())

		f.proxy.resetCounts()
		require.NoError(t, f.a.DeleteRole(ctx, "shop", "r1", perm.DeleteOptions{Force: true}))
		require.NoError(t, f.a.SetSubjectType(ctx, "shop", perm.SubjectTypeInput{
			SubjectType: "DEPT",
			Contributor: perm.Principal,
		}))
		require.NoError(t, f.a.DeleteApp(ctx, "shop", perm.DeleteOptions{Force: true}))

		for _, entry := range f.proxy.entries() {
			require.NotContains(t, entry.query, "SELECT user_id FROM auth_user_role")
			require.NotContains(t, entry.query, "SELECT DISTINCT user_id")
			require.NotContains(t, entry.query, "SELECT DISTINCT subject")
		}
	})
}
