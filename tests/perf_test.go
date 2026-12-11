package perm_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/welllog/perm"

	"github.com/stretchr/testify/require"
)

func TestPerf1_SingleDataScopeChecksUseIndexedPointLookup(t *testing.T) {
	f := newFixture(t, newCache())
	f.permission(t, "orders:view", "")
	f.permission(t, "orders:export", "")
	f.resource(t, "orders:view", perm.API, "GET /orders", "")
	f.resource(t, "orders:export", perm.API, "GET /orders", "")

	f.rule(t, "global_in", perm.In)
	f.rule(t, "global_custom", perm.Custom)
	f.rule(t, "stores", perm.In)
	f.rule(t, "regions", perm.In)
	f.rule(t, "custom_bound", perm.Custom)

	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "orders:view", []string{"stores", "custom_bound"}))
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "orders:export", []string{"regions"}))

	f.role(t, "viewer")
	f.role(t, "exporter")
	f.grant(t, perm.Role("viewer"), "orders:view", perm.Allow)
	f.grant(t, perm.Role("exporter"), "orders:export", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"viewer", "exporter"}))

	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("viewer"), "global_in", perm.DataScopeIDs("g1", "g2")))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("viewer"), "stores", perm.DataScopeIDs("s1", "s2")))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("exporter"), "regions", perm.AllDataScope()))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("exporter"), "stores", perm.DataScopeIDs("leak")))

	sess := f.r.NewSession("shop", perm.User("u1"))
	dec, err := sess.AuthorizeAPI(ctx, "GET", "/orders")
	require.NoError(t, err)
	require.True(t, dec.Allowed())

	f.proxy.resetCounts()
	ok, err := sess.GlobalData("global_in").Check(ctx, "g2")
	require.NoError(t, err)
	require.True(t, ok)

	ok, err = sess.GlobalData("global_in").Check(ctx, "g_missing")
	require.NoError(t, err)
	require.False(t, ok)

	_, err = sess.GlobalData("global_custom").Check(ctx, "x")
	require.ErrorIs(t, err, perm.ErrCustomRule)

	ok, err = sess.GlobalData("stores").Check(ctx, "s1")
	require.NoError(t, err)
	require.True(t, ok)

	ok, err = sess.GlobalData("stores").Check(ctx, "leak")
	require.NoError(t, err)
	require.True(t, ok)

	_, err = sess.GlobalData("global_in").Check(ctx, "*")
	require.ErrorIs(t, err, perm.ErrInvalid)

	ok, err = sess.Permission("orders:view").CheckData(ctx, "stores", "s1")
	require.NoError(t, err)
	require.True(t, ok)

	ok, err = sess.Permission("orders:view").CheckData(ctx, "stores", "leak")
	require.NoError(t, err)
	require.False(t, ok)

	_, err = sess.Permission("orders:view").CheckData(ctx, "custom_bound", "x")
	require.ErrorIs(t, err, perm.ErrCustomRule)

	ok, err = dec.CheckData(ctx, "regions", "any_region")
	require.NoError(t, err)
	require.True(t, ok)

	ok, err = sess.Permission("orders:view").CheckSingleInData(ctx, "s2")
	require.NoError(t, err)
	require.True(t, ok)

	ok, err = dec.CheckSingleInData(ctx, "any_region")
	require.NoError(t, err)
	require.True(t, ok)

	require.Zero(t, f.proxy.dataGrantsReads.Load())
	require.GreaterOrEqual(t, f.proxy.dataGrantScopeChecks.Load(), int64(6))
}

func TestPerf2_CreatePermissionsBatchGroupValidationAndEmptyNoop(t *testing.T) {
	f := newFixture(t, nil)
	require.NoError(t, f.a.CreatePermissionGroup(ctx, "shop", perm.CreatePermissionGroupInput{
		GroupCode: "grp_a",
		GroupName: "分组A",
	}))

	rev0 := f.appRevision(t, "shop")
	require.NoError(t, f.a.CreatePermissions(ctx, "shop", nil))
	rev1 := f.appRevision(t, "shop")
	require.Equal(t, rev0, rev1)

	err := f.a.CreatePermissions(ctx, "shop", []perm.CreatePermissionInput{
		{PermissionCode: "dup", PermissionName: "d1"},
		{PermissionCode: "dup", PermissionName: "d2"},
	})
	require.ErrorIs(t, err, perm.ErrAlreadyExists)
	rev2 := f.appRevision(t, "shop")
	require.Equal(t, rev0, rev2)

	err = f.a.CreatePermissions(ctx, "shop", []perm.CreatePermissionInput{
		{PermissionCode: "c1", PermissionName: "c1", GroupCode: "missing_grp"},
	})
	require.ErrorIs(t, err, perm.ErrNotFound)

	inputs := make([]perm.CreatePermissionInput, 0, 200)
	for i := range 200 {
		code := fmt.Sprintf("p_%03d", i)
		groupCode := ""
		if i%5 != 0 {
			groupCode = "grp_a"
		}
		inputs = append(inputs, perm.CreatePermissionInput{
			PermissionCode: code,
			PermissionName: code,
			GroupCode:      groupCode,
		})
	}
	f.proxy.resetCounts()
	require.NoError(t, f.a.CreatePermissions(ctx, "shop", inputs))
	// 批内去重校验 group_code 仅触发少量读取，零逐条 auth_permission_group SELECT。
	require.LessOrEqual(t, f.proxy.totalReads.Load(), int64(5))
}

func TestPerf3_IdempotentImportYAMLAndAdminCallsSkipRevisionBump(t *testing.T) {
	f := newFixture(t, newCache())
	doc := buildLargeYAML("shop", "商城", 40, false, false)
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(doc), perm.ImportOptions{}))

	revAfterFirst := f.appRevision(t, "shop")

	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(doc), perm.ImportOptions{}))
	revAfterNoop := f.appRevision(t, "shop")
	require.Equal(t, revAfterFirst, revAfterNoop)

	renamedDoc := strings.Replace(doc, "app_name: 商城", "app_name: 商城改名", 1)
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(renamedDoc), perm.ImportOptions{}))
	revAfterRename := f.appRevision(t, "shop")
	require.Equal(t, revAfterFirst, revAfterRename)
	app, err := f.a.GetApp(ctx, "shop")
	require.NoError(t, err)
	require.Equal(t, "商城改名", app.AppName)

	require.NoError(t, f.a.SetSubjectType(ctx, "shop", perm.SubjectTypeInput{SubjectType: "DEPT", Contributor: perm.Principal}))
	revBefore := f.appRevision(t, "shop")
	require.NoError(t, f.a.SetSubjectType(ctx, "shop", perm.SubjectTypeInput{SubjectType: "DEPT", Contributor: perm.Principal}))
	require.NoError(t, f.a.DeleteSubjectType(ctx, "shop", "NON_EXISTENT"))
	require.NoError(t, f.a.SetMenuPermissions(ctx, "shop", "menu_000", []string{"perm_000"}))
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "perm_000", []string{"rule_0"}))
	require.NoError(t, f.a.MoveMenu(ctx, "shop", "menu_000", "root_dir", 0))
	require.NoError(t, f.a.SetResourceStatus(ctx, "shop", perm.ResourceKey{
		PermissionCode: "perm_000",
		ResourceType:   perm.Button,
		ResourceKey:    "btn_000",
	}, perm.Enabled))

	revAfterIdempotent := f.appRevision(t, "shop")
	require.Equal(t, revBefore, revAfterIdempotent)

	require.NoError(t, f.a.MoveMenu(ctx, "shop", "menu_000", "root_dir", 99))
	revMoved := f.appRevision(t, "shop")
	require.Equal(t, revBefore+1, revMoved)
}

func TestPerf4_MultiUserBatchExpansionAndCommaRoleCacheEncoding(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache)
	f.permission(t, "orders:view", "")
	f.permission(t, "orders:edit", "")
	f.role(t, "r1")
	f.role(t, "r2")
	f.grant(t, perm.Role("r1"), "orders:view", perm.Allow)
	f.grant(t, perm.Role("r2"), "orders:edit", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"r1", "r2"}))
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u2", []string{"r2"}))
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u3", nil))

	f.proxy.resetCounts()
	ok, err := f.r.CheckPermission(ctx, "shop", "orders:edit", perm.User("u1"), perm.User("u2"), perm.User("u3"))
	require.NoError(t, err)
	require.True(t, ok)
	require.EqualValues(t, 1, f.proxy.usersRolesReads.Load())
	require.Zero(t, f.proxy.userRolesReads.Load())

	rawU1, hit1, err := cache.Get(ctx, testURKey("shop", "u1"))
	require.NoError(t, err)
	require.True(t, hit1)
	require.Equal(t, "r1,r2", string(rawU1))

	rawU2, hit2, err := cache.Get(ctx, testURKey("shop", "u2"))
	require.NoError(t, err)
	require.True(t, hit2)
	require.Equal(t, "r2", string(rawU2))

	rawU3, hit3, err := cache.Get(ctx, testURKey("shop", "u3"))
	require.NoError(t, err)
	require.True(t, hit3)
	require.Empty(t, rawU3)

	f.proxy.resetCounts()
	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"), perm.User("u2"), perm.User("u3"))
	require.NoError(t, err)
	require.True(t, ok)
	require.Zero(t, f.proxy.totalReads.Load())

	for _, corrupt := range [][]byte{{0x01, 0x01, 0x02, 'r', '1'}, []byte("r1,,r2")} {
		require.NoError(t, cache.Set(ctx, testURKey("shop", "u1"), corrupt, 0))
		ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, ok)

		healed, hit, getErr := cache.Get(ctx, testURKey("shop", "u1"))
		require.NoError(t, getErr)
		require.True(t, hit)
		require.Equal(t, "r1,r2", string(healed))
	}
}

func TestPerf5_LightweightRouteAndFieldL1Projections(t *testing.T) {
	f := newFixture(t, newCache())
	f.permission(t, "orders:view", "")
	f.resource(t, "orders:view", perm.API, "GET /orders/{id}", `{"big":"meta"}`)
	f.resource(t, "orders:view", perm.Field, "phone", `{"label":"手机号"}`)
	f.resource(t, "orders:view", perm.Button, "btn_export", `{"label":"导出"}`)
	f.grant(t, perm.User("u1"), "orders:view", perm.Allow)
	require.NoError(t, f.a.SetFieldGrants(ctx, "shop", perm.User("u1"), "orders:view", perm.FieldAccess{"phone": perm.Read}))

	f.proxy.resetCounts()
	ok, err := f.r.CheckAPI(ctx, "shop", "GET", "/orders/123", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)
	require.EqualValues(t, 1, f.proxy.apiRouteReads.Load())
	require.Zero(t, f.proxy.fullResourceReads.Load())
	require.Zero(t, f.proxy.fieldRuntimeReads.Load())

	f.proxy.resetCounts()
	fields, err := f.r.NewSession("shop", perm.User("u1")).Permission("orders:view").FieldAccess(ctx)
	require.NoError(t, err)
	require.Equal(t, perm.FieldAccess{"phone": perm.Read}, fields)
	require.EqualValues(t, 1, f.proxy.fieldRuntimeReads.Load())
	require.Zero(t, f.proxy.fullResourceReads.Load())

	f.proxy.resetCounts()
	res, err := f.r.GetResources(ctx, "shop", nil, perm.User("u1"))
	require.NoError(t, err)
	require.Len(t, res, 3)
	require.EqualValues(t, 1, f.proxy.fullResourceReads.Load())
}

type inspectMGetCache struct {
	*memoryCache
	mu       sync.Mutex
	mgetKeys [][]string
}

func (c *inspectMGetCache) MGet(callCtx context.Context, keys []string) ([][]byte, []bool, error) {
	c.mu.Lock()
	c.mgetKeys = append(c.mgetKeys, append([]string(nil), keys...))
	c.mu.Unlock()
	return c.memoryCache.MGet(callCtx, keys)
}

func (c *inspectMGetCache) resetRecorded() {
	c.mu.Lock()
	c.mgetKeys = nil
	c.mu.Unlock()
	c.getCalls.Store(0)
	c.mgetCalls.Store(0)
}

func (c *inspectMGetCache) snapshotMGetKeys() [][]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([][]string, len(c.mgetKeys))
	for i, ks := range c.mgetKeys {
		out[i] = append([]string(nil), ks...)
	}
	return out
}

func TestPerf6_CoreRuntimeMetaAndInitialMGetBudget(t *testing.T) {
	ic := &inspectMGetCache{memoryCache: newCache()}
	f := newFixture(t, ic)
	f.permission(t, "orders:view", "")
	f.role(t, "editor")
	require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "super", RoleName: "超管", IsSuper: true}))
	f.grant(t, perm.Role("editor"), "orders:view", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"editor"}))
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u_super", []string{"super"}))

	ic.deletePrefix("")
	coldClient, err := perm.New(perm.Options{DB: f.proxy.proxyDB, Dialect: perm.SQLite, Cache: ic})
	require.NoError(t, err)
	t.Cleanup(coldClient.Close)
	rt := coldClient.Runtime()

	f.proxy.resetCounts()
	ic.resetRecorded()
	ok, err := rt.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)

	require.EqualValues(t, 7, f.proxy.totalReads.Load())
	require.EqualValues(t, 1, f.proxy.appRevisionReads.Load())
	require.EqualValues(t, 1, f.proxy.appRuntimeReads.Load())
	require.Zero(t, f.proxy.enabledRolesReads.Load())
	require.EqualValues(t, 1, f.proxy.rolesByCodesReads.Load())
	require.EqualValues(t, 1, f.proxy.permRuntimeReads.Load())
	require.EqualValues(t, 1, f.proxy.userRolesReads.Load())
	require.EqualValues(t, 1, f.proxy.grantUIDsReads.Load())
	for _, entry := range f.proxy.entries() {
		require.NotContains(t, strings.ToUpper(entry.query), "JOIN", "runtime cold path must not execute JOIN SQL")
	}

	f.proxy.resetCounts()
	ic.resetRecorded()
	ok, err = rt.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)
	require.Zero(t, f.proxy.totalReads.Load())
	require.Zero(t, ic.getCalls.Load())
	require.EqualValues(t, 2, ic.mgetCalls.Load())
	batches := ic.snapshotMGetKeys()
	require.Len(t, batches, 2)
	require.ElementsMatch(t, []string{testVerKey("shop"), testURKey("shop", "u1")}, batches[0])
	require.ElementsMatch(t, []string{
		testRoleKey("shop", "editor"),
		testGRKey("shop", perm.User("u1")),
		testGRKey("shop", perm.Role("editor")),
	}, batches[1])

	_, err = rt.CheckPermission(ctx, "shop", "orders:view", perm.User("u_norole"))
	require.NoError(t, err)
	ok, err = rt.CheckPermission(ctx, "shop", "orders:view", perm.User("u_super"))
	require.NoError(t, err)
	require.True(t, ok)

	for _, tc := range []struct {
		name        string
		sub         perm.Subject
		want        bool
		wantGets    uint64
		wantMGets   uint64
		wantBatches [][]string
	}{
		{
			name:      "role_only",
			sub:       perm.Role("editor"),
			want:      true,
			wantGets:  0,
			wantMGets: 2,
			wantBatches: [][]string{
				{testVerKey("shop"), testRoleKey("shop", "editor")},
				{testGRKey("shop", perm.Role("editor"))},
			},
		},
		{
			name:      "super_role_only",
			sub:       perm.Role("super"),
			want:      true,
			wantGets:  0,
			wantMGets: 1,
			wantBatches: [][]string{
				{testVerKey("shop"), testRoleKey("shop", "super")},
			},
		},
		{
			name:      "no_role_user",
			sub:       perm.User("u_norole"),
			want:      false,
			wantGets:  0,
			wantMGets: 2,
			wantBatches: [][]string{
				{testVerKey("shop"), testURKey("shop", "u_norole")},
				{testGRKey("shop", perm.User("u_norole"))},
			},
		},
		{
			name:      "super_user",
			sub:       perm.User("u_super"),
			want:      true,
			wantGets:  0,
			wantMGets: 2,
			wantBatches: [][]string{
				{testVerKey("shop"), testURKey("shop", "u_super")},
				{testRoleKey("shop", "super"), testGRKey("shop", perm.User("u_super")), testGRKey("shop", perm.Role("super"))},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.proxy.resetCounts()
			ic.resetRecorded()
			got, callErr := rt.CheckPermission(ctx, "shop", "orders:view", tc.sub)
			require.NoError(t, callErr)
			require.Equal(t, tc.want, got)
			require.Zero(t, f.proxy.totalReads.Load())
			require.EqualValues(t, tc.wantGets, ic.getCalls.Load())
			require.EqualValues(t, tc.wantMGets, ic.mgetCalls.Load())
			gotBatches := ic.snapshotMGetKeys()
			require.Len(t, gotBatches, len(tc.wantBatches))
			for i, wantBatch := range tc.wantBatches {
				require.ElementsMatch(t, wantBatch, gotBatches[i])
			}
		})
	}

	require.NoError(t, f.a.SetSubjectType(ctx, "shop", perm.SubjectTypeInput{
		SubjectType: "USER",
		Contributor: perm.Principal,
	}))
	ic.resetRecorded()
	ok, err = rt.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)
	batches = ic.snapshotMGetKeys()
	require.Len(t, batches, 2)
	for _, batch := range batches {
		require.NotContains(t, batch, testGRKey("shop", perm.User("u1")))
	}

	f.proxy.resetCounts()
	ic.resetRecorded()
	ok, err = rt.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)
	require.Zero(t, f.proxy.totalReads.Load())
	require.Zero(t, ic.getCalls.Load())
	require.EqualValues(t, 2, ic.mgetCalls.Load())
	batches = ic.snapshotMGetKeys()
	require.Len(t, batches, 2)
	for _, batch := range batches {
		require.NotContains(t, batch, testGRKey("shop", perm.User("u1")))
	}

	f.proxy.resetCounts()
	ic.resetRecorded()
	ok, err = rt.CheckPermission(ctx, "shop", "orders:view", perm.User("u_norole"))
	require.NoError(t, err)
	require.False(t, ok)
	require.Zero(t, f.proxy.totalReads.Load())
	require.Zero(t, ic.getCalls.Load())
	require.EqualValues(t, 1, ic.mgetCalls.Load())

	require.NoError(t, f.a.SetSubjectType(ctx, "shop", perm.SubjectTypeInput{
		SubjectType: "USER",
		Contributor: perm.Qualified,
	}))
	f.grant(t, perm.User("u_direct"), "orders:view", perm.Allow)
	ok, err = rt.CheckPermission(ctx, "shop", "orders:view", perm.User("u_direct"))
	require.NoError(t, err)
	require.True(t, ok)
}

func TestPerf7_APIRouteShortCircuitAndSessionLazyLoad(t *testing.T) {
	ic := &inspectMGetCache{memoryCache: newCache()}
	f := newFixture(t, ic)
	f.permission(t, "orders:view", "")
	f.permission(t, "orders:disabled", "")
	require.NoError(t, f.a.SetPermissionStatus(ctx, "shop", "orders:disabled", perm.Disabled))
	f.resource(t, "orders:view", perm.API, "GET /orders/{id}", "")
	f.resource(t, "orders:disabled", perm.API, "GET /disabled", "")
	f.rule(t, "global_orgs", perm.In)
	f.role(t, "editor")
	f.grant(t, perm.Role("editor"), "orders:view", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u_cold_1", []string{"editor"}))
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u_cold_2", []string{"editor"}))
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u_cold_3", []string{"editor"}))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("editor"), "global_orgs", perm.DataScopeIDs("org1")))

	ok, err := f.r.CheckAPI(ctx, "shop", "GET", "/orders/1", perm.Role("editor"))
	require.NoError(t, err)
	require.True(t, ok)

	f.proxy.resetCounts()
	ic.resetRecorded()
	ok, err = f.r.CheckAPI(ctx, "shop", "GET", "/public/health", perm.User("u_cold_1"))
	require.NoError(t, err)
	require.False(t, ok)
	require.Zero(t, f.proxy.totalReads.Load())
	require.Zero(t, f.proxy.userRolesReads.Load())
	require.Zero(t, f.proxy.grantUIDsReads.Load())
	require.EqualValues(t, 1, ic.mgetCalls.Load())

	f.proxy.resetCounts()
	ic.resetRecorded()
	dec, err := f.r.AuthorizeAPI(ctx, "shop", "GET", "/disabled", perm.User("u_cold_2"))
	require.NoError(t, err)
	require.True(t, dec.Matched())
	require.False(t, dec.Allowed())
	require.Empty(t, dec.MatchedPermissions())
	require.Empty(t, dec.Permissions())
	require.Zero(t, f.proxy.totalReads.Load())
	require.EqualValues(t, 1, ic.mgetCalls.Load())

	ok, err = dec.Session().CheckPermission(ctx, "orders:view")
	require.NoError(t, err)
	require.True(t, ok)
	require.EqualValues(t, 1, f.proxy.userRolesReads.Load())

	sess := f.r.NewSession("shop", perm.User("u_cold_3"))
	f.proxy.resetCounts()
	ok, err = sess.GlobalData("global_orgs").Check(ctx, "org1")
	require.NoError(t, err)
	require.True(t, ok)
	require.EqualValues(t, 1, f.proxy.userRolesReads.Load())
	require.Zero(t, f.proxy.grantUIDsReads.Load())

	dec2, err := sess.AuthorizeAPI(ctx, "GET", "/not-found")
	require.NoError(t, err)
	require.False(t, dec2.Matched())
	require.False(t, dec2.Allowed())
	require.Zero(t, f.proxy.grantUIDsReads.Load())

	require.NoError(t, f.a.SetAppStatus(ctx, "shop", perm.Disabled))
	_, err = f.r.CheckAPI(ctx, "shop", "GET", "/orders/1", perm.Role("editor"))
	require.NoError(t, err)

	f.proxy.resetCounts()
	dec3, err := f.r.AuthorizeAPI(ctx, "shop", "GET", "/orders/1", perm.User("u_cold_disabled"))
	require.NoError(t, err)
	require.False(t, dec3.Matched())
	require.False(t, dec3.Allowed())
	require.Zero(t, f.proxy.totalReads.Load())
}

func TestPerf8_AuthGrantRedundantPermUIDNoJoinAndCoveringIndex(t *testing.T) {
	f := newFixture(t, nil)
	f.permission(t, "orders:view", "")
	f.permission(t, "orders:edit", "")
	f.permission(t, "orders:delete", "")
	f.role(t, "mgr")

	require.NoError(t, f.a.SetPermissionGrants(ctx, "shop", perm.Role("mgr"), []perm.Grant{
		{PermissionCode: "orders:view", Effect: perm.Allow},
		{PermissionCode: "orders:edit", Effect: perm.Deny},
	}))
	require.NoError(t, f.a.AddPermissionGrants(ctx, "shop", perm.Role("mgr"), []perm.Grant{
		{PermissionCode: "orders:delete", Effect: perm.Allow},
		{PermissionCode: "orders:edit", Effect: perm.Allow},
	}))

	expectedUIDs := f.permUIDs(t, "shop")
	rows, err := f.proxy.rawDB.QueryContext(ctx,
		"SELECT permission_code, perm_uid, effect FROM auth_grant WHERE app_code = 'shop' AND subject = 'ROLE:mgr'")
	require.NoError(t, err)
	defer rows.Close()
	grantCount := 0
	for rows.Next() {
		var (
			code   string
			uid    uint64
			effect perm.Effect
		)
		require.NoError(t, rows.Scan(&code, &uid, &effect))
		require.Equal(t, expectedUIDs[code], uid, "auth_grant.perm_uid must match auth_permission.perm_uid for %s", code)
		require.Equal(t, perm.Allow, effect)
		grantCount++
	}
	require.NoError(t, rows.Err())
	require.Equal(t, 3, grantCount)

	f.proxy.resetCounts()
	ok, err := f.r.CheckPermission(ctx, "shop", "orders:delete", perm.Role("mgr"))
	require.NoError(t, err)
	require.True(t, ok)
	require.EqualValues(t, 1, f.proxy.grantUIDsReads.Load())

	var grantQuery string
	for _, entry := range f.proxy.entries() {
		if strings.Contains(entry.query, "FROM auth_grant") {
			grantQuery = entry.query
			require.NotContains(t, strings.ToUpper(entry.query), "JOIN")
		}
	}
	require.NotEmpty(t, grantQuery)

	planRows, err := f.proxy.rawDB.QueryContext(ctx,
		"EXPLAIN QUERY PLAN SELECT subject, perm_uid, effect FROM auth_grant WHERE app_code = ? AND subject IN (?, ?)",
		"shop", "USER:u1", "ROLE:mgr",
	)
	require.NoError(t, err)
	defer planRows.Close()
	var planText strings.Builder
	for planRows.Next() {
		var id, parent, notused int
		var detail string
		require.NoError(t, planRows.Scan(&id, &parent, &notused, &detail))
		planText.WriteString(detail)
		planText.WriteByte('\n')
	}
	require.NoError(t, planRows.Err())
	require.Contains(t, planText.String(), "COVERING INDEX ix_grant_runtime")

	cache := newCache()
	f2 := newFixture(t, cache)
	f2.permission(t, "p1", "")
	f2.permission(t, "p2", "")
	f2.role(t, "r1")
	require.NoError(t, f2.a.SetPermissionGrants(ctx, "shop", perm.Role("r1"), []perm.Grant{
		{PermissionCode: "p1", Effect: perm.Allow},
		{PermissionCode: "p2", Effect: perm.Allow},
	}))
	uids := f2.permUIDs(t, "shop")

	_, err = f2.proxy.rawDB.ExecContext(ctx,
		"UPDATE auth_grant SET perm_uid = 99999 WHERE app_code = 'shop' AND subject = 'ROLE:r1' AND permission_code = 'p1'")
	require.NoError(t, err)
	require.NoError(t, cache.Del(ctx, testGRKey("shop", perm.Role("r1"))))
	ok, err = f2.r.CheckPermission(ctx, "shop", "p1", perm.Role("r1"))
	require.NoError(t, err)
	require.False(t, ok)

	require.NoError(t, f2.a.SetPermissionGrants(ctx, "shop", perm.Role("r1"), []perm.Grant{
		{PermissionCode: "p1", Effect: perm.Allow},
		{PermissionCode: "p2", Effect: perm.Allow},
	}))
	ok, err = f2.r.CheckPermission(ctx, "shop", "p1", perm.Role("r1"))
	require.NoError(t, err)
	require.True(t, ok)

	_, err = f2.proxy.rawDB.ExecContext(ctx,
		"UPDATE auth_grant SET perm_uid = 88888 WHERE app_code = 'shop' AND subject = 'ROLE:r1'")
	require.NoError(t, err)
	require.NoError(t, f2.a.SetPermissionGrants(ctx, "shop", perm.Role("r1"), []perm.Grant{
		{PermissionCode: "p1", Effect: perm.Allow},
		{PermissionCode: "p2", Effect: perm.Allow},
	}))
	for _, code := range []string{"p1", "p2"} {
		var savedUID uint64
		require.NoError(t, f2.proxy.rawDB.QueryRowContext(ctx,
			"SELECT perm_uid FROM auth_grant WHERE app_code = 'shop' AND subject = 'ROLE:r1' AND permission_code = ?",
			code,
		).Scan(&savedUID))
		require.Equal(t, uids[code], savedUID)
	}
	ok, err = f2.r.CheckPermission(ctx, "shop", "p2", perm.Role("r1"))
	require.NoError(t, err)
	require.True(t, ok)
}
