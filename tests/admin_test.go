package perm_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/welllog/perm"

	"github.com/stretchr/testify/require"
)

func (f *fixture) listRawDataScopes(t testing.TB, appCode, subject, ruleCode string) []string {
	t.Helper()
	rows, err := f.proxy.rawDB.QueryContext(ctx, "SELECT scope_id FROM auth_grant_data_scope WHERE app_code = ? AND subject = ? AND rule_code = ? ORDER BY scope_id ASC", appCode, subject, ruleCode)
	require.NoError(t, err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		require.NoError(t, rows.Scan(&s))
		out = append(out, s)
	}
	require.NoError(t, rows.Err())
	return out
}

func TestAdminUpdatesAndLists(t *testing.T) {
	f := newFixture(t, nil)
	f.role(t, "r")
	require.NoError(t, f.a.UpdateRole(ctx, "shop", perm.UpdateRoleInput{RoleCode: "r", RoleName: "renamed", Status: perm.Disabled}))

	briefs, err := f.a.ListRoleBriefs(ctx, "shop", false)
	require.NoError(t, err)
	require.Empty(t, briefs)

	page, err := f.a.ListRoles(ctx, "shop", perm.RoleListOptions{IncludeDisabled: true, Limit: 1})
	require.NoError(t, err)
	require.EqualValues(t, 1, page.Total)
	require.Equal(t, "renamed", page.Items[0].RoleName)

	apps, err := f.a.ListApps(ctx, perm.PageOptions{})
	require.NoError(t, err)
	require.Len(t, apps.Items, 1)

	require.NoError(t, f.a.UpdateApp(ctx, "shop", perm.UpdateAppInput{AppName: "new"}))
	app, err := f.a.GetApp(ctx, "shop")
	require.NoError(t, err)
	require.Equal(t, "new", app.AppName)

	require.NoError(t, f.a.CreatePermissionGroup(ctx, "shop", perm.CreatePermissionGroupInput{
		GroupCode: "orders",
		GroupName: "订单分组",
		SortOrder: 1,
	}))
	f.permission(t, "root", "orders")
	f.permission(t, "child", "orders")
	require.NoError(t, f.a.UpdatePermission(ctx, "shop", perm.UpdatePermissionInput{
		PermissionCode: "child",
		PermissionName: "new child",
		GroupCode:      "orders",
		SortOrder:      5,
	}))
	require.NoError(t, f.a.SetPermissionStatus(ctx, "shop", "root", perm.Disabled))

	groupView, err := f.a.GetPermissionGroupView(ctx, "shop")
	require.NoError(t, err)
	require.Len(t, groupView, 1)
	require.Equal(t, "orders", groupView[0].GroupCode)
	require.Len(t, groupView[0].Permissions, 1)
	require.Equal(t, "child", groupView[0].Permissions[0].PermissionCode)
	f.rule(t, "stores", perm.In)
	require.NoError(t, f.a.UpdateDataRule(ctx, "shop", perm.UpdateDataRuleInput{
		RuleCode: "stores",
		RuleName: "new rule",
	}))
	rules, err := f.a.ListDataRules(ctx, "shop", true)
	require.NoError(t, err)
	require.Len(t, rules, 1)
	require.Equal(t, "new rule", rules[0].RuleName)

	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "child", []string{"stores"}))
	links, err := f.a.GetPermissionDataRules(ctx, "shop", "child")
	require.NoError(t, err)
	require.Equal(t, []string{"stores"}, links)

	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.User("5"), "stores", perm.DataScopeIDs("a")))
	grant, err := f.a.GetDataScopes(ctx, "shop", perm.User("5"), "stores")
	require.NoError(t, err)
	require.Equal(t, perm.DataScopeGrant{All: false, IDs: []string{"a"}}, grant)

	require.NoError(t, f.a.DeleteDataRule(ctx, "shop", "stores"))
	links, err = f.a.GetPermissionDataRules(ctx, "shop", "child")
	require.NoError(t, err)
	require.Empty(t, links)
	grant, err = f.a.GetDataScopes(ctx, "shop", perm.User("5"), "stores")
	require.NoError(t, err)
	require.Equal(t, perm.DataScopeGrant{All: false, IDs: []string{}}, grant)

	f.resource(t, "child", perm.Field, "phone", `{"label":"old"}`)
	resInput := perm.UpdateResourceInput{
		PermissionCode: "child",
		ResourceType:   perm.Field,
		ResourceKey:    "phone",
		MetaInfo:       perm.ResourceMetaJSON(`{"label":"new"}`),
	}
	require.NoError(t, f.a.UpdateResource(ctx, "shop", resInput))
	require.NoError(t, f.a.SetFieldGrants(ctx, "shop", perm.User("5"), "child", perm.FieldAccess{"phone": perm.Read}))
	require.NoError(t, f.a.DeleteResource(ctx, "shop", perm.ResourceKey{
		PermissionCode: "child",
		ResourceType:   perm.Field,
		ResourceKey:    "phone",
	}))
	fields, err := f.a.GetFieldGrants(ctx, "shop", perm.User("5"), "child")
	require.NoError(t, err)
	require.Empty(t, fields)
}

func TestListRolesRequiresApplication(t *testing.T) {
	f := newFixture(t, nil)
	f.role(t, "shop-role")
	require.NoError(t, f.a.CreateApp(ctx, perm.CreateAppInput{AppCode: "other", AppName: "Other"}))
	require.NoError(t, f.a.CreateRole(ctx, "other", perm.CreateRoleInput{RoleCode: "other-role", RoleName: "Other role"}))

	page, err := f.a.ListRoles(ctx, "", perm.RoleListOptions{})
	require.ErrorIs(t, err, perm.ErrInvalid)
	require.Empty(t, page.Items)
	require.Zero(t, page.Total)

	page, err = f.a.ListRoles(ctx, "shop", perm.RoleListOptions{})
	require.NoError(t, err)
	require.EqualValues(t, 1, page.Total)
	require.Len(t, page.Items, 1)
	require.Equal(t, "shop-role", page.Items[0].RoleCode)
}

func TestMenuManagementAndPermissions(t *testing.T) {
	f := newFixture(t, newCache())
	f.permission(t, "orders:view", "")
	f.menu(t, "root", "")
	f.menu(t, "leaf", "root")
	require.NoError(t, f.a.UpdateMenu(ctx, "shop", perm.UpdateMenuInput{
		MenuCode:   "leaf",
		ParentCode: "root",
		MenuName:   "new",
		Meta:       perm.MenuMetaJSON(`{"path":"/new"}`),
	}))
	require.ErrorIs(t, f.a.MoveMenu(ctx, "shop", "root", "leaf", 0), perm.ErrInvalid)
	require.ErrorIs(t, f.a.DeleteMenu(ctx, "shop", "root", perm.DeleteOptions{}), perm.ErrProtected)

	require.NoError(t, f.a.SetMenuPermissions(ctx, "shop", "leaf", []string{"orders:view"}))
	f.grant(t, perm.User("5"), "orders:view", perm.Allow)
	f.role(t, "denied")
	f.grant(t, perm.Role("denied"), "orders:view", perm.Deny)

	tree, err := f.r.GetMenuTree(ctx, "shop", perm.User("5"), perm.Role("denied"))
	require.NoError(t, err)
	require.Empty(t, tree)

	tree, err = f.r.GetMenuTree(ctx, "shop", perm.User("5"))
	require.NoError(t, err)
	require.Len(t, tree, 1)
	require.Equal(t, "root", tree[0].MenuCode)
	require.Len(t, tree[0].Children, 1)
	require.Equal(t, "leaf", tree[0].Children[0].MenuCode)

	tree, err = f.a.GetMenuTree(ctx, "shop")
	require.NoError(t, err)
	require.Len(t, tree[0].Children, 1)

	links, err := f.a.ListMenuPermissions(ctx, "shop")
	require.NoError(t, err)
	require.Equal(t, []perm.MenuPermission{{MenuCode: "leaf", PermissionCode: "orders:view"}}, links)

	require.NoError(t, f.a.DeleteMenu(ctx, "shop", "root", perm.DeleteOptions{Force: true}))
	links, err = f.a.ListMenuPermissions(ctx, "shop")
	require.NoError(t, err)
	require.Empty(t, links)
}

func TestCachedResponsesAreOwnedByCaller(t *testing.T) {
	f := newFixture(t, newCache())
	f.permission(t, "p", "")
	f.grant(t, perm.User("5"), "p", perm.Allow)
	require.NoError(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
		MenuCode: "page",
		MenuName: "页面",
		Meta:     perm.MenuMetaJSON(`{"x":1}`),
	}))
	require.NoError(t, f.a.SetMenuPermissions(ctx, "shop", "page", []string{"p"}))
	f.resource(t, "p", perm.Button, "edit", `{"label":"edit"}`)

	tree, err := f.r.GetMenuTree(ctx, "shop", perm.User("5"))
	require.NoError(t, err)
	tree[0].Meta[0] = '!'

	resources, err := f.r.GetResources(ctx, "shop", nil, perm.User("5"))
	require.NoError(t, err)
	resources[0].MetaInfo[0] = '!'

	tree, err = f.r.GetMenuTree(ctx, "shop", perm.User("5"))
	require.NoError(t, err)
	require.True(t, json.Valid(tree[0].Meta))

	resources, err = f.r.GetResources(ctx, "shop", nil, perm.User("5"))
	require.NoError(t, err)
	require.True(t, json.Valid(resources[0].MetaInfo))
}

func TestMenuMetaEmbeddingAndValidation(t *testing.T) {
	type appMenuMeta struct {
		perm.MenuMeta
		KeepAlive bool   `json:"keep_alive,omitempty"`
		Badge     string `json:"badge,omitempty"`
	}

	f := newFixture(t, newCache())
	f.permission(t, "orders:view", "")
	f.grant(t, perm.User("5"), "orders:view", perm.Allow)

	for _, badMeta := range []perm.MenuMetaJSON{
		perm.MenuMetaJSON(`[1,2,3]`),
		perm.MenuMetaJSON(`"hello"`),
		perm.MenuMetaJSON(`123`),
		perm.MenuMetaJSON(`{broken`),
	} {
		err := f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
			MenuCode: "bad",
			MenuName: "非法",
			Meta:     badMeta,
		})
		require.ErrorIs(t, err, perm.ErrInvalid)
	}
	hugeMeta := make(perm.MenuMetaJSON, 0, perm.MaxMenuMetaBytes+16)
	hugeMeta = append(hugeMeta, `{"a":"`...)
	for range perm.MaxMenuMetaBytes {
		hugeMeta = append(hugeMeta, 'x')
	}
	hugeMeta = append(hugeMeta, `"}`...)
	require.ErrorIs(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
		MenuCode: "huge",
		MenuName: "超大",
		Meta:     hugeMeta,
	}), perm.ErrInvalid)

	dirMeta, err := perm.EncodeMenuMeta(appMenuMeta{
		MenuMeta: perm.MenuMeta{Icon: "shopping-cart"},
	})
	require.NoError(t, err)
	detailMeta, err := perm.EncodeMenuMeta(appMenuMeta{
		MenuMeta: perm.MenuMeta{
			Path:      "/orders/:id",
			Component: "views/order/detail.vue",
			Redirect:  "/orders",
			Hidden:    true,
		},
		KeepAlive: true,
		Badge:     "beta",
	})
	require.NoError(t, err)

	require.NoError(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
		MenuCode:  "order_dir",
		MenuName:  "订单管理",
		SortOrder: 1,
		Meta:      dirMeta,
	}))
	require.NoError(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
		MenuCode:   "order_detail",
		ParentCode: "order_dir",
		MenuName:   "订单详情",
		SortOrder:  2,
		Meta:       detailMeta,
	}))
	require.NoError(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
		MenuCode: "empty_meta",
		MenuName: "空元数据公共页",
		IsPublic: true,
		Meta:     perm.MenuMetaJSON(" null "),
	}))
	require.NoError(t, f.a.SetMenuPermissions(ctx, "shop", "order_detail", []string{"orders:view"}))

	rawTree, err := f.r.GetMenuTree(ctx, "shop", perm.User("5"))
	require.NoError(t, err)
	typedTree, err := perm.DecodeMenuTree[appMenuMeta](rawTree)
	require.NoError(t, err)
	require.Len(t, typedTree, 2)

	require.Equal(t, "empty_meta", typedTree[0].MenuCode)
	require.Equal(t, appMenuMeta{}, typedTree[0].Meta)

	require.Equal(t, "order_dir", typedTree[1].MenuCode)
	require.Equal(t, "shopping-cart", typedTree[1].Meta.Icon)
	require.False(t, typedTree[1].Meta.Hidden)
	require.Len(t, typedTree[1].Children, 1)

	leaf := typedTree[1].Children[0]
	require.Equal(t, "order_detail", leaf.MenuCode)
	require.Equal(t, "/orders/:id", leaf.Meta.Path)
	require.Equal(t, "views/order/detail.vue", leaf.Meta.Component)
	require.Equal(t, "/orders", leaf.Meta.Redirect)
	require.True(t, leaf.Meta.Hidden)
	require.True(t, leaf.Meta.KeepAlive)
	require.Equal(t, "beta", leaf.Meta.Badge)

	require.JSONEq(t, `{
		"path": "/orders/:id",
		"component": "views/order/detail.vue",
		"redirect": "/orders",
		"hidden": true,
		"keep_alive": true,
		"badge": "beta"
	}`, string(rawTree[1].Children[0].Meta))
}

func TestSetDataScopesAllAndValidation(t *testing.T) {
	f := newFixture(t, nil)
	f.rule(t, "stores", perm.In)
	user := perm.User("5")

	require.ErrorIs(t, f.a.SetDataScopes(ctx, "shop", user, "stores", perm.DataScopeIDs("*")), perm.ErrInvalid)
	require.ErrorIs(t, f.a.SetDataScopes(ctx, "shop", user, "stores", perm.DataScopeIDs("s1", "*")), perm.ErrInvalid)
	require.ErrorIs(t, f.a.SetDataScopes(ctx, "shop", user, "stores", perm.DataScopeIDs(" s1 ")), perm.ErrInvalid)
	require.ErrorIs(t, f.a.SetDataScopes(ctx, "shop", user, "stores", perm.DataScopeIDs("")), perm.ErrInvalid)
	require.ErrorIs(t, f.a.SetDataScopes(ctx, "shop", user, "stores", perm.DataScopeGrant{All: true, IDs: []string{"s1"}}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.SetDataScopes(ctx, "shop", user, "stores", perm.DataScopeGrant{All: true, IDs: []string{"*"}}), perm.ErrInvalid)

	require.NoError(t, f.a.SetDataScopes(ctx, "shop", user, "stores", perm.DataScopeIDs("s2", "s1", "s2")))
	got, err := f.a.GetDataScopes(ctx, "shop", user, "stores")
	require.NoError(t, err)
	require.Equal(t, perm.DataScopeGrant{All: false, IDs: []string{"s1", "s2"}}, got)
	require.Equal(t, []string{"s1", "s2"}, f.listRawDataScopes(t, "shop", user.String(), "stores"))

	require.NoError(t, f.a.SetDataScopes(ctx, "shop", user, "stores", perm.AllDataScope()))
	require.Equal(t, []string{"*"}, f.listRawDataScopes(t, "shop", user.String(), "stores"))

	got, err = f.a.GetDataScopes(ctx, "shop", user, "stores")
	require.NoError(t, err)
	require.Equal(t, perm.DataScopeGrant{All: true, IDs: []string{}}, got)

	require.NoError(t, f.a.SetDataScopes(ctx, "shop", user, "stores", got))

	runtimeScope, err := f.r.NewSession("shop", user).GlobalData("stores").Scope(ctx)
	require.NoError(t, err)
	require.True(t, runtimeScope.All)
	require.Empty(t, runtimeScope.IDs)

	require.NoError(t, f.a.SetDataScopes(ctx, "shop", user, "stores", perm.DataScopeIDs("s3")))
	require.Equal(t, []string{"s3"}, f.listRawDataScopes(t, "shop", user.String(), "stores"))

	got, err = f.a.GetDataScopes(ctx, "shop", user, "stores")
	require.NoError(t, err)
	require.Equal(t, perm.DataScopeGrant{All: false, IDs: []string{"s3"}}, got)

	require.NoError(t, f.a.SetDataScopes(ctx, "shop", user, "stores", perm.DataScopeGrant{}))
	require.Empty(t, f.listRawDataScopes(t, "shop", user.String(), "stores"))

	_, err = f.proxy.rawDB.ExecContext(ctx,
		`INSERT INTO auth_grant_data_scope (app_code, subject, rule_code, scope_id, created_at, updated_at) VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP), (?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
		"shop", user.String(), "stores", "*",
		"shop", user.String(), "stores", "s1",
	)
	require.NoError(t, err)
	got, err = f.a.GetDataScopes(ctx, "shop", user, "stores")
	require.NoError(t, err)
	require.Equal(t, perm.DataScopeGrant{All: true, IDs: []string{}}, got)
}

func TestAdminReadExtensionsAndRoleUserBatch(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache)

	require.NoError(t, f.a.CreateApp(ctx, perm.CreateAppInput{AppCode: "other", AppName: "其他应用"}))
	require.NoError(t, f.a.CreateRole(ctx, "other", perm.CreateRoleInput{RoleCode: "mgr_100%", RoleName: "他应用店长"}))
	require.NoError(t, f.a.CreatePermission(ctx, "other", perm.CreatePermissionInput{PermissionCode: "p_other", PermissionName: "他应用权限"}))
	require.NoError(t, f.a.CreateResource(ctx, "other", perm.CreateResourceInput{PermissionCode: "p_other", ResourceType: perm.Field, ResourceKey: "other_f"}))
	require.NoError(t, f.a.CreateDataRule(ctx, "other", perm.CreateDataRuleInput{RuleCode: "r_other", RuleName: "他应用规则", ScopeType: "STORE", ExpressionType: perm.In}))
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "other", "p_other", []string{"r_other"}))
	require.NoError(t, f.a.SetDataScopes(ctx, "other", perm.User("u1"), "r_other", perm.DataScopeIDs("other-s1")))
	require.NoError(t, f.a.SetFieldGrants(ctx, "other", perm.User("u1"), "p_other", perm.FieldAccess{"other_f": perm.Read}))

	require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "Admin_Ops", RoleName: "运营管理员", Description: "ops"}))
	require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "mgr_100%", RoleName: "100%店长_A!1"}))
	require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "mgr_x00z", RoleName: "普通店长"}))
	require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "root_super", RoleName: "系统超管", IsSuper: true}))
	require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "legacy_off", RoleName: "已停用旧角色", Status: perm.Disabled}))

	_, err := f.a.GetRole(ctx, "", "Admin_Ops")
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = f.a.GetRole(ctx, "shop", "")
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = f.a.GetRole(ctx, "shop", "missing")
	require.ErrorIs(t, err, perm.ErrNotFound)

	f.permission(t, "orders:view", "")
	f.permission(t, "orders:export", "")
	f.grant(t, perm.Role("Admin_Ops"), "orders:view", perm.Allow)

	emptyUsers, err := f.a.ListRoleUserIDs(ctx, "shop", "Admin_Ops")
	require.NoError(t, err)
	require.NotNil(t, emptyUsers)
	require.Empty(t, emptyUsers)
	_, err = f.a.ListRoleUserIDs(ctx, "shop", "missing")
	require.ErrorIs(t, err, perm.ErrNotFound)

	require.ErrorIs(t, f.a.AddRoleUsers(ctx, "", "Admin_Ops", []string{"u1"}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.AddRoleUsers(ctx, "shop", "", []string{"u1"}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.AddRoleUsers(ctx, "shop", "Admin_Ops", []string{"u1", ""}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.AddRoleUsers(ctx, "shop", "missing", []string{"u1"}), perm.ErrNotFound)
	require.ErrorIs(t, f.a.RemoveRoleUsers(ctx, "shop", "missing", []string{"u1"}), perm.ErrNotFound)
	require.ErrorIs(t, f.a.RemoveRoleUsers(ctx, "shop", "Admin_Ops", []string{"u1", ""}), perm.ErrInvalid)

	readsBefore := f.proxy.totalReads.Load()
	require.NoError(t, f.a.AddRoleUsers(ctx, "shop", "Admin_Ops", nil))
	require.NoError(t, f.a.RemoveRoleUsers(ctx, "shop", "Admin_Ops", nil))
	require.Equal(t, readsBefore, f.proxy.totalReads.Load())

	for _, uid := range []string{"u1", "u2", "u3"} {
		ok, checkErr := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User(uid))
		require.NoError(t, checkErr)
		require.False(t, ok)
	}
	revBefore := f.appRevision(t, "shop")

	require.NoError(t, f.a.AddRoleUsers(ctx, "shop", "Admin_Ops", []string{"u2", "u1", "u2"}))
	require.NoError(t, f.a.AddRoleUsers(ctx, "shop", "Admin_Ops", []string{"u1", "u3"}))
	require.NoError(t, f.a.AddRoleUsers(ctx, "shop", "legacy_off", []string{"u9"}))

	revAfter := f.appRevision(t, "shop")
	require.Equal(t, revBefore, revAfter)

	for _, uid := range []string{"u1", "u2", "u3"} {
		ok, checkErr := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User(uid))
		require.NoError(t, checkErr)
		require.True(t, ok)
	}

	userIDs, err := f.a.ListRoleUserIDs(ctx, "shop", "Admin_Ops")
	require.NoError(t, err)
	require.Equal(t, []string{"u1", "u2", "u3"}, userIDs)

	disabledRole, err := f.a.GetRole(ctx, "shop", "legacy_off")
	require.NoError(t, err)
	require.Equal(t, perm.Disabled, disabledRole.Status)
	require.EqualValues(t, 1, disabledRole.BoundUserCount)
	disabledUsers, err := f.a.ListRoleUserIDs(ctx, "shop", "legacy_off")
	require.NoError(t, err)
	require.Equal(t, []string{"u9"}, disabledUsers)

	roleInfo, err := f.a.GetRole(ctx, "shop", "Admin_Ops")
	require.NoError(t, err)
	require.Equal(t, "运营管理员", roleInfo.RoleName)
	require.Equal(t, "ops", roleInfo.Description)
	require.False(t, roleInfo.IsSuper)
	require.EqualValues(t, 3, roleInfo.BoundUserCount)

	require.NoError(t, f.a.RemoveRoleUsers(ctx, "shop", "Admin_Ops", []string{"u2", "not_bound", "u2"}))
	userIDs, err = f.a.ListRoleUserIDs(ctx, "shop", "Admin_Ops")
	require.NoError(t, err)
	require.Equal(t, []string{"u1", "u3"}, userIDs)

	okU1, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, okU1)
	okU2, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u2"))
	require.NoError(t, err)
	require.False(t, okU2)

	cache.mu.Lock()
	cache.failDel = true
	cache.mu.Unlock()
	err = f.a.AddRoleUsers(ctx, "shop", "Admin_Ops", []string{"u2", "u4"})
	var syncErr *perm.CacheSyncError
	require.ErrorAs(t, err, &syncErr)
	require.ErrorIs(t, err, perm.ErrCacheUnavailable)
	require.Contains(t, syncErr.Error(), "revision_pending=false")
	require.Contains(t, syncErr.Error(), "pending_keys=2")
	cache.mu.Lock()
	cache.failDel = false
	cache.mu.Unlock()
	require.NoError(t, f.c.RecoverCacheSync(ctx, err))
	okU2, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u2"))
	require.NoError(t, err)
	require.True(t, okU2)
	require.NoError(t, f.a.RemoveRoleUsers(ctx, "shop", "Admin_Ops", []string{"u2", "u4"}))

	_, err = f.a.ListRoles(ctx, "shop", perm.RoleListOptions{Status: "bad"})
	require.ErrorIs(t, err, perm.ErrInvalid)

	page, err := f.a.ListRoles(ctx, "shop", perm.RoleListOptions{})
	require.NoError(t, err)
	require.EqualValues(t, 4, page.Total)

	onlyDisabled, err := f.a.ListRoles(ctx, "shop", perm.RoleListOptions{Status: perm.Disabled})
	require.NoError(t, err)
	require.EqualValues(t, 1, onlyDisabled.Total)
	require.Len(t, onlyDisabled.Items, 1)
	require.Equal(t, "legacy_off", onlyDisabled.Items[0].RoleCode)
	require.EqualValues(t, 1, onlyDisabled.Items[0].BoundUserCount)

	onlyEnabled, err := f.a.ListRoles(ctx, "shop", perm.RoleListOptions{IncludeDisabled: true, Status: perm.Enabled})
	require.NoError(t, err)
	require.EqualValues(t, 4, onlyEnabled.Total)

	isSuperTrue, isSuperFalse := true, false
	superPage, err := f.a.ListRoles(ctx, "shop", perm.RoleListOptions{IsSuper: &isSuperTrue})
	require.NoError(t, err)
	require.EqualValues(t, 1, superPage.Total)
	require.Equal(t, "root_super", superPage.Items[0].RoleCode)

	normalDisabled, err := f.a.ListRoles(ctx, "shop", perm.RoleListOptions{IncludeDisabled: true, IsSuper: &isSuperFalse})
	require.NoError(t, err)
	require.EqualValues(t, 4, normalDisabled.Total)

	kwCode, err := f.a.ListRoles(ctx, "shop", perm.RoleListOptions{Keyword: "  Admin_Ops "})
	require.NoError(t, err)
	require.EqualValues(t, 1, kwCode.Total)
	require.Equal(t, "Admin_Ops", kwCode.Items[0].RoleCode)
	require.EqualValues(t, 2, kwCode.Items[0].BoundUserCount)

	kwWildcard, err := f.a.ListRoles(ctx, "shop", perm.RoleListOptions{Keyword: "mgr_%z"})
	require.NoError(t, err)
	require.EqualValues(t, 1, kwWildcard.Total)
	require.Equal(t, "mgr_x00z", kwWildcard.Items[0].RoleCode)

	kwNameSub, err := f.a.ListRoles(ctx, "shop", perm.RoleListOptions{Keyword: "A!1"})
	require.NoError(t, err)
	require.EqualValues(t, 1, kwNameSub.Total)
	require.Equal(t, "mgr_100%", kwNameSub.Items[0].RoleCode)

	kwChinese, err := f.a.ListRoles(ctx, "shop", perm.RoleListOptions{Keyword: "店长"})
	require.NoError(t, err)
	require.EqualValues(t, 2, kwChinese.Total)

	f.resource(t, "orders:view", perm.API, "GET /orders", "")
	f.resource(t, "orders:view", perm.Field, "phone", "")
	f.resource(t, "orders:view", perm.Field, "amount", "")
	f.resource(t, "orders:export", perm.Button, "btn_export", "")
	f.resource(t, "orders:export", perm.Field, "cost", "")
	require.NoError(t, f.a.SetResourceStatus(ctx, "shop", perm.ResourceKey{
		PermissionCode: "orders:view",
		ResourceType:   perm.Field,
		ResourceKey:    "amount",
	}, perm.Disabled))

	_, err = f.a.ListAppResources(ctx, "", perm.ResourceFilter{})
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = f.a.ListAppResources(ctx, "shop", perm.ResourceFilter{PermissionCode: " bad "})
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = f.a.ListAppResources(ctx, "shop", perm.ResourceFilter{ResourceType: "UNKNOWN"})
	require.ErrorIs(t, err, perm.ErrInvalid)

	byPerm, err := f.a.ListAppResources(ctx, "shop", perm.ResourceFilter{PermissionCode: "orders:view"})
	require.NoError(t, err)
	require.Len(t, byPerm, 3)

	allRes, err := f.a.ListAppResources(ctx, "shop", perm.ResourceFilter{})
	require.NoError(t, err)
	require.Len(t, allRes, 5)
	require.Equal(t, "orders:export", allRes[0].PermissionCode)
	require.Equal(t, perm.Button, allRes[0].ResourceType)
	require.Equal(t, "orders:export", allRes[1].PermissionCode)
	require.Equal(t, perm.Field, allRes[1].ResourceType)

	enabledFields, err := f.a.ListAppResources(ctx, "shop", perm.ResourceFilter{ResourceType: perm.Field, EnabledOnly: true})
	require.NoError(t, err)
	require.Len(t, enabledFields, 2)
	require.Equal(t, "cost", enabledFields[0].ResourceKey)
	require.Equal(t, "phone", enabledFields[1].ResourceKey)

	f.rule(t, "stores", perm.In)
	f.rule(t, "regions", perm.In)
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "orders:view", []string{"stores", "regions"}))
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "orders:export", []string{"stores"}))

	_, err = f.a.ListPermissionDataRules(ctx, "")
	require.ErrorIs(t, err, perm.ErrInvalid)
	pdrLinks, err := f.a.ListPermissionDataRules(ctx, "shop")
	require.NoError(t, err)
	require.Equal(t, []perm.PermissionDataRule{
		{PermissionCode: "orders:export", RuleCode: "stores"},
		{PermissionCode: "orders:view", RuleCode: "regions"},
		{PermissionCode: "orders:view", RuleCode: "stores"},
	}, pdrLinks)
	rawPDR, err := json.Marshal(pdrLinks[0])
	require.NoError(t, err)
	require.JSONEq(t, `{"permission_code":"orders:export","rule_code":"stores"}`, string(rawPDR))

	_, err = f.a.ListDataScopes(ctx, "", perm.User("u1"))
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = f.a.ListDataScopes(ctx, "shop", perm.Sub("", "bad"))
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = f.a.ListFieldGrants(ctx, "", perm.User("u1"))
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = f.a.ListFieldGrants(ctx, "shop", perm.Sub("", "bad"))
	require.ErrorIs(t, err, perm.ErrInvalid)

	emptyScopes, err := f.a.ListDataScopes(ctx, "shop", perm.User("nobody"))
	require.NoError(t, err)
	require.NotNil(t, emptyScopes)
	require.Empty(t, emptyScopes)

	emptyFields, err := f.a.ListFieldGrants(ctx, "shop", perm.User("nobody"))
	require.NoError(t, err)
	require.NotNil(t, emptyFields)
	require.Empty(t, emptyFields)

	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.User("u1"), "stores", perm.DataScopeIDs("s2", "s1")))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.User("u1"), "regions", perm.AllDataScope()))
	scopes, err := f.a.ListDataScopes(ctx, "shop", perm.User("u1"))
	require.NoError(t, err)
	require.Equal(t, map[string]perm.DataScopeGrant{
		"stores":  {All: false, IDs: []string{"s1", "s2"}},
		"regions": {All: true, IDs: []string{}},
	}, scopes)

	_, err = f.proxy.rawDB.ExecContext(ctx,
		`INSERT INTO auth_grant_data_scope (app_code, subject, rule_code, scope_id, created_at, updated_at) VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
		"shop", perm.User("u1").String(), "stores", "*",
	)
	require.NoError(t, err)
	scopes, err = f.a.ListDataScopes(ctx, "shop", perm.User("u1"))
	require.NoError(t, err)
	require.Equal(t, perm.DataScopeGrant{All: true, IDs: []string{}}, scopes["stores"])

	require.NoError(t, f.a.SetFieldGrants(ctx, "shop", perm.User("u1"), "orders:view", perm.FieldAccess{
		"phone":  perm.Mask,
		"amount": perm.FieldDeny,
	}))
	require.NoError(t, f.a.SetFieldGrants(ctx, "shop", perm.User("u1"), "orders:export", perm.FieldAccess{
		"cost": perm.Write,
	}))
	fieldMap, err := f.a.ListFieldGrants(ctx, "shop", perm.User("u1"))
	require.NoError(t, err)
	require.Equal(t, map[string]perm.FieldAccess{
		"orders:view":   {"phone": perm.Mask, "amount": perm.FieldDeny},
		"orders:export": {"cost": perm.Write},
	}, fieldMap)
}

func TestListUserRolesSkipsDanglingRoles(t *testing.T) {
	f := newFixture(t, nil)
	f.role(t, "valid_role")
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"valid_role"}))

	_, err := f.proxy.rawDB.ExecContext(ctx,
		`INSERT INTO auth_user_role (app_code, user_id, role_code, created_at, updated_at) VALUES (?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
		"shop", "u1", "ghost_role",
	)
	require.NoError(t, err)

	roleMap, err := f.a.ListUserRoles(ctx, "shop", []string{"u1"})
	require.NoError(t, err)
	require.Len(t, roleMap["u1"], 1)
	require.Equal(t, "valid_role", roleMap["u1"][0].RoleCode)
	require.Equal(t, perm.Enabled, roleMap["u1"][0].Status)
}

func TestResourceLightValidationAndNoOpUpdateSkip(t *testing.T) {
	f := newFixture(t, newCache())
	f.permission(t, "p1", "")
	f.permission(t, "p2", "")

	resourceSelectSQLs := func() []string {
		var out []string
		for _, e := range f.proxy.entries() {
			if !e.isExec && strings.Contains(e.query, "auth_permission_resource") {
				out = append(out, e.query)
			}
		}
		return out
	}

	f.proxy.resetCounts()
	require.NoError(t, f.a.CreateResource(ctx, "shop", perm.CreateResourceInput{
		PermissionCode: "p1",
		ResourceType:   perm.API,
		ResourceKey:    "GET /orders/{id}",
		Description:    "订单详情",
	}))
	resSQLs := resourceSelectSQLs()
	require.Len(t, resSQLs, 1)
	require.NotContains(t, resSQLs[0], "meta_info")

	f.proxy.resetCounts()
	require.NoError(t, f.a.CreateResource(ctx, "shop", perm.CreateResourceInput{
		PermissionCode: "p2",
		ResourceType:   perm.API,
		ResourceKey:    "GET /orders/{id}",
	}))
	resSQLs = resourceSelectSQLs()
	require.Len(t, resSQLs, 1)
	require.NotContains(t, resSQLs[0], "meta_info")

	require.ErrorIs(t, f.a.CreateResource(ctx, "shop", perm.CreateResourceInput{
		PermissionCode: "p2",
		ResourceType:   perm.API,
		ResourceKey:    "GET /orders/{orderId}",
	}), perm.ErrInvalid)

	revBefore := f.appRevision(t, "shop")
	f.proxy.resetCounts()
	require.NoError(t, f.a.UpdateResource(ctx, "shop", perm.UpdateResourceInput{
		PermissionCode: "p1",
		ResourceType:   perm.API,
		ResourceKey:    "GET /orders/{id}",
		Description:    "订单详情",
	}))
	revAfter := f.appRevision(t, "shop")
	require.Equal(t, revBefore, revAfter)
	require.Zero(t, f.proxy.totalWrites.Load())

	f.proxy.resetCounts()
	require.NoError(t, f.a.UpdateResource(ctx, "shop", perm.UpdateResourceInput{
		PermissionCode: "p1",
		ResourceType:   perm.API,
		ResourceKey:    "GET /orders/{id}",
		Description:    "订单详情V2",
	}))
	resSQLs = resourceSelectSQLs()
	require.Len(t, resSQLs, 1)
	require.Contains(t, resSQLs[0], "resource_key =")

	require.NoError(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
		MenuCode: "m1", MenuName: "首页", IsPublic: true, SortOrder: 1,
	}))
	require.NoError(t, f.a.CreateDataRule(ctx, "shop", perm.CreateDataRuleInput{
		RuleCode: "stores", RuleName: "门店", ScopeType: "STORE", ExpressionType: perm.In, Description: "desc",
	}))
	revBefore = f.appRevision(t, "shop")
	f.proxy.resetCounts()
	require.NoError(t, f.a.UpdateMenu(ctx, "shop", perm.UpdateMenuInput{
		MenuCode: "m1", MenuName: "首页", IsPublic: true, SortOrder: 1,
	}))
	require.NoError(t, f.a.UpdateDataRule(ctx, "shop", perm.UpdateDataRuleInput{
		RuleCode: "stores", RuleName: "门店", Description: "desc",
	}))
	revAfter = f.appRevision(t, "shop")
	require.Equal(t, revBefore, revAfter)
	require.Zero(t, f.proxy.totalWrites.Load())
}

func TestRoleGrantsSkipSharedLock(t *testing.T) {
	f := newFixture(t, nil)
	f.permission(t, "orders:view", "")
	f.resource(t, "orders:view", perm.Field, "phone", "")
	f.rule(t, "stores", perm.In)
	f.role(t, "mgr")
	require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "super", RoleName: "超管", IsSuper: true}))

	f.proxy.resetCounts()
	require.NoError(t, f.a.AddPermissionGrants(ctx, "shop", perm.Role("mgr"), []perm.Grant{
		{PermissionCode: "orders:view", Effect: perm.Allow},
	}))
	require.Zero(t, f.proxy.roleShareLockCalls.Load())

	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("mgr"), "stores", perm.DataScopeIDs("s1")))
	require.Zero(t, f.proxy.roleShareLockCalls.Load())

	require.NoError(t, f.a.SetFieldGrants(ctx, "shop", perm.Role("mgr"), "orders:view", perm.FieldAccess{"phone": perm.Read}))
	require.Zero(t, f.proxy.roleShareLockCalls.Load())

	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"mgr"}))
	require.Zero(t, f.proxy.roleShareLockCalls.Load())

	require.NoError(t, f.a.AddUserRoles(ctx, "shop", "u2", []string{"mgr"}))
	require.Zero(t, f.proxy.roleShareLockCalls.Load())

	require.NoError(t, f.a.AddRoleUsers(ctx, "shop", "mgr", []string{"u3"}))
	require.Zero(t, f.proxy.roleShareLockCalls.Load())

	require.ErrorIs(t, f.a.AddPermissionGrants(ctx, "shop", perm.Role("super"), []perm.Grant{
		{PermissionCode: "orders:view", Effect: perm.Allow},
	}), perm.ErrProtected)
	require.ErrorIs(t, f.a.SetDataScopes(ctx, "shop", perm.Role("missing_role"), "stores", perm.DataScopeIDs("s1")), perm.ErrNotFound)
	require.ErrorIs(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"missing_role"}), perm.ErrNotFound)
	require.ErrorIs(t, f.a.AddRoleUsers(ctx, "shop", "missing_role", []string{"u1"}), perm.ErrNotFound)
	require.Zero(t, f.proxy.roleShareLockCalls.Load())
}

func TestUpdateMetaJSONEqualPreservesInt64Precision(t *testing.T) {
	f := newFixture(t, nil)
	f.permission(t, "orders:view", "")
	require.NoError(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
		MenuCode: "m1",
		MenuName: "菜单",
		Meta:     perm.MenuMetaJSON(`{"id":9007199254740992,"flag":true}`),
	}))
	require.NoError(t, f.a.CreateResource(ctx, "shop", perm.CreateResourceInput{
		PermissionCode: "orders:view",
		ResourceType:   perm.Button,
		ResourceKey:    "btn_export",
		MetaInfo:       perm.ResourceMetaJSON(`{"snowflake":9007199254740992}`),
	}))

	revBefore := f.appRevision(t, "shop")
	f.proxy.resetCounts()
	require.NoError(t, f.a.UpdateMenu(ctx, "shop", perm.UpdateMenuInput{
		MenuCode: "m1",
		MenuName: "菜单",
		Meta:     perm.MenuMetaJSON(`{"flag":true,"id":9007199254740992}`),
	}))
	revAfter := f.appRevision(t, "shop")
	require.Equal(t, revBefore, revAfter)
	require.Zero(t, f.proxy.totalWrites.Load())

	require.NoError(t, f.a.UpdateMenu(ctx, "shop", perm.UpdateMenuInput{
		MenuCode: "m1",
		MenuName: "菜单",
		Meta:     perm.MenuMetaJSON(`{"id":9007199254740993,"flag":true}`),
	}))
	require.NoError(t, f.a.UpdateResource(ctx, "shop", perm.UpdateResourceInput{
		PermissionCode: "orders:view",
		ResourceType:   perm.Button,
		ResourceKey:    "btn_export",
		MetaInfo:       perm.ResourceMetaJSON(`{"snowflake":9007199254740993}`),
	}))
	revAfter = f.appRevision(t, "shop")
	require.Equal(t, revBefore+2, revAfter)

	menus, err := f.a.ListMenus(ctx, "shop", true)
	require.NoError(t, err)
	require.Len(t, menus, 1)
	require.Contains(t, string(menus[0].Meta), "9007199254740993")

	res, err := f.a.ListResources(ctx, "shop", "orders:view")
	require.NoError(t, err)
	require.Len(t, res, 1)
	require.Contains(t, string(res[0].MetaInfo), "9007199254740993")
}

func TestSubjectTypeValidationMaxLenAndUnicodeSpace(t *testing.T) {
	f := newFixture(t, nil)
	f.permission(t, "orders:view", "")

	badSubjects := []perm.Subject{
		perm.Sub(strings.Repeat("T", 33), "1"),
		perm.Sub("\u3000DEPT", "1"),
		perm.Sub("DEPT\u3000", "1"),
		perm.Sub("DE\u00a0PT", "1"),
	}
	for _, sub := range badSubjects {
		require.False(t, sub.Valid())
		require.ErrorIs(t, f.a.AddPermissionGrants(ctx, "shop", sub, []perm.Grant{
			{PermissionCode: "orders:view", Effect: perm.Allow},
		}), perm.ErrInvalid)
		require.ErrorIs(t, f.a.SetSubjectType(ctx, "shop", perm.SubjectTypeInput{
			SubjectType: sub.Type(),
			Contributor: perm.Principal,
		}), perm.ErrInvalid)
		_, err := f.r.CheckPermission(ctx, "shop", "orders:view", sub)
		require.ErrorIs(t, err, perm.ErrInvalid)
	}
}

func TestAdminListStableOrdering(t *testing.T) {
	f := newFixture(t, nil)

	for _, st := range []string{"ZONE", "DEPT", "ORG"} {
		require.NoError(t, f.a.SetSubjectType(ctx, "shop", perm.SubjectTypeInput{
			SubjectType: st,
			Contributor: perm.Principal,
		}))
	}
	require.NoError(t, f.a.SetSubjectType(ctx, "shop", perm.SubjectTypeInput{
		SubjectType: "DEPT",
		Contributor: perm.Qualified,
	}))
	types, err := f.a.ListSubjectTypes(ctx, "shop")
	require.NoError(t, err)
	require.Len(t, types, 3)
	require.Equal(t, []string{"DEPT", "ORG", "ZONE"}, []string{types[0].SubjectType, types[1].SubjectType, types[2].SubjectType})

	for _, m := range []perm.CreateMenuInput{
		{MenuCode: "m_z", MenuName: "Z", SortOrder: 2},
		{MenuCode: "m_b", MenuName: "B", SortOrder: 1},
		{MenuCode: "m_a", MenuName: "A", SortOrder: 1},
	} {
		require.NoError(t, f.a.CreateMenu(ctx, "shop", m))
	}
	menus, err := f.a.ListMenus(ctx, "shop", true)
	require.NoError(t, err)
	require.Len(t, menus, 3)
	require.Equal(t, []string{"m_a", "m_b", "m_z"}, []string{menus[0].MenuCode, menus[1].MenuCode, menus[2].MenuCode})

	for _, code := range []string{"r_z", "r_a", "r_m"} {
		f.rule(t, code, perm.In)
	}
	rules, err := f.a.ListDataRules(ctx, "shop", true)
	require.NoError(t, err)
	require.Len(t, rules, 3)
	require.Equal(t, []string{"r_a", "r_m", "r_z"}, []string{rules[0].RuleCode, rules[1].RuleCode, rules[2].RuleCode})
}

func TestAdminParentCodeAndKeywordPrecheck(t *testing.T) {
	f := newFixture(t, nil)

	badParent := "bad\x00parent"
	overParent := strings.Repeat("p", 65)

	for _, bp := range []string{badParent, overParent, " leading"} {
		f.proxy.resetCounts()
		require.ErrorIs(t, f.a.CreatePermission(ctx, "shop", perm.CreatePermissionInput{
			PermissionCode: "p1",
			PermissionName: "P1",
			GroupCode:      bp,
		}), perm.ErrInvalid)
		require.ErrorIs(t, f.a.UpdatePermission(ctx, "shop", perm.UpdatePermissionInput{
			PermissionCode: "p1",
			PermissionName: "P1",
			GroupCode:      bp,
		}), perm.ErrInvalid)
		require.ErrorIs(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
			MenuCode:   "m1",
			MenuName:   "M1",
			ParentCode: bp,
		}), perm.ErrInvalid)
		require.ErrorIs(t, f.a.UpdateMenu(ctx, "shop", perm.UpdateMenuInput{
			MenuCode:   "m1",
			MenuName:   "M1",
			ParentCode: bp,
		}), perm.ErrInvalid)
		require.ErrorIs(t, f.a.MoveMenu(ctx, "shop", "m1", bp, 1), perm.ErrInvalid)
		require.Zero(t, f.proxy.txBegins.Load(), "invalid parent_code should fail before opening DB transaction")
	}

	_, err := f.a.ListRoles(ctx, "shop", perm.RoleListOptions{Keyword: "mgr\x00"})
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = f.a.ListRoles(ctx, "shop", perm.RoleListOptions{Keyword: string([]byte{0xff})})
	require.ErrorIs(t, err, perm.ErrInvalid)
	page, err := f.a.ListRoles(ctx, "shop", perm.RoleListOptions{Keyword: "  " + strings.Repeat("a", 200) + "  "})
	require.NoError(t, err)
	require.Empty(t, page.Items)
}

func TestAdminDisplayNamesAutoTrim(t *testing.T) {
	f := newFixture(t, nil)

	require.NoError(t, f.a.CreateApp(ctx, perm.CreateAppInput{AppCode: "trim_app", AppName: "  \u3000测试应用\u3000 "}))
	app, err := f.a.GetApp(ctx, "trim_app")
	require.NoError(t, err)
	require.Equal(t, "测试应用", app.AppName)

	require.NoError(t, f.a.UpdateApp(ctx, "trim_app", perm.UpdateAppInput{AppName: "  新名称  "}))
	app, err = f.a.GetApp(ctx, "trim_app")
	require.NoError(t, err)
	require.Equal(t, "新名称", app.AppName)

	require.NoError(t, f.a.CreateRole(ctx, "trim_app", perm.CreateRoleInput{RoleCode: "mgr", RoleName: "  店长  "}))
	role, err := f.a.GetRole(ctx, "trim_app", "mgr")
	require.NoError(t, err)
	require.Equal(t, "店长", role.RoleName)
	require.NoError(t, f.a.UpdateRole(ctx, "trim_app", perm.UpdateRoleInput{RoleCode: "mgr", RoleName: "\u3000高级店长\u3000"}))
	role, err = f.a.GetRole(ctx, "trim_app", "mgr")
	require.NoError(t, err)
	require.Equal(t, "高级店长", role.RoleName)

	require.NoError(t, f.a.CreatePermission(ctx, "trim_app", perm.CreatePermissionInput{PermissionCode: "p1", PermissionName: "  查看订单  "}))
	perms, err := f.a.ListPermissions(ctx, "trim_app", true)
	require.NoError(t, err)
	require.Equal(t, "查看订单", perms[0].PermissionName)
	require.NoError(t, f.a.UpdatePermission(ctx, "trim_app", perm.UpdatePermissionInput{PermissionCode: "p1", PermissionName: "  订单查询  "}))
	perms, err = f.a.ListPermissions(ctx, "trim_app", true)
	require.NoError(t, err)
	require.Equal(t, "订单查询", perms[0].PermissionName)

	require.NoError(t, f.a.CreateMenu(ctx, "trim_app", perm.CreateMenuInput{MenuCode: "m1", MenuName: "  订单菜单  "}))
	menus, err := f.a.ListMenus(ctx, "trim_app", true)
	require.NoError(t, err)
	require.Equal(t, "订单菜单", menus[0].MenuName)
	require.NoError(t, f.a.UpdateMenu(ctx, "trim_app", perm.UpdateMenuInput{MenuCode: "m1", MenuName: "  交易菜单  "}))
	menus, err = f.a.ListMenus(ctx, "trim_app", true)
	require.NoError(t, err)
	require.Equal(t, "交易菜单", menus[0].MenuName)

	require.NoError(t, f.a.CreateDataRule(ctx, "trim_app", perm.CreateDataRuleInput{
		RuleCode:       "r1",
		RuleName:       "  门店隔离  ",
		ScopeType:      "STORE",
		ExpressionType: perm.In,
	}))
	rules, err := f.a.ListDataRules(ctx, "trim_app", true)
	require.NoError(t, err)
	require.Equal(t, "门店隔离", rules[0].RuleName)
	require.NoError(t, f.a.UpdateDataRule(ctx, "trim_app", perm.UpdateDataRuleInput{
		RuleCode: "r1",
		RuleName: "  区域门店  ",
	}))
	rules, err = f.a.ListDataRules(ctx, "trim_app", true)
	require.NoError(t, err)
	require.Equal(t, "区域门店", rules[0].RuleName)

	const yamlDoc = `
app:
  app_code: yaml_trim
  app_name: "  商城后台  "
data_rules:
  - rule_code: stores
    rule_name: "  门店规则  "
    scope_type: STORE
    expression_type: IN
menus:
  - menu_code: home
    menu_name: "  首页  "
    is_public: true
permissions:
  - permission_code: orders:view
    permission_name: "  看单  "
    data_rules: [stores]
`
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(yamlDoc), perm.ImportOptions{}))
	yApp, err := f.a.GetApp(ctx, "yaml_trim")
	require.NoError(t, err)
	require.Equal(t, "商城后台", yApp.AppName)
	yRules, err := f.a.ListDataRules(ctx, "yaml_trim", true)
	require.NoError(t, err)
	require.Equal(t, "门店规则", yRules[0].RuleName)
	yMenus, err := f.a.ListMenus(ctx, "yaml_trim", true)
	require.NoError(t, err)
	require.Equal(t, "首页", yMenus[0].MenuName)
	yPerms, err := f.a.ListPermissions(ctx, "yaml_trim", true)
	require.NoError(t, err)
	require.Equal(t, "看单", yPerms[0].PermissionName)

	require.ErrorIs(t, f.a.CreateRole(ctx, "trim_app", perm.CreateRoleInput{RoleCode: "r_empty", RoleName: " \u3000 "}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.CreateRole(ctx, "trim_app", perm.CreateRoleInput{RoleCode: " mgr2 ", RoleName: "店长"}), perm.ErrInvalid)
}

func TestListRolesTrimsKeywordBeforeStore(t *testing.T) {
	f := newFixture(t, nil)
	f.role(t, "mgr")

	f.proxy.resetCounts()
	page, err := f.a.ListRoles(ctx, "shop", perm.RoleListOptions{Keyword: "  \u3000mgr\u3000  "})
	require.NoError(t, err)
	require.EqualValues(t, 1, page.Total)

	var (
		foundQuery   string
		foundPattern string
	)
	for _, e := range f.proxy.entries() {
		if !e.isExec && strings.Contains(e.query, "FROM auth_role") && strings.Contains(e.query, "LIKE") {
			foundQuery = e.query
			for _, arg := range e.args {
				if s, ok := arg.(string); ok && strings.Contains(s, "mgr") {
					foundPattern = s
				}
			}
		}
	}
	require.Contains(t, foundQuery, "(role_code LIKE ? OR role_name LIKE ?)")
	require.NotContains(t, foundQuery, "LOWER(")
	require.NotContains(t, foundQuery, "ESCAPE")
	require.Equal(t, "%mgr%", foundPattern)
}

func TestTreeParentValidationSingleQueryAndSkipUnchanged(t *testing.T) {
	f := newFixture(t, nil)

	selectQueriesFor := func(table string) []string {
		var out []string
		for _, e := range f.proxy.entries() {
			if !e.isExec && strings.Contains(e.query, "FROM "+table) {
				out = append(out, e.query)
			}
		}
		return out
	}

	require.NoError(t, f.a.CreatePermissionGroup(ctx, "shop", perm.CreatePermissionGroupInput{
		GroupCode: "g1",
		GroupName: "分组1",
	}))
	require.NoError(t, f.a.CreatePermissionGroup(ctx, "shop", perm.CreatePermissionGroupInput{
		GroupCode: "g2",
		GroupName: "分组2",
	}))

	f.proxy.resetCounts()
	require.NoError(t, f.a.CreatePermission(ctx, "shop", perm.CreatePermissionInput{
		PermissionCode: "p1",
		PermissionName: "p1",
		GroupCode:      "g1",
	}))
	groupSelects := selectQueriesFor("auth_permission_group")
	require.Len(t, groupSelects, 1)

	f.proxy.resetCounts()
	require.NoError(t, f.a.CreatePermissions(ctx, "shop", []perm.CreatePermissionInput{
		{PermissionCode: "b1", PermissionName: "b1"},
		{PermissionCode: "b2", PermissionName: "b2"},
	}))
	require.Empty(t, selectQueriesFor("auth_permission_group"))

	f.proxy.resetCounts()
	require.NoError(t, f.a.CreatePermissions(ctx, "shop", []perm.CreatePermissionInput{
		{PermissionCode: "b3", PermissionName: "b3", GroupCode: "g1"},
		{PermissionCode: "b4", PermissionName: "b4", GroupCode: "g2"},
	}))
	groupSelects = selectQueriesFor("auth_permission_group")
	require.Len(t, groupSelects, 1)

	f.proxy.resetCounts()
	require.NoError(t, f.a.UpdatePermission(ctx, "shop", perm.UpdatePermissionInput{
		PermissionCode: "p1",
		PermissionName: "p1-renamed",
		GroupCode:      "g1",
	}))
	permSelects := selectQueriesFor("auth_permission")
	require.Len(t, permSelects, 1)
	require.Contains(t, permSelects[0], "permission_code = ?")
	require.Empty(t, selectQueriesFor("auth_permission_group"))

	f.proxy.resetCounts()
	require.NoError(t, f.a.UpdatePermission(ctx, "shop", perm.UpdatePermissionInput{
		PermissionCode: "p1",
		PermissionName: "p1-renamed",
		GroupCode:      "g1",
	}))
	permSelects = selectQueriesFor("auth_permission")
	require.Len(t, permSelects, 1)
	require.Contains(t, permSelects[0], "permission_code = ?")
	require.Zero(t, f.proxy.totalWrites.Load())

	f.menu(t, "m1", "")
	f.menu(t, "m2", "m1")
	f.menu(t, "m3", "m2")
	f.menu(t, "m4", "m3")
	f.menu(t, "m5", "m4")

	f.proxy.resetCounts()
	require.NoError(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
		MenuCode: "m_root",
		MenuName: "m_root",
	}))
	require.Empty(t, selectQueriesFor("auth_menu"))

	f.proxy.resetCounts()
	require.NoError(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
		MenuCode:   "m6",
		MenuName:   "m6",
		ParentCode: "m5",
	}))
	menuSelects := selectQueriesFor("auth_menu")
	require.Len(t, menuSelects, 1)
	require.Contains(t, menuSelects[0], "menu_code, parent_code")

	f.proxy.resetCounts()
	require.NoError(t, f.a.UpdateMenu(ctx, "shop", perm.UpdateMenuInput{
		MenuCode:   "m6",
		MenuName:   "m6-renamed",
		ParentCode: "m5",
	}))
	menuSelects = selectQueriesFor("auth_menu")
	require.Len(t, menuSelects, 1)
	require.Contains(t, menuSelects[0], "menu_code = ?")

	f.proxy.resetCounts()
	require.NoError(t, f.a.MoveMenu(ctx, "shop", "m6", "m5", 9))
	menuSelects = selectQueriesFor("auth_menu")
	require.Len(t, menuSelects, 1)
	require.Contains(t, menuSelects[0], "menu_code = ?")

	require.ErrorIs(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
		MenuCode: "m_bad", MenuName: "m_bad", ParentCode: "no_such_menu",
	}), perm.ErrNotFound)
	require.ErrorIs(t, f.a.CreatePermission(ctx, "shop", perm.CreatePermissionInput{
		PermissionCode: "p_bad", PermissionName: "p_bad", GroupCode: "no_such_group",
	}), perm.ErrNotFound)
	require.ErrorIs(t, f.a.MoveMenu(ctx, "shop", "m1", "m6", 0), perm.ErrInvalid)
	require.ErrorIs(t, f.a.MoveMenu(ctx, "shop", "m1", "m1", 0), perm.ErrInvalid)
}

func TestPermissionGroupsAndViews(t *testing.T) {
	f := newFixture(t, newCache())
	appAdmin := f.c.App("shop").Admin()

	revBefore := f.appRevision(t, "shop")
	require.NoError(t, appAdmin.CreatePermissionGroup(ctx, perm.CreatePermissionGroupInput{
		GroupCode:   "g_order",
		GroupName:   "订单分组",
		Description: "订单相关权限",
		SortOrder:   10,
	}))
	require.NoError(t, appAdmin.CreatePermissionGroup(ctx, perm.CreatePermissionGroupInput{
		GroupCode: "g_empty",
		GroupName: "空分组",
		SortOrder: 5,
	}))
	require.NoError(t, appAdmin.CreatePermissionGroup(ctx, perm.CreatePermissionGroupInput{
		GroupCode: "g_sys",
		GroupName: "系统分组",
		SortOrder: 20,
	}))
	require.ErrorIs(t, appAdmin.CreatePermissionGroup(ctx, perm.CreatePermissionGroupInput{
		GroupCode: "g_order",
		GroupName: "重复",
	}), perm.ErrAlreadyExists)

	grp, err := appAdmin.GetPermissionGroup(ctx, "g_order")
	require.NoError(t, err)
	require.Equal(t, "订单分组", grp.GroupName)
	require.Equal(t, "订单相关权限", grp.Description)
	require.Equal(t, 10, grp.SortOrder)

	groups, err := appAdmin.ListPermissionGroups(ctx)
	require.NoError(t, err)
	require.Len(t, groups, 3)
	require.Equal(t, []string{"g_empty", "g_order", "g_sys"}, []string{groups[0].GroupCode, groups[1].GroupCode, groups[2].GroupCode})

	require.NoError(t, appAdmin.UpdatePermissionGroup(ctx, perm.UpdatePermissionGroupInput{
		GroupCode:   "g_order",
		GroupName:   "订单中心",
		Description: "新描述",
		SortOrder:   1,
	}))
	require.Equal(t, revBefore, f.appRevision(t, "shop"))

	// 创建权限：存在分组校验
	require.ErrorIs(t, f.a.CreatePermission(ctx, "shop", perm.CreatePermissionInput{
		PermissionCode: "bad_perm",
		PermissionName: "非法分组",
		GroupCode:      "no_such_group",
	}), perm.ErrNotFound)

	require.NoError(t, f.a.CreatePermissions(ctx, "shop", []perm.CreatePermissionInput{
		{PermissionCode: "orders", PermissionName: "订单查看", Description: "查看订单列表与详情", GroupCode: "g_order", SortOrder: 1},
		{PermissionCode: "orders:edit", PermissionName: "订单编辑", Description: "修改订单状态", GroupCode: "g_order", DependsOn: []string{"orders", "orders:off", "ghost:dep"}, SortOrder: 2},
		{PermissionCode: "orders:off", PermissionName: "停用权限", GroupCode: "g_order", Status: perm.Disabled, SortOrder: 3},
		{PermissionCode: "sys:cfg", PermissionName: "系统配置", Description: "维护系统参数", GroupCode: "g_sys", SortOrder: 1},
		{PermissionCode: "global:ping", PermissionName: "全局探活", Description: "健康检查", SortOrder: 1},
	}))

	// 两级分组视图：跳过空分组和停用权限，按 (sort_order, group_code) 排序，未分组归入末尾 ""，
	// 且自动过滤 DependsOn 中已禁用或不存在的依赖项
	groupView, err := appAdmin.GetPermissionGroupView(ctx)
	require.NoError(t, err)
	require.Len(t, groupView, 3)
	require.Equal(t, "g_order", groupView[0].GroupCode)
	require.Equal(t, "订单中心", groupView[0].GroupName)
	require.Len(t, groupView[0].Permissions, 2)
	require.Equal(t, []string{"orders", "orders:edit"}, []string{groupView[0].Permissions[0].PermissionCode, groupView[0].Permissions[1].PermissionCode})
	require.Equal(t, []string{"orders"}, groupView[0].Permissions[1].DependsOn)
	// GetPermission 仍保留原始完整 DependsOn（供配置编辑页使用）
	rawEdit, err := appAdmin.GetPermission(ctx, "orders:edit")
	require.NoError(t, err)
	require.Equal(t, []string{"ghost:dep", "orders", "orders:off"}, rawEdit.DependsOn)
	require.Equal(t, "g_sys", groupView[1].GroupCode)
	require.Len(t, groupView[1].Permissions, 1)
	require.Equal(t, "", groupView[2].GroupCode)
	require.Equal(t, "", groupView[2].GroupName)
	require.Len(t, groupView[2].Permissions, 1)
	require.Equal(t, "global:ping", groupView[2].Permissions[0].PermissionCode)

	// 删除分组：清空下属权限 group_code 且不递增 revision
	revBefore = f.appRevision(t, "shop")
	require.NoError(t, appAdmin.DeletePermissionGroup(ctx, "g_sys"))
	require.Equal(t, revBefore, f.appRevision(t, "shop"))
	_, err = appAdmin.GetPermissionGroup(ctx, "g_sys")
	require.ErrorIs(t, err, perm.ErrNotFound)

	groupView, err = appAdmin.GetPermissionGroupView(ctx)
	require.NoError(t, err)
	require.Len(t, groupView, 2)
	require.Equal(t, "", groupView[1].GroupCode)
	require.Len(t, groupView[1].Permissions, 2)

	// 多级菜单权限树：同名菜单与权限、同一权限挂多个菜单、公共菜单裁枝、空/停用菜单裁枝、未挂载权限放一级
	require.NoError(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
		MenuCode:  "pub_leaf",
		MenuName:  "公共页",
		IsPublic:  true,
		SortOrder: 1,
	}))
	require.NoError(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
		MenuCode:  "pub_dir",
		MenuName:  "公共目录",
		IsPublic:  true,
		SortOrder: 2,
	}))
	require.NoError(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
		MenuCode:   "orders",
		ParentCode: "pub_dir",
		MenuName:   "订单菜单",
		SortOrder:  1,
	}))
	require.NoError(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
		MenuCode:  "audit_menu",
		MenuName:  "审计菜单",
		SortOrder: 3,
	}))
	require.NoError(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
		MenuCode:  "empty_menu",
		MenuName:  "空菜单",
		SortOrder: 4,
	}))
	require.NoError(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
		MenuCode:  "off_menu",
		MenuName:  "停用菜单",
		Status:    perm.Disabled,
		SortOrder: 5,
	}))

	// 即使公共菜单绑定了权限，多级树中也不会把权限挂在公共菜单下
	require.NoError(t, f.a.SetMenuPermissions(ctx, "shop", "pub_leaf", []string{"global:ping"}))
	require.NoError(t, f.a.SetMenuPermissions(ctx, "shop", "orders", []string{"orders", "orders:edit", "orders:off"}))
	require.NoError(t, f.a.SetMenuPermissions(ctx, "shop", "audit_menu", []string{"orders"}))
	require.NoError(t, f.a.SetMenuPermissions(ctx, "shop", "off_menu", []string{"sys:cfg"}))

	tree, err := appAdmin.GetMenuPermissionTree(ctx)
	require.NoError(t, err)
	// 根节点应包含: pub_dir (因包含非公共子菜单 orders 而保留), audit_menu, 以及未挂入任何保留菜单的一级权限 global:ping 和 sys:cfg
	require.Len(t, tree, 4)

	require.Equal(t, "menu/pub_dir", tree[0].Key)
	require.Equal(t, perm.MenuPermissionNodeMenu, tree[0].Type)
	require.Equal(t, "pub_dir", tree[0].Code)
	require.Empty(t, tree[0].Description)
	require.Len(t, tree[0].Children, 1)

	orderMenu := tree[0].Children[0]
	require.Equal(t, "menu/orders", orderMenu.Key)
	require.Equal(t, perm.MenuPermissionNodeMenu, orderMenu.Type)
	require.Equal(t, "orders", orderMenu.Code)
	require.Len(t, orderMenu.Children, 2)
	require.Equal(t, "perm/orders/orders", orderMenu.Children[0].Key)
	require.Equal(t, perm.MenuPermissionNodePermission, orderMenu.Children[0].Type)
	require.Equal(t, "orders", orderMenu.Children[0].Code)
	require.Equal(t, "查看订单列表与详情", orderMenu.Children[0].Description)
	require.Equal(t, "perm/orders/orders:edit", orderMenu.Children[1].Key)
	require.Equal(t, "修改订单状态", orderMenu.Children[1].Description)
	require.Equal(t, []string{"orders"}, orderMenu.Children[1].DependsOn)

	require.Equal(t, "menu/audit_menu", tree[1].Key)
	require.Len(t, tree[1].Children, 1)
	require.Equal(t, "perm/audit_menu/orders", tree[1].Children[0].Key)
	require.Equal(t, "orders", tree[1].Children[0].Code)
	require.Equal(t, "查看订单列表与详情", tree[1].Children[0].Description)

	require.Equal(t, "perm//global:ping", tree[2].Key)
	require.Equal(t, perm.MenuPermissionNodePermission, tree[2].Type)
	require.Equal(t, "global:ping", tree[2].Code)
	require.Equal(t, "健康检查", tree[2].Description)
	require.Equal(t, "perm//sys:cfg", tree[3].Key)
	require.Equal(t, "sys:cfg", tree[3].Code)
	require.Equal(t, "维护系统参数", tree[3].Description)
}

func TestMenuPermissionTreeKeyNoCollision(t *testing.T) {
	f := newFixture(t, nil)
	appAdmin := f.c.App("shop").Admin()

	// 覆盖冒号、斜杠、百分号边界：
	// - menu "sys" + perm "users:view" vs menu "sys:users" + perm "view"
	// - menu "a" + perm "b/c" vs menu "a/b" + perm "c"
	// - menu "/foo" + perm "bar" vs 未挂载一级权限 "foo/bar"
	// - menu "m%2Fn" + perm "x" vs menu "m/n" + perm "x"
	require.NoError(t, appAdmin.CreatePermissions(ctx, []perm.CreatePermissionInput{
		{PermissionCode: "users:view", PermissionName: "查看用户"},
		{PermissionCode: "view", PermissionName: "查看"},
		{PermissionCode: "b/c", PermissionName: "BC"},
		{PermissionCode: "c", PermissionName: "C"},
		{PermissionCode: "bar", PermissionName: "Bar"},
		{PermissionCode: "foo/bar", PermissionName: "FooBar"},
		{PermissionCode: "x", PermissionName: "X"},
	}))
	for i, code := range []string{"sys", "sys:users", "a", "a/b", "/foo", "m/n", "m%2Fn"} {
		require.NoError(t, appAdmin.CreateMenu(ctx, perm.CreateMenuInput{
			MenuCode:  code,
			MenuName:  code,
			SortOrder: i + 1,
		}))
	}
	require.NoError(t, appAdmin.SetMenuPermissions(ctx, "sys", []string{"users:view"}))
	require.NoError(t, appAdmin.SetMenuPermissions(ctx, "sys:users", []string{"view"}))
	require.NoError(t, appAdmin.SetMenuPermissions(ctx, "a", []string{"b/c"}))
	require.NoError(t, appAdmin.SetMenuPermissions(ctx, "a/b", []string{"c"}))
	require.NoError(t, appAdmin.SetMenuPermissions(ctx, "/foo", []string{"bar"}))
	require.NoError(t, appAdmin.SetMenuPermissions(ctx, "m/n", []string{"x"}))
	require.NoError(t, appAdmin.SetMenuPermissions(ctx, "m%2Fn", []string{"x"}))

	tree, err := appAdmin.GetMenuPermissionTree(ctx)
	require.NoError(t, err)

	keys := make(map[string]bool)
	var walk func(nodes []*perm.MenuPermissionNode)
	walk = func(nodes []*perm.MenuPermissionNode) {
		for _, n := range nodes {
			require.False(t, keys[n.Key], "duplicate node key: %s", n.Key)
			keys[n.Key] = true
			walk(n.Children)
		}
	}
	walk(tree)

	require.True(t, keys["perm/sys/users:view"])
	require.True(t, keys["perm/sys:users/view"])
	require.True(t, keys["perm/a/b/c"])
	require.True(t, keys["perm/a%2Fb/c"])
	require.True(t, keys["perm/%2Ffoo/bar"])
	require.True(t, keys["perm//foo/bar"])
	require.True(t, keys["perm/m%2Fn/x"])
	require.True(t, keys["perm/m%252Fn/x"])
}

func TestPermissionDependsOnMetadata(t *testing.T) {
	f := newFixture(t, nil)

	// 校验基础卫生：自引用、非法编码、超上限
	require.ErrorIs(t, f.a.CreatePermission(ctx, "shop", perm.CreatePermissionInput{
		PermissionCode: "p1",
		PermissionName: "P1",
		DependsOn:      []string{"p1"},
	}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.CreatePermission(ctx, "shop", perm.CreatePermissionInput{
		PermissionCode: "p1",
		PermissionName: "P1",
		DependsOn:      []string{" bad "},
	}), perm.ErrInvalid)
	tooMany := make([]string, perm.MaxPermissionDependsOn+1)
	for i := range tooMany {
		tooMany[i] = "dep_" + strings.Repeat("a", 1) + string(rune('a'+i%26)) + string(rune('0'+i/26))
	}
	require.ErrorIs(t, f.a.CreatePermission(ctx, "shop", perm.CreatePermissionInput{
		PermissionCode: "p1",
		PermissionName: "P1",
		DependsOn:      tooMany,
	}), perm.ErrInvalid)

	// 不校验依赖权限是否存在于 DB，自动去重排序
	require.NoError(t, f.a.CreatePermission(ctx, "shop", perm.CreatePermissionInput{
		PermissionCode: "orders:edit",
		PermissionName: "编辑订单",
		DependsOn:      []string{"orders:view", "ghost:perm", "orders:view"},
	}))
	f.permission(t, "orders:view", "")

	perms, err := f.a.ListPermissions(ctx, "shop", true)
	require.NoError(t, err)
	var editPerm perm.Permission
	for _, p := range perms {
		if p.PermissionCode == "orders:edit" {
			editPerm = p
		}
	}
	require.Equal(t, []string{"ghost:perm", "orders:view"}, editPerm.DependsOn)

	// 修改或清空 depends_on 不递增 revision
	revBefore := f.appRevision(t, "shop")
	require.NoError(t, f.a.UpdatePermission(ctx, "shop", perm.UpdatePermissionInput{
		PermissionCode: "orders:edit",
		PermissionName: "编辑订单",
		DependsOn:      []string{"orders:view"},
	}))
	require.Equal(t, revBefore, f.appRevision(t, "shop"))

	// 删除被依赖权限不受阻塞
	require.NoError(t, f.a.DeletePermission(ctx, "shop", "orders:view"))

	require.NoError(t, f.a.UpdatePermission(ctx, "shop", perm.UpdatePermissionInput{
		PermissionCode: "orders:edit",
		PermissionName: "编辑订单",
		DependsOn:      nil,
	}))
	perms, err = f.a.ListPermissions(ctx, "shop", true)
	require.NoError(t, err)
	require.Len(t, perms, 1)
	require.Empty(t, perms[0].DependsOn)
}

func TestPureAllowGrantAPIs(t *testing.T) {
	f := newFixture(t, newCache())
	appAdmin := f.c.App("shop").Admin()
	f.role(t, "editor")
	f.permission(t, "p1", "")
	f.permission(t, "p2", "")
	f.permission(t, "p3", "")

	require.Equal(t, []perm.Grant{
		{PermissionCode: "p1", Effect: perm.Allow},
		{PermissionCode: "p2", Effect: perm.Allow},
	}, perm.AllowGrants("p1", "p2"))
	require.Equal(t, []perm.Grant{
		{PermissionCode: "p3", Effect: perm.Deny},
	}, perm.DenyGrants("p3"))

	// 初始混有 DENY
	require.NoError(t, f.a.SetPermissionGrants(ctx, "shop", perm.Role("editor"), []perm.Grant{
		{PermissionCode: "p1", Effect: perm.Allow},
		{PermissionCode: "p2", Effect: perm.Deny},
	}))

	// GetAllowPermissions 仅返回 ALLOW 项
	allowed, err := appAdmin.GetAllowPermissions(ctx, perm.Role("editor"), false)
	require.NoError(t, err)
	require.Equal(t, []string{"p1"}, allowed)

	// AddAllowPermissions 会自动去重，并将已有的 DENY 覆盖为 ALLOW
	require.NoError(t, appAdmin.AddAllowPermissions(ctx, perm.Role("editor"), []string{"p2", "p3", "p2"}))
	allowed, err = appAdmin.GetAllowPermissions(ctx, perm.Role("editor"), false)
	require.NoError(t, err)
	require.Equal(t, []string{"p1", "p2", "p3"}, allowed)

	// 即使存量存在 DENY，SetAllowPermissions 也不拦截，自动去重并以纯 ALLOW 全量覆盖
	require.NoError(t, appAdmin.AddPermissionGrants(ctx, perm.Role("editor"), perm.DenyGrants("p2")))
	require.NoError(t, appAdmin.SetAllowPermissions(ctx, perm.Role("editor"), []string{"p3", "p1", "p3"}))
	allowed, err = appAdmin.GetAllowPermissions(ctx, perm.Role("editor"), false)
	require.NoError(t, err)
	require.Equal(t, []string{"p1", "p3"}, allowed)
	allGrants, err := appAdmin.GetPermissionGrants(ctx, perm.Role("editor"), true)
	require.NoError(t, err)
	require.Equal(t, perm.AllowGrants("p1", "p3"), allGrants)

	// 非法编码保留原始下标报错
	require.ErrorIs(t, appAdmin.SetAllowPermissions(ctx, perm.Role("editor"), []string{"p1", " bad "}), perm.ErrInvalid)
	require.ErrorIs(t, appAdmin.AddAllowPermissions(ctx, perm.Role("editor"), []string{"p1", " bad "}), perm.ErrInvalid)
	require.NoError(t, appAdmin.AddAllowPermissions(ctx, perm.Role("editor"), nil))

	// 停用权限过滤
	require.NoError(t, f.a.SetPermissionStatus(ctx, "shop", "p3", perm.Disabled))
	allowedEnabled, err := f.a.GetAllowPermissions(ctx, "shop", perm.Role("editor"), false)
	require.NoError(t, err)
	require.Equal(t, []string{"p1"}, allowedEnabled)
	allowedAll, err := f.a.GetAllowPermissions(ctx, "shop", perm.Role("editor"), true)
	require.NoError(t, err)
	require.Equal(t, []string{"p1", "p3"}, allowedAll)

	// SetAllowPermissions 传空切片清空授权
	require.NoError(t, f.a.SetAllowPermissions(ctx, "shop", perm.Role("editor"), nil))
	allowed, err = f.a.GetAllowPermissions(ctx, "shop", perm.Role("editor"), true)
	require.NoError(t, err)
	require.Empty(t, allowed)
}
