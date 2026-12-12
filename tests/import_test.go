package perm_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/welllog/perm"

	"github.com/stretchr/testify/require"
)

const initialYAML = `
app:
  app_code: shop
  app_name: 商城
subject_types:
  - subject_type: DEPT
    contributor: PRINCIPAL
data_rules:
  - rule_code: stores
    rule_name: 门店
    scope_type: STORE
    expression_type: IN
menus:
  - menu_code: home
    menu_name: 工作台
    is_public: true
    sort_order: 1
    meta:
      path: /home
  - menu_code: root_menu
    menu_name: 订单管理
    sort_order: 2
    children:
      - menu_code: order_page
        menu_name: 订单列表
        meta:
          path: /orders
        permissions: [view]
permission_groups:
  - group_code: orders
    group_name: 订单分组
permissions:
  - permission_code: root
    permission_name: 订单入口
    group_code: orders
  - permission_code: view
    permission_name: 查看
    group_code: orders
    data_rules: [stores]
    resources:
      - type: FIELD
        key: phone
      - type: API
        key: GET /orders/{id}
      - type: BUTTON
        key: btn_view
`

const movedFullYAML = `
app:
  app_code: shop
  app_name: 商城新版
subject_types:
  - subject_type: DEPT
    contributor: PRINCIPAL
data_rules:
  - rule_code: stores
    rule_name: 门店
    scope_type: STORE
    expression_type: IN
menus:
  - menu_code: home
    menu_name: 工作台
    is_public: true
    sort_order: 1
    meta:
      path: /home
  - menu_code: root_menu
    menu_name: 订单管理
    sort_order: 2
    children:
      - menu_code: order_page
        menu_name: 订单列表
        meta:
          path: /orders
        permissions: [view]
permissions:
  - permission_code: root
    permission_name: 订单分组
  - permission_code: view
    permission_name: 查看新版
    data_rules: [stores]
    resources:
      - type: FIELD
        key: phone
      - type: API
        key: GET /orders/{id}
      - type: BUTTON
        key: btn_view
`

const shrunkPermOnlyYAML = `
app:
  app_code: shop
  app_name: 商城新版
data_rules:
  - rule_code: stores
    rule_name: 门店
    scope_type: STORE
    expression_type: IN
permissions:
  - permission_code: view
    permission_name: 查看新版
    data_rules: [stores]
    resources:
      - type: FIELD
        key: phone
      - type: API
        key: GET /orders/{id}
`

func TestImportPreservesIdentityAndAssignments(t *testing.T) {
	f := newFixture(t, newCache())
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(initialYAML), perm.ImportOptions{}))
	f.role(t, "r")
	f.grant(t, perm.Role("r"), "view", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "5", []string{"r"}))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("r"), "stores", perm.DataScopeIDs("s1")))
	require.NoError(t, f.a.SetFieldGrants(ctx, "shop", perm.Role("r"), "view", perm.FieldAccess{"phone": perm.Read}))

	beforeUIDs := f.permUIDs(t, "shop")
	for range 2 {
		require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(movedFullYAML), perm.ImportOptions{}))
	}
	afterUIDs := f.permUIDs(t, "shop")
	require.Len(t, afterUIDs, 2)
	for code, uid := range afterUIDs {
		require.Equal(t, beforeUIDs[code], uid)
	}

	listedPerms, err := f.a.ListPermissions(ctx, "shop", true)
	require.NoError(t, err)
	for _, p := range listedPerms {
		if p.PermissionCode == "view" {
			require.Empty(t, p.GroupCode)
		}
	}

	appRT := f.appRuntime(t, "shop")
	require.EqualValues(t, 2, appRT.PermUIDSeq)

	sess := f.r.NewSession("shop", perm.User("5"))
	ok, err := sess.Permission("view").CheckSingleInData(ctx, "s1")
	require.NoError(t, err)
	require.True(t, ok)

	fields, err := sess.Permission("view").FieldAccess(ctx)
	require.NoError(t, err)
	require.Equal(t, perm.FieldAccess{"phone": perm.Read}, fields)

	roles, err := f.a.ListRoleBriefs(ctx, "shop", true)
	require.NoError(t, err)
	require.Len(t, roles, 1)

	err = f.a.ImportYAML(ctx, strings.NewReader(shrunkPermOnlyYAML), perm.ImportOptions{})
	require.ErrorIs(t, err, perm.ErrProtected)
	require.Contains(t, err.Error(), "permissions=[root]")

	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(shrunkPermOnlyYAML), perm.ImportOptions{AllowDelete: true}))
	afterList, err := f.a.ListPermissions(ctx, "shop", true)
	require.NoError(t, err)
	require.Len(t, afterList, 1)
	require.Equal(t, "view", afterList[0].PermissionCode)
	finalUIDs := f.permUIDs(t, "shop")
	require.Len(t, finalUIDs, 1)
	require.Equal(t, beforeUIDs["view"], finalUIDs["view"])
}

func TestImportAllowDeleteProtectionAndBindingSync(t *testing.T) {
	f := newFixture(t, nil)
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(initialYAML), perm.ImportOptions{}))
	f.grant(t, perm.User("5"), "view", perm.Allow)
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.User("5"), "stores", perm.DataScopeIDs("s1")))
	require.NoError(t, f.a.SetFieldGrants(ctx, "shop", perm.User("5"), "view", perm.FieldAccess{"phone": perm.Read}))

	syncBindingsAndAPIs := `
app:
  app_code: shop
  app_name: 商城
subject_types:
  - subject_type: DEPT
    contributor: PRINCIPAL
data_rules:
  - rule_code: stores
    rule_name: 门店
    scope_type: STORE
    expression_type: IN
menus:
  - menu_code: home
    menu_name: 工作台
    is_public: true
    sort_order: 1
    meta:
      path: /home
  - menu_code: root_menu
    menu_name: 订单管理
    sort_order: 2
    children:
      - menu_code: order_page
        menu_name: 订单列表
        meta:
          path: /orders
        permissions: []
permission_groups:
  - group_code: orders
    group_name: 订单分组
permissions:
  - permission_code: root
    permission_name: 订单入口
    group_code: orders
  - permission_code: view
    permission_name: 查看
    group_code: orders
    data_rules: []
    resources:
      - type: FIELD
        key: phone
      - type: API
        key: GET /v2/orders/{id}
`
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(syncBindingsAndAPIs), perm.ImportOptions{}))
	rs, err := f.a.ListResources(ctx, "shop", "view")
	require.NoError(t, err)
	require.Len(t, rs, 2)
	links, err := f.a.GetPermissionDataRules(ctx, "shop", "view")
	require.NoError(t, err)
	require.Empty(t, links)
	menuPerms, err := f.a.GetMenuPermissions(ctx, "shop", "order_page")
	require.NoError(t, err)
	require.Empty(t, menuPerms)
	savedDataScope, err := f.a.GetDataScopes(ctx, "shop", perm.User("5"), "stores")
	require.NoError(t, err)
	require.Equal(t, []string{"s1"}, savedDataScope.IDs)
	savedFields, err := f.a.GetFieldGrants(ctx, "shop", perm.User("5"), "view")
	require.NoError(t, err)
	require.Equal(t, perm.FieldAccess{"phone": perm.Read}, savedFields)

	withoutField := strings.Replace(syncBindingsAndAPIs, "      - type: FIELD\n        key: phone\n", "", 1)
	beforeRev := f.appRevision(t, "shop")
	err = f.a.ImportYAML(ctx, strings.NewReader(withoutField), perm.ImportOptions{})
	require.ErrorIs(t, err, perm.ErrProtected)
	require.Contains(t, err.Error(), "fields=[view:phone]")
	afterRev := f.appRevision(t, "shop")
	require.Equal(t, beforeRev, afterRev)
	savedFields, err = f.a.GetFieldGrants(ctx, "shop", perm.User("5"), "view")
	require.NoError(t, err)
	require.Equal(t, perm.FieldAccess{"phone": perm.Read}, savedFields)

	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(withoutField), perm.ImportOptions{AllowDelete: true}))
	rs, err = f.a.ListResources(ctx, "shop", "view")
	require.NoError(t, err)
	require.Len(t, rs, 1)
	require.Equal(t, perm.API, rs[0].ResourceType)
	fields, err := f.a.GetFieldGrants(ctx, "shop", perm.User("5"), "view")
	require.NoError(t, err)
	require.Empty(t, fields)
	grants, err := f.a.GetPermissionGrants(ctx, "shop", perm.User("5"), true)
	require.NoError(t, err)
	require.Len(t, grants, 1)

	beforeRT := f.appRuntime(t, "shop")
	beforeApp, err := f.a.GetApp(ctx, "shop")
	require.NoError(t, err)
	bad := strings.Replace(movedFullYAML, "GET /orders/{id}", "GET /orders/:id/{sub}", 1)
	require.ErrorIs(t, f.a.ImportYAML(ctx, strings.NewReader(bad), perm.ImportOptions{}), perm.ErrInvalid)
	afterRT := f.appRuntime(t, "shop")
	afterApp, err := f.a.GetApp(ctx, "shop")
	require.NoError(t, err)
	require.Equal(t, beforeRT.Revision, afterRT.Revision)
	require.Equal(t, beforeApp.AppName, afterApp.AppName)
}

func TestImportAllowDeleteEmptyAndUnknownFields(t *testing.T) {
	f := newFixture(t, nil)
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(initialYAML), perm.ImportOptions{}))
	f.role(t, "keep")
	empty := `app: {app_code: shop, app_name: 商城}`

	require.ErrorIs(t, f.a.ImportYAML(ctx, strings.NewReader(empty), perm.ImportOptions{}), perm.ErrProtected)
	ps, err := f.a.ListPermissions(ctx, "shop", true)
	require.NoError(t, err)
	require.Len(t, ps, 2)

	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(empty), perm.ImportOptions{AllowDelete: true}))

	ps, err = f.a.ListPermissions(ctx, "shop", true)
	require.NoError(t, err)
	require.Empty(t, ps)
	menus, err := f.a.ListMenus(ctx, "shop", true)
	require.NoError(t, err)
	require.Empty(t, menus)
	rules, err := f.a.ListDataRules(ctx, "shop", true)
	require.NoError(t, err)
	require.Empty(t, rules)
	types, err := f.a.ListSubjectTypes(ctx, "shop")
	require.NoError(t, err)
	require.Empty(t, types)
	roles, err := f.a.ListRoleBriefs(ctx, "shop", true)
	require.NoError(t, err)
	require.Len(t, roles, 1)

	require.ErrorIs(t, f.a.ImportYAML(ctx, strings.NewReader(empty+"\nroles: []"), perm.ImportOptions{}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.ImportYAML(ctx, strings.NewReader(empty+"\n---\n{}"), perm.ImportOptions{}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.ImportYAML(ctx, strings.NewReader(`app: {app_code: shop, app_name: 商城, mode: DUAL_TRACK}`), perm.ImportOptions{}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.ImportYAML(ctx, strings.NewReader(`
app: {app_code: shop, app_name: 商城}
menus:
  - menu_code: legacy
    menu_name: 旧格式
    menu_type: MENU
`), perm.ImportOptions{}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.ImportYAML(ctx, strings.NewReader(`
app: {app_code: shop, app_name: 商城}
permissions:
  - permission_code: view
    permission_name: 查看
    resources:
      - type: MENU
        key: old_menu
`), perm.ImportOptions{}), perm.ErrInvalid)
}

func TestImportPermissionDrivenAndPublicMenus(t *testing.T) {
	f := newFixture(t, nil)
	doc := `app: {app_code: shop, app_name: 商城}
menus:
  - menu_code: home
    menu_name: 工作台
    is_public: true
    sort_order: 1
    meta:
      path: /home
  - menu_code: root
    menu_name: 根
    sort_order: 2
    children:
      - menu_code: page
        menu_name: 页面
        permissions: [view]
permissions:
  - permission_code: view
    permission_name: 查看
`
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(doc), perm.ImportOptions{}))

	guestTree, err := f.r.GetMenuTree(ctx, "shop", perm.User("guest"))
	require.NoError(t, err)
	require.Len(t, guestTree, 1)
	require.Equal(t, "home", guestTree[0].MenuCode)
	require.True(t, guestTree[0].IsPublic)

	f.grant(t, perm.User("5"), "view", perm.Allow)
	tree, err := f.r.GetMenuTree(ctx, "shop", perm.User("5"))
	require.NoError(t, err)
	require.Len(t, tree, 2)
	require.Equal(t, "home", tree[0].MenuCode)
	require.Equal(t, "root", tree[1].MenuCode)
	require.Len(t, tree[1].Children, 1)

	require.NoError(t, f.a.SetMenuStatus(ctx, "shop", "page", perm.Disabled))
	tree, err = f.r.GetMenuTree(ctx, "shop", perm.User("5"))
	require.NoError(t, err)
	require.Len(t, tree, 1)
	require.Equal(t, "home", tree[0].MenuCode)
}

func TestImportYAMLSizeLimit(t *testing.T) {
	f := newFixture(t, nil)
	prefix := "app: {app_code: shop, app_name: Changed}\n"
	atLimit := prefix + strings.Repeat("\n", (16<<20)-len(prefix))
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(atLimit), perm.ImportOptions{}))

	before := f.appRevision(t, "shop")
	tooLarge := strings.NewReader(atLimit + "\n---\n{}\n")
	err := f.a.ImportYAML(ctx, tooLarge, perm.ImportOptions{})
	require.ErrorIs(t, err, perm.ErrInvalid)
	require.Contains(t, err.Error(), "exceeds 16 MiB")

	// 超过 16 MiB 在字符串中间截断导致 Decode 失败时，应返回 exceeds 16 MiB 而非 YAML 语法错误。
	truncatedLarge := strings.NewReader("app:\n  app_code: shop\n  app_name: \"" + strings.Repeat("a", (16<<20)+100) + "\"\n")
	err = f.a.ImportYAML(ctx, truncatedLarge, perm.ImportOptions{})
	require.ErrorIs(t, err, perm.ErrInvalid)
	require.Contains(t, err.Error(), "exceeds 16 MiB")

	after := f.appRevision(t, "shop")
	require.Equal(t, before, after)
}

func buildLargeYAML(appCode, appName string, permCount int, extraPerm bool, renameFirst bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "app:\n  app_code: %s\n  app_name: %s\n", appCode, appName)
	b.WriteString("subject_types:\n  - subject_type: DEPT\n    contributor: PRINCIPAL\n  - subject_type: TEAM\n    contributor: QUALIFIED\n")
	b.WriteString("data_rules:\n")
	for i := range 5 {
		fmt.Fprintf(&b, "  - rule_code: rule_%d\n    rule_name: 规则%d\n    scope_type: STORE\n    expression_type: IN\n", i, i)
	}
	b.WriteString("menus:\n  - menu_code: root_dir\n    menu_name: 根目录\n    children:\n")
	for i := range 40 {
		fmt.Fprintf(&b, "      - menu_code: menu_%03d\n        menu_name: 菜单%03d\n        meta: {path: /m/%03d, keepAlive: true, order: %d}\n        permissions: [perm_%03d]\n", i, i, i, i, i)
	}
	b.WriteString("permissions:\n")
	for i := range permCount {
		name := fmt.Sprintf("权限%03d", i)
		if i == 0 && renameFirst {
			name = "权限000_改名"
		}
		fmt.Fprintf(&b, "  - permission_code: perm_%03d\n    permission_name: %s\n    sort_order: %d\n    data_rules: [rule_%d]\n    resources:\n", i, name, i, i%5)
		fmt.Fprintf(&b, "      - type: API\n        key: GET /items/p%03d/{id}\n", i)
		fmt.Fprintf(&b, "      - type: BUTTON\n        key: btn_%03d\n", i)
		if !renameFirst || i > 0 {
			fmt.Fprintf(&b, "      - type: FIELD\n        key: field_%03d\n        meta: {b: 2, a: 1}\n", i)
		}
	}
	if extraPerm {
		b.WriteString("  - permission_code: perm_extra\n    permission_name: 新增权限\n    resources:\n      - type: API\n        key: POST /items/extra\n")
	}
	return b.String()
}

func TestImportBatchSQLCountAndIncrementalDiff(t *testing.T) {
	f := newFixture(t, newCache())

	f.proxy.resetCounts()
	badStatic := buildLargeYAML("bigshop", "大型商城", 10, false, false) + "\n  - permission_code: perm_000\n    permission_name: 重复\n"
	require.ErrorIs(t, f.a.ImportYAML(ctx, strings.NewReader(badStatic), perm.ImportOptions{}), perm.ErrInvalid)
	require.Zero(t, f.proxy.totalReads.Load())
	require.Zero(t, f.proxy.totalWrites.Load())

	largeYAML := buildLargeYAML("bigshop", "大型商城", 150, false, false)
	f.proxy.resetCounts()
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(largeYAML), perm.ImportOptions{}))
	require.LessOrEqual(t, f.proxy.totalReads.Load(), int64(2), "new app import should skip preload reads")
	require.LessOrEqual(t, f.proxy.totalWrites.Load(), int64(20), "batch writes should collapse O(N) SQL into constant batches")

	require.NoError(t, f.a.SetFieldGrants(ctx, "bigshop", perm.User("u1"), "perm_000", perm.FieldAccess{"field_000": perm.Read}))

	f.proxy.resetCounts()
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(largeYAML), perm.ImportOptions{}))
	require.Zero(t, f.proxy.totalWrites.Load(), "idempotent re-import must perform zero writes including auth_app")
	require.LessOrEqual(t, f.proxy.totalReads.Load(), int64(10))

	uidBefore := f.permUIDs(t, "bigshop")

	incrementalYAML := buildLargeYAML("bigshop", "大型商城", 150, true, true)
	require.ErrorIs(t, f.a.ImportYAML(ctx, strings.NewReader(incrementalYAML), perm.ImportOptions{}), perm.ErrProtected)

	f.proxy.resetCounts()
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(incrementalYAML), perm.ImportOptions{AllowDelete: true}))
	require.LessOrEqual(t, f.proxy.totalWrites.Load(), int64(10))

	uidAfter := f.permUIDs(t, "bigshop")
	require.Len(t, uidAfter, 151)
	for code, uid := range uidAfter {
		if oldUID, ok := uidBefore[code]; ok {
			require.Equal(t, oldUID, uid)
		} else {
			require.Equal(t, "perm_extra", code)
			require.EqualValues(t, 150, uid)
		}
	}

	fields, err := f.a.GetFieldGrants(ctx, "bigshop", perm.User("u1"), "perm_000")
	require.NoError(t, err)
	require.Empty(t, fields)

	revBeforeConflict := f.appRevision(t, "bigshop")
	conflictYAML := incrementalYAML + `
  - permission_code: perm_conflict
    permission_name: 路由冲突权限
    resources:
      - type: API
        key: GET /items/p000/{other_id}
`
	f.proxy.resetCounts()
	require.ErrorIs(t, f.a.ImportYAML(ctx, strings.NewReader(conflictYAML), perm.ImportOptions{}), perm.ErrInvalid)
	require.Zero(t, f.proxy.totalReads.Load())
	require.Zero(t, f.proxy.totalWrites.Load())
	revAfterConflict := f.appRevision(t, "bigshop")
	require.Equal(t, revBeforeConflict, revAfterConflict)
}

func TestImportYAMLDeclarativeStatusDisableAndRestore(t *testing.T) {
	f := newFixture(t, newCache())

	const fullYAML = `
app:
  app_code: shop
  app_name: 商城
data_rules:
  - rule_code: stores
    rule_name: 门店隔离
    scope_type: STORE
    expression_type: IN
  - rule_code: regions
    rule_name: 区域隔离
    scope_type: REGION
    expression_type: IN
menus:
  - menu_code: home
    menu_name: 工作台
    is_public: true
    sort_order: 1
    meta:
      path: /home
  - menu_code: order_dir
    menu_name: 订单管理
    sort_order: 2
    children:
      - menu_code: order_list
        menu_name: 订单列表
        meta:
          path: /orders
        permissions: [orders:view]
permission_groups:
  - group_code: orders
    group_name: 订单分组
permissions:
  - permission_code: orders:view
    permission_name: 查看订单
    group_code: orders
    data_rules: [stores]
    resources:
      - type: API
        key: GET /orders/{id}
      - type: BUTTON
        key: btn_orders_view
      - type: FIELD
        key: phone
        meta: {label: 手机号}
      - type: FIELD
        key: amount
        meta: {label: 金额}
  - permission_code: orders:export
    permission_name: 导出订单
    group_code: orders
    resources:
      - type: API
        key: GET /orders/export
`

	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(fullYAML), perm.ImportOptions{}))
	f.role(t, "mgr")
	require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "super", RoleName: "超管", IsSuper: true}))
	f.grant(t, perm.Role("mgr"), "orders:view", perm.Allow)
	f.grant(t, perm.Role("mgr"), "orders:export", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"mgr"}))
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u-super", []string{"super"}))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("mgr"), "stores", perm.DataScopeIDs("s1", "s2")))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("mgr"), "regions", perm.DataScopeIDs("east")))
	require.NoError(t, f.a.SetFieldGrants(ctx, "shop", perm.Role("mgr"), "orders:view", perm.FieldAccess{
		"phone":  perm.Mask,
		"amount": perm.Read,
	}))

	uidBefore := f.permUIDs(t, "shop")

	const disabledYAML = `
app:
  app_code: shop
  app_name: 商城
data_rules:
  - rule_code: stores
    rule_name: 门店隔离
    scope_type: STORE
    expression_type: IN
  - rule_code: regions
    rule_name: 区域隔离
    scope_type: REGION
    expression_type: IN
    status: disabled
menus:
  - menu_code: home
    menu_name: 工作台
    is_public: true
    sort_order: 1
    status: disabled
    meta:
      path: /home
  - menu_code: order_dir
    menu_name: 订单管理
    sort_order: 2
    children:
      - menu_code: order_list
        menu_name: 订单列表
        meta:
          path: /orders
        permissions: [orders:export]
permission_groups:
  - group_code: orders
    group_name: 订单分组
permissions:
  - permission_code: orders:view
    permission_name: 查看订单
    group_code: orders
    status: disabled
    data_rules: [stores]
    resources:
      - type: API
        key: GET /orders/{id}
      - type: BUTTON
        key: btn_orders_view
      - type: FIELD
        key: phone
        status: disabled
        meta: {label: 手机号}
      - type: FIELD
        key: amount
        status: disabled
        meta: {label: 金额}
  - permission_code: orders:export
    permission_name: 导出订单
    group_code: orders
    resources:
      - type: API
        key: GET /orders/export
`
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(disabledYAML), perm.ImportOptions{}))

	for _, uid := range []string{"u1", "u-super"} {
		sess := f.r.NewSession("shop", perm.User(uid))
		hasView, checkErr := sess.CheckPermission(ctx, "orders:view")
		require.NoError(t, checkErr)
		require.False(t, hasView)

		fields, fieldErr := sess.Permission("orders:view").FieldAccess(ctx)
		require.NoError(t, fieldErr)
		require.Empty(t, fields)
	}
	_, err := f.r.NewSession("shop", perm.User("u1")).GlobalData("regions").Scope(ctx)
	require.ErrorIs(t, err, perm.ErrNotFound)

	menuTree, err := f.r.GetMenuTree(ctx, "shop", perm.User("u1"))
	require.NoError(t, err)
	require.Len(t, menuTree, 1)
	require.Equal(t, "order_dir", menuTree[0].MenuCode)

	f.proxy.resetCounts()
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(disabledYAML), perm.ImportOptions{}))
	require.Zero(t, f.proxy.totalWrites.Load())

	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(fullYAML), perm.ImportOptions{}))
	restoredUIDs := f.permUIDs(t, "shop")
	for code, uid := range restoredUIDs {
		require.Equal(t, uidBefore[code], uid)
	}

	sess := f.r.NewSession("shop", perm.User("u1"))
	okPerm, err := sess.CheckPermission(ctx, "orders:view")
	require.NoError(t, err)
	require.True(t, okPerm)
	okAPI, err := sess.CheckAPI(ctx, "GET", "/orders/123")
	require.NoError(t, err)
	require.True(t, okAPI)
	okData, err := sess.Permission("orders:view").CheckSingleInData(ctx, "s1")
	require.NoError(t, err)
	require.True(t, okData)
	restoredFields, err := sess.Permission("orders:view").FieldAccess(ctx)
	require.NoError(t, err)
	require.Equal(t, perm.FieldAccess{"phone": perm.Mask, "amount": perm.Read}, restoredFields)
	restoredRegions, err := sess.GlobalData("regions").Scope(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{"east"}, restoredRegions.IDs)
	restoredMenus, err := sess.GetMenuTree(ctx)
	require.NoError(t, err)
	require.Len(t, restoredMenus, 2)
}

func TestImportYAMLValidatesRefsBeforeTransaction(t *testing.T) {
	f := newFixture(t, nil)

	cases := []struct {
		name    string
		yaml    string
		wantErr error
	}{
		{
			name: "invalid empty data_rule ref",
			yaml: `
app:
  app_code: new_app
  app_name: 新应用
permissions:
  - permission_code: p1
    permission_name: 权限1
    data_rules: [""]
`,
			wantErr: perm.ErrInvalid,
		},
		{
			name: "missing data_rule ref",
			yaml: `
app:
  app_code: new_app
  app_name: 新应用
permissions:
  - permission_code: p1
    permission_name: 权限1
    data_rules: ["ghost_rule"]
`,
			wantErr: perm.ErrNotFound,
		},
		{
			name: "invalid empty permission ref in menu",
			yaml: `
app:
  app_code: new_app
  app_name: 新应用
menus:
  - menu_code: m1
    menu_name: 菜单1
    permissions: [""]
`,
			wantErr: perm.ErrInvalid,
		},
		{
			name: "missing permission ref in menu",
			yaml: `
app:
  app_code: new_app
  app_name: 新应用
menus:
  - menu_code: m1
    menu_name: 菜单1
    permissions: ["ghost_perm"]
`,
			wantErr: perm.ErrNotFound,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f.proxy.resetCounts()
			err := f.a.ImportYAML(ctx, strings.NewReader(tc.yaml), perm.ImportOptions{})
			require.ErrorIs(t, err, tc.wantErr)
			require.Zero(t, f.proxy.txBegins.Load(), "should fail before opening DB transaction")
		})
	}
}

type failingWriter struct {
	err error
}

func (w failingWriter) Write([]byte) (int, error) {
	return 0, w.err
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) {
	if len(p) > 1 {
		return len(p) - 1, nil
	}
	return 0, nil
}

func TestExportYAMLAndLosslessRoundTrip(t *testing.T) {
	f := newFixture(t, nil)

	const richYAML = `
app:
  app_code: shop
  app_name: 商城后台
subject_types:
  - subject_type: DEPT
    contributor: PRINCIPAL
  - subject_type: ORG
    contributor: QUALIFIED
data_rules:
  - rule_code: custom_expr
    rule_name: 复杂条件
    scope_type: ORDER
    expression_type: CUSTOM
    expression: |-
      owner_id = :user_id
      AND amount > 100
    description: 多行表达式
    status: disabled
  - rule_code: stores
    rule_name: 门店隔离
    scope_type: STORE
    expression_type: IN
menus:
  - menu_code: home
    menu_name: 工作台
    sort_order: 1
    is_public: true
    meta: {}
  - menu_code: order_dir
    menu_name: 订单管理
    sort_order: 2
    meta:
      icon: cart
      snowflake: 9007199254740993
    children:
      - menu_code: order_list
        menu_name: 订单列表
        sort_order: 1
        meta:
          path: /orders
          hidden: true
        permissions:
          - orders:refund
          - orders:view
      - menu_code: order_legacy
        menu_name: 旧版订单
        sort_order: 2
        status: disabled
        permissions:
          - orders:view
permission_groups:
  - group_code: orders
    group_name: 订单模块
    description: 顶级分组
    sort_order: 1
permissions:
  - permission_code: orders:view
    permission_name: 查看订单
    group_code: orders
    sort_order: 1
    data_rules:
      - stores
      - custom_expr
    resources:
      - type: API
        key: GET /orders/{id}
        description: 订单详情
      - type: BUTTON
        key: btn_tags
        meta: [alpha, beta, 9007199254740993]
      - type: FIELD
        key: customer_phone
        description: 手机号
        status: disabled
        meta:
          label: 手机号
          empty_obj: {}
  - permission_code: orders:refund
    permission_name: 订单退款
    group_code: orders
    depends_on:
      - orders:view
    sort_order: 2
    status: disabled
    resources:
      - type: BUTTON
        key: btn_refund
        meta: {}
`
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(richYAML), perm.ImportOptions{}))
	f.role(t, "manager")
	f.grant(t, perm.Role("manager"), "orders:view", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"manager"}))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("manager"), "stores", perm.DataScopeIDs("s1")))

	var exported bytes.Buffer
	require.NoError(t, f.a.ExportYAML(ctx, "shop", &exported))
	yamlStr := exported.String()
	require.NotContains(t, yamlStr, "manager")
	require.Contains(t, yamlStr, "9007199254740993")
	require.Contains(t, yamlStr, "meta: {}")
	require.Contains(t, yamlStr, "status: disabled")
	require.NotContains(t, yamlStr, "status: enabled")

	revBefore := f.appRevision(t, "shop")
	f.proxy.resetCounts()

	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(yamlStr), perm.ImportOptions{}))
	require.Zero(t, f.proxy.totalWrites.Load(), "re-importing exported YAML must be a 0-write no-op")
	revAfter := f.appRevision(t, "shop")
	require.Equal(t, revBefore, revAfter)

	ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, ok)

	clonedYAML := strings.Replace(yamlStr, "app_code: shop", "app_code: shop_clone", 1)
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(clonedYAML), perm.ImportOptions{}))

	var reExported bytes.Buffer
	require.NoError(t, f.a.ExportYAML(ctx, "shop_clone", &reExported))
	require.Equal(t, yamlStr, strings.Replace(reExported.String(), "app_code: shop_clone", "app_code: shop", 1))

	require.NoError(t, f.a.SetAppStatus(ctx, "shop_clone", perm.Disabled))
	var disabledExport bytes.Buffer
	require.NoError(t, f.a.ExportYAML(ctx, "shop_clone", &disabledExport))
	require.Contains(t, disabledExport.String(), "app_code: shop_clone\n  app_name: 商城后台\n  status: disabled")

	require.ErrorIs(t, f.a.ExportYAML(ctx, " bad ", &bytes.Buffer{}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.ExportYAML(ctx, "shop", nil), perm.ErrInvalid)
	require.ErrorIs(t, f.a.ExportYAML(ctx, "no_such_app", &bytes.Buffer{}), perm.ErrNotFound)

	ioErr := errors.New("disk full")
	require.ErrorIs(t, f.a.ExportYAML(ctx, "shop", failingWriter{err: ioErr}), ioErr)
	require.ErrorIs(t, f.a.ExportYAML(ctx, "shop", shortWriter{}), io.ErrShortWrite)
}

func TestImportPermissionGroupsAndDependsOn(t *testing.T) {
	f := newFixture(t, nil)

	const badGroupYAML = `
app:
  app_code: shop
  app_name: 商城
permissions:
  - permission_code: orders:view
    permission_name: 查看订单
    group_code: missing_group
`
	require.ErrorIs(t, f.a.ImportYAML(ctx, strings.NewReader(badGroupYAML), perm.ImportOptions{}), perm.ErrNotFound)

	const badDependsYAML = `
app:
  app_code: shop
  app_name: 商城
permissions:
  - permission_code: orders:edit
    permission_name: 编辑订单
    depends_on: [orders:missing]
`
	require.ErrorIs(t, f.a.ImportYAML(ctx, strings.NewReader(badDependsYAML), perm.ImportOptions{}), perm.ErrNotFound)

	// 支持前向引用（depends_on 指向声明在后面的权限）以及引用 status: disabled 的权限
	const withGroupsYAML = `
app:
  app_code: shop
  app_name: 商城
permission_groups:
  - group_code: orders
    group_name: 订单分组
    sort_order: 1
  - group_code: unused
    group_name: 闲置分组
    sort_order: 2
permissions:
  - permission_code: orders:edit
    permission_name: 编辑订单
    group_code: orders
    depends_on: [orders:view]
  - permission_code: orders:view
    permission_name: 查看订单
    group_code: orders
  - permission_code: orders:legacy
    permission_name: 旧版依赖
    status: disabled
`
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(withGroupsYAML), perm.ImportOptions{}))

	// 仅调整分组、移除不再使用的分组及修改 depends_on（含引用禁用权限）：不需要 AllowDelete 且不递增 revision
	revBefore := f.appRevision(t, "shop")
	const metaOnlyChangedYAML = `
app:
  app_code: shop
  app_name: 商城
permission_groups:
  - group_code: orders
    group_name: 订单中心
    sort_order: 10
permissions:
  - permission_code: orders:edit
    permission_name: 编辑订单
    depends_on: [orders:view, orders:legacy]
  - permission_code: orders:view
    permission_name: 查看订单
    group_code: orders
  - permission_code: orders:legacy
    permission_name: 旧版依赖
    status: disabled
`
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(metaOnlyChangedYAML), perm.ImportOptions{}))
	require.Equal(t, revBefore, f.appRevision(t, "shop"))

	// 视图层自动过滤已禁用依赖，GetPermission 保留完整原始依赖
	editPerm, err := f.a.GetPermission(ctx, "shop", "orders:edit")
	require.NoError(t, err)
	require.Equal(t, []string{"orders:legacy", "orders:view"}, editPerm.DependsOn)

	groupView, err := f.a.GetPermissionGroupView(ctx, "shop")
	require.NoError(t, err)
	require.Len(t, groupView, 2)
	require.Equal(t, "", groupView[1].GroupCode)
	require.Len(t, groupView[1].Permissions, 1)
	require.Equal(t, []string{"orders:view"}, groupView[1].Permissions[0].DependsOn)

	groups, err := f.a.ListPermissionGroups(ctx, "shop")
	require.NoError(t, err)
	require.Len(t, groups, 1)
	require.Equal(t, "订单中心", groups[0].GroupName)

	// 批量同时更新多条权限（一条清空 depends_on，一条写入 depends_on），覆盖 CASE WHEN NULL / 非空分支
	const batchUpdateDependsYAML = `
app:
  app_code: shop
  app_name: 商城
permission_groups:
  - group_code: orders
    group_name: 订单中心
    sort_order: 10
permissions:
  - permission_code: orders:edit
    permission_name: 编辑订单
  - permission_code: orders:view
    permission_name: 查看订单
    group_code: orders
    depends_on: [orders:edit]
  - permission_code: orders:legacy
    permission_name: 旧版依赖
    status: disabled
`
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(batchUpdateDependsYAML), perm.ImportOptions{}))
	require.Equal(t, revBefore, f.appRevision(t, "shop"))

	editPerm, err = f.a.GetPermission(ctx, "shop", "orders:edit")
	require.NoError(t, err)
	require.Empty(t, editPerm.DependsOn)
	viewPerm, err := f.a.GetPermission(ctx, "shop", "orders:view")
	require.NoError(t, err)
	require.Equal(t, []string{"orders:edit"}, viewPerm.DependsOn)

	// 删除被依赖权限（orders:edit）后库内 orders:view 残留悬空 depends_on；
	// ExportConfig 应自动剔除悬空依赖（但保留存在的禁用权限依赖），保证导出结果可直接 ImportConfig 幂等重导
	require.NoError(t, f.a.UpdatePermission(ctx, "shop", perm.UpdatePermissionInput{
		PermissionCode: "orders:view",
		PermissionName: "查看订单",
		GroupCode:      "orders",
		DependsOn:      []string{"orders:edit", "orders:legacy"},
	}))
	require.NoError(t, f.a.DeletePermission(ctx, "shop", "orders:edit"))

	exported, err := f.a.ExportConfig(ctx, "shop")
	require.NoError(t, err)
	var exportedView perm.PermissionConfig
	for _, p := range exported.Permissions {
		if p.PermissionCode == "orders:view" {
			exportedView = p
		}
	}
	require.Equal(t, []string{"orders:legacy"}, exportedView.DependsOn)
	require.NoError(t, f.a.ImportConfig(ctx, exported, perm.ImportOptions{}))
}

func TestAppAdminImportMethods(t *testing.T) {
	f := newFixture(t, nil)
	shopAdmin := f.c.App("shop").Admin()
	crmAdmin := f.c.App("crm").Admin()

	// 1. AppAdmin.ImportYAML：app_code 一致时可自动创建新应用并导入
	const crmYAML = `
app:
  app_code: crm
  app_name: 客户系统
permissions:
  - permission_code: leads:view
    permission_name: 查看线索
`
	require.NoError(t, crmAdmin.ImportYAML(ctx, strings.NewReader(crmYAML), perm.ImportOptions{}))
	crmApp, err := crmAdmin.Get(ctx)
	require.NoError(t, err)
	require.Equal(t, "客户系统", crmApp.AppName)

	// 2. app_code 不一致（含其他应用或省略 app_code）时在开启 DB 事务前即报 ErrInvalid
	f.proxy.resetCounts()
	require.ErrorIs(t, shopAdmin.ImportYAML(ctx, strings.NewReader(crmYAML), perm.ImportOptions{}), perm.ErrInvalid)
	require.ErrorIs(t, shopAdmin.ImportYAML(ctx, strings.NewReader("app:\n  app_name: 缺编码\n"), perm.ImportOptions{}), perm.ErrInvalid)
	require.ErrorIs(t, shopAdmin.ImportJSON(ctx, strings.NewReader(`{"app":{"app_code":"crm","app_name":"客户系统"}}`), perm.ImportOptions{}), perm.ErrInvalid)
	require.ErrorIs(t, shopAdmin.ImportConfig(ctx, perm.AppConfig{
		App: perm.AppConfigInfo{AppCode: "crm", AppName: "客户系统"},
	}, perm.ImportOptions{}), perm.ErrInvalid)
	require.ErrorIs(t, shopAdmin.ImportConfig(ctx, perm.AppConfig{
		App: perm.AppConfigInfo{AppName: "缺编码"},
	}, perm.ImportOptions{}), perm.ErrInvalid)
	require.Zero(t, f.proxy.txBegins.Load(), "mismatched app_code must fail before opening DB transaction")

	// 3. AppAdmin 本身绑定非法 app_code 或 nil 接收者均返回 ErrInvalid
	badAdmin := f.c.App("bad:code").Admin()
	require.ErrorIs(t, badAdmin.ImportConfig(ctx, perm.AppConfig{
		App: perm.AppConfigInfo{AppCode: "bad:code", AppName: "Bad"},
	}, perm.ImportOptions{}), perm.ErrInvalid)
	require.ErrorIs(t, badAdmin.ImportYAML(ctx, strings.NewReader(crmYAML), perm.ImportOptions{}), perm.ErrInvalid)
	require.ErrorIs(t, badAdmin.ImportJSON(ctx, strings.NewReader(`{"app":{"app_code":"bad:code","app_name":"Bad"}}`), perm.ImportOptions{}), perm.ErrInvalid)
	var nilAdmin *perm.AppAdmin
	require.ErrorIs(t, nilAdmin.ImportConfig(ctx, perm.AppConfig{}, perm.ImportOptions{}), perm.ErrInvalid)
	require.ErrorIs(t, nilAdmin.ImportYAML(ctx, strings.NewReader(crmYAML), perm.ImportOptions{}), perm.ErrInvalid)
	require.ErrorIs(t, nilAdmin.ImportJSON(ctx, strings.NewReader(`{}`), perm.ImportOptions{}), perm.ErrInvalid)

	// 4. AppAdmin.ImportJSON 与 AppAdmin.ImportConfig 正常导入及严格校验
	require.ErrorIs(t, crmAdmin.ImportJSON(ctx, nil, perm.ImportOptions{}), perm.ErrInvalid)
	require.ErrorIs(t, crmAdmin.ImportYAML(ctx, nil, perm.ImportOptions{}), perm.ErrInvalid)
	require.ErrorIs(t, crmAdmin.ImportJSON(ctx, strings.NewReader(`{"app":{"app_code":"crm","app_name":"客户系统"},"unknown_field":1}`), perm.ImportOptions{}), perm.ErrInvalid)

	var jsonBuf bytes.Buffer
	require.NoError(t, crmAdmin.ExportJSON(ctx, &jsonBuf))
	require.NoError(t, crmAdmin.ImportJSON(ctx, &jsonBuf, perm.ImportOptions{}))

	cfg, err := crmAdmin.ExportConfig(ctx)
	require.NoError(t, err)
	cfg.App.AppName = "CRM v2"
	require.NoError(t, crmAdmin.ImportConfig(ctx, cfg, perm.ImportOptions{}))
	crmApp, err = crmAdmin.Get(ctx)
	require.NoError(t, err)
	require.Equal(t, "CRM v2", crmApp.AppName)
}
