package perm_test

import (
	"github.com/welllog/perm"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const initialYAML = `
app:
  app_code: shop
  app_name: 商城
  mode: UNIFIED_TREE
subject_types:
  - subject_type: DEPT
    contributor: PRINCIPAL
data_rules:
  - rule_code: stores
    rule_name: 门店
    scope_type: STORE
    expression_type: IN
permissions:
  - permission_code: root
    permission_name: 目录
    resources:
      - type: MENU
        key: root_menu
        meta: {menu_type: DIR}
    children:
      - permission_code: view
        permission_name: 查看
        data_rules: [stores]
        resources:
          - type: FIELD
            key: phone
          - type: API
            key: GET /orders/{id}
`
const movedYAML = `
app:
  app_code: shop
  app_name: 商城新版
  mode: UNIFIED_TREE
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
	f := newFixture(t, newCache(), perm.Brace, perm.UnifiedTree)
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(initialYAML), perm.ImportOptions{}))
	f.role(t, "r")
	f.grant(t, perm.Role("r"), "view", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "5", []string{"r"}))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("r"), "stores", []string{"s1"}))
	require.NoError(t, f.a.SetFieldRules(ctx, "shop", perm.Role("r"), "view", perm.FieldAccess{"phone": perm.Read}))
	before, e := f.a.ListPermissions(ctx, "shop")
	require.NoError(t, e)
	for range 2 {
		require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(movedYAML), perm.ImportOptions{}))
	}
	after, e := f.a.ListPermissions(ctx, "shop")
	require.NoError(t, e)
	require.Len(t, after, 2)
	ids := map[string]perm.Permission{}
	for _, p := range before {
		ids[p.PermissionCode] = p
	}
	for _, p := range after {
		require.Equal(t, ids[p.PermissionCode].PermUID, p.PermUID)
		require.Equal(t, ids[p.PermissionCode].ID, p.ID)
		if p.PermissionCode == "view" {
			require.Empty(t, p.ParentCode)
		}
	}
	app, e := f.a.GetApp(ctx, "shop")
	require.NoError(t, e)
	require.EqualValues(t, 2, app.PermUIDSeq)
	ok, e := f.r.CheckPermissionSingleInData(ctx, "shop", "view", "s1", perm.User("5"))
	require.NoError(t, e)
	require.True(t, ok)
	fields, e := f.r.GetFieldAccess(ctx, "shop", "view", perm.User("5"))
	require.NoError(t, e)
	require.Equal(t, perm.FieldAccess{"phone": perm.Read}, fields)
	roles, e := f.a.ListRoleBriefs(ctx, "shop", true)
	require.NoError(t, e)
	require.Len(t, roles, 1)
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(movedYAML), perm.ImportOptions{PrunePermissions: true}))
	after, e = f.a.ListPermissions(ctx, "shop")
	require.NoError(t, e)
	require.Len(t, after, 1)
	require.Equal(t, "view", after[0].PermissionCode)
}
func TestImportStrictResourcesAndRollback(t *testing.T) {
	f := newFixture(t, nil, perm.Brace, perm.UnifiedTree)
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(initialYAML), perm.ImportOptions{}))
	f.grant(t, perm.User("5"), "view", perm.Allow)
	require.NoError(t, f.a.SetFieldRules(ctx, "shop", perm.User("5"), "view", perm.FieldAccess{"phone": perm.Read}))
	withoutResources := `app: {app_code: shop, app_name: 商城, mode: UNIFIED_TREE}
permissions:
  - permission_code: view
    permission_name: 查看
`
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(withoutResources), perm.ImportOptions{}))
	rs, e := f.a.ListResources(ctx, "shop", "view")
	require.NoError(t, e)
	require.Empty(t, rs)
	fields, e := f.a.GetFieldRules(ctx, "shop", perm.User("5"), "view")
	require.NoError(t, e)
	require.Empty(t, fields)
	grants, e := f.a.GetPermissionGrants(ctx, "shop", perm.User("5"))
	require.NoError(t, e)
	require.Len(t, grants, 1)
	before, e := f.a.GetApp(ctx, "shop")
	require.NoError(t, e)
	bad := strings.Replace(movedYAML, "GET /orders/{id}", "GET /orders/:id", 1)
	require.ErrorIs(t, f.a.ImportYAML(ctx, strings.NewReader(bad), perm.ImportOptions{}), perm.ErrInvalid)
	after, e := f.a.GetApp(ctx, "shop")
	require.NoError(t, e)
	require.Equal(t, before.Revision, after.Revision)
	require.Equal(t, before.AppName, after.AppName)
}
func TestImportPruneAndUnknownFields(t *testing.T) {
	f := newFixture(t, nil, perm.Brace, perm.UnifiedTree)
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(initialYAML), perm.ImportOptions{}))
	f.role(t, "keep")
	empty := `app: {app_code: shop, app_name: 商城, mode: UNIFIED_TREE}`
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(empty), perm.ImportOptions{PrunePermissions: true, PruneMenus: true, PruneDataRules: true, PruneSubjectTypes: true}))
	ps, e := f.a.ListPermissions(ctx, "shop")
	require.NoError(t, e)
	require.Empty(t, ps)
	rules, e := f.a.ListDataRules(ctx, "shop")
	require.NoError(t, e)
	require.Empty(t, rules)
	types, e := f.a.ListSubjectTypes(ctx, "shop")
	require.NoError(t, e)
	require.Empty(t, types)
	roles, e := f.a.ListRoleBriefs(ctx, "shop", true)
	require.NoError(t, e)
	require.Len(t, roles, 1)
	require.ErrorIs(t, f.a.ImportYAML(ctx, strings.NewReader(empty+"\nroles: []"), perm.ImportOptions{}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.ImportYAML(ctx, strings.NewReader(empty+"\n---\n{}"), perm.ImportOptions{}), perm.ErrInvalid)
}
func TestImportPermissionDriven(t *testing.T) {
	f := newFixture(t, nil, perm.Brace, perm.PermissionDriven)
	doc := `app: {app_code: shop, app_name: 商城, mode: PERMISSION_DRIVEN}
menus:
  - menu_code: root
    menu_name: 根
    menu_type: DIR
    children:
      - menu_code: page
        menu_name: 页面
        menu_type: MENU
        permissions: [view]
permissions:
  - permission_code: view
    permission_name: 查看
`
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(doc), perm.ImportOptions{}))
	f.grant(t, perm.User("5"), "view", perm.Allow)
	tree, e := f.r.GetMenuTree(ctx, "shop", perm.User("5"))
	require.NoError(t, e)
	require.Len(t, tree, 1)
	require.Len(t, tree[0].Children, 1)
	require.NoError(t, f.a.SetMenuStatus(ctx, "shop", "page", perm.Disabled))
	tree, e = f.r.GetMenuTree(ctx, "shop", perm.User("5"))
	require.NoError(t, e)
	require.Empty(t, tree)
}

func TestImportYAMLSizeLimit(t *testing.T) {
	f := newFixture(t, nil, perm.Brace, perm.DualTrack)
	prefix := "app: {app_code: shop, app_name: Changed, mode: DUAL_TRACK}\n"
	atLimit := prefix + strings.Repeat("\n", (16<<20)-len(prefix))
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(atLimit), perm.ImportOptions{}))
	before, e := f.a.GetApp(ctx, "shop")
	require.NoError(t, e)
	tooLarge := strings.NewReader(atLimit + "\n---\n{}\n")
	require.ErrorIs(t, f.a.ImportYAML(ctx, tooLarge, perm.ImportOptions{}), perm.ErrInvalid)
	after, e := f.a.GetApp(ctx, "shop")
	require.NoError(t, e)
	require.Equal(t, before.Revision, after.Revision)
}

func TestImportModeChangeRequiresRemovingMenus(t *testing.T) {
	f := newFixture(t, nil, perm.Brace, perm.DualTrack)
	f.menu(t, "old", "")
	user := perm.User("5")
	require.NoError(t, f.a.SaveMenuGrants(ctx, "shop", user, []perm.MenuGrant{{MenuCode: "old", Effect: perm.Allow}}, perm.SaveOptions{}))
	doc := `app: {app_code: shop, app_name: Changed, mode: PERMISSION_DRIVEN}`
	require.ErrorIs(t, f.a.UpdateApp(ctx, perm.App{AppCode: "shop", AppName: "Changed", Config: perm.AppConfig{Mode: perm.PermissionDriven}}), perm.ErrMode)
	require.ErrorIs(t, f.a.ImportYAML(ctx, strings.NewReader(doc), perm.ImportOptions{PruneMenus: true}), perm.ErrMode)
	app, e := f.a.GetApp(ctx, "shop")
	require.NoError(t, e)
	require.Equal(t, perm.DualTrack, app.Config.Mode)
	grants, e := f.a.GetMenuGrants(ctx, "shop", user)
	require.NoError(t, e)
	require.Len(t, grants, 1)
	require.NoError(t, f.a.DeleteMenu(ctx, "shop", "old", perm.DeleteOptions{}))
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(doc), perm.ImportOptions{}))
	app, e = f.a.GetApp(ctx, "shop")
	require.NoError(t, e)
	require.Equal(t, perm.PermissionDriven, app.Config.Mode)
}
