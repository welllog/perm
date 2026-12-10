package perm_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/welllog/perm"
)

func TestSchemaSQLAndMigrateIdempotency(t *testing.T) {
	tables := []string{
		"auth_app",
		"auth_subject_type",
		"auth_role",
		"auth_permission",
		"auth_permission_resource",
		"auth_menu",
		"auth_menu_permission",
		"auth_data_rule",
		"auth_permission_data_rule",
		"auth_user_role",
		"auth_grant",
		"auth_grant_data_scope",
		"auth_grant_field_rule",
	}

	for _, dialect := range []perm.Dialect{perm.MySQL, perm.Postgres, perm.SQLite} {
		ddl, err := perm.SchemaSQL(dialect)
		require.NoError(t, err, "dialect=%s", dialect)
		require.NotEmpty(t, ddl, "dialect=%s", dialect)
		for _, table := range tables {
			require.Contains(t, ddl, table, "dialect=%s missing table %s", dialect, table)
		}
		require.Contains(t, ddl, "ix_permission_parent", "dialect=%s missing permission parent index", dialect)
		require.Contains(t, ddl, "ix_menu_parent", "dialect=%s missing menu parent index", dialect)
		require.Contains(t, ddl, "ix_grant_runtime", "dialect=%s missing grant runtime covering index", dialect)
	}

	_, err := perm.SchemaSQL(perm.Dialect("oracle"))
	require.ErrorIs(t, err, perm.ErrInvalid)
	require.ErrorIs(t, perm.Migrate(ctx, nil, perm.SQLite), perm.ErrInvalid)
	require.ErrorIs(t, perm.Migrate(ctx, newSQLProxy(t).rawDB, perm.Dialect("bad")), perm.ErrInvalid)

	proxy := newSQLProxy(t)
	require.NoError(t, perm.Migrate(ctx, proxy.rawDB, perm.SQLite))
	require.NoError(t, perm.Migrate(ctx, proxy.rawDB, perm.SQLite))
}

func TestSQLStoreLargeBatchesAndBulkCaseUpdate(t *testing.T) {
	f := newFixture(t, newCache())

	const n = 550
	perms := make([]perm.CreatePermissionInput, n)
	grants := make([]perm.Grant, n)
	scopes := make([]string, n)
	roles := make([]perm.CreateRoleInput, n)
	roleCodes := make([]string, n)
	userIDs := make([]string, n)

	var yamlBuilder strings.Builder
	yamlBuilder.WriteString("app:\n  app_code: shop\n  app_name: 大批量测试\npermissions:\n")
	for i := range n {
		pCode := fmt.Sprintf("p_%04d", i)
		perms[i] = perm.CreatePermissionInput{
			PermissionCode: pCode,
			PermissionName: fmt.Sprintf("权限_%04d", i),
			SortOrder:      i,
		}
		grants[i] = perm.Grant{PermissionCode: pCode, Effect: perm.Allow}
		scopes[i] = fmt.Sprintf("scope_%04d", i)
		rCode := fmt.Sprintf("role_%04d", i)
		roles[i] = perm.CreateRoleInput{RoleCode: rCode, RoleName: rCode}
		roleCodes[i] = rCode
		userIDs[i] = fmt.Sprintf("u_%04d", i)

		fmt.Fprintf(&yamlBuilder, "  - permission_code: %s\n    permission_name: 权限V2_%04d\n    description: updated_%04d\n    sort_order: %d\n",
			pCode, i, i, n-i)
	}

	require.NoError(t, f.a.CreatePermissions(ctx, "shop", perms))
	beforeUIDs := f.permUIDs(t, "shop")
	require.Len(t, beforeUIDs, n)
	require.EqualValues(t, n, f.appRuntime(t, "shop").PermUIDSeq)

	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(yamlBuilder.String()), perm.ImportOptions{AllowDelete: true}))
	afterUIDs := f.permUIDs(t, "shop")
	for code, uid := range beforeUIDs {
		require.Equal(t, uid, afterUIDs[code])
	}
	listed, err := f.a.ListPermissions(ctx, "shop", true)
	require.NoError(t, err)
	require.Len(t, listed, n)
	require.Equal(t, "p_0549", listed[0].PermissionCode)
	require.Equal(t, "权限V2_0549", listed[0].PermissionName)

	require.NoError(t, f.a.SetPermissionGrants(ctx, "shop", perm.User("u_bulk"), grants))
	gotGrants, err := f.a.GetPermissionGrants(ctx, "shop", perm.User("u_bulk"), true)
	require.NoError(t, err)
	require.Len(t, gotGrants, n)

	toRemove := make([]string, 520)
	for i := range 520 {
		toRemove[i] = perms[i].PermissionCode
	}
	require.NoError(t, f.a.RemovePermissionGrants(ctx, "shop", perm.User("u_bulk"), toRemove))
	gotGrants, err = f.a.GetPermissionGrants(ctx, "shop", perm.User("u_bulk"), true)
	require.NoError(t, err)
	require.Len(t, gotGrants, 30)

	f.rule(t, "stores", perm.In)
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "p_0549", []string{"stores"}))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.User("u_bulk"), "stores", perm.DataScopeIDs(scopes...)))
	savedScopes, err := f.a.GetDataScopes(ctx, "shop", perm.User("u_bulk"), "stores")
	require.NoError(t, err)
	require.Len(t, savedScopes.IDs, n)

	candidates := append(append([]string(nil), scopes...), "missing_scope_1", "missing_scope_2")
	batchCheck, err := f.r.NewSession("shop", perm.User("u_bulk")).Permission("p_0549").CheckDataBatch(ctx, "stores", candidates)
	require.NoError(t, err)
	require.Len(t, batchCheck, len(candidates))
	require.True(t, batchCheck["scope_0000"])
	require.True(t, batchCheck["scope_0549"])
	require.False(t, batchCheck["missing_scope_1"])
	require.False(t, batchCheck["missing_scope_2"])

	for _, r := range roles {
		require.NoError(t, f.a.CreateRole(ctx, "shop", r))
	}
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u_bulk", roleCodes))
	userRoles, err := f.a.GetUserRoles(ctx, "shop", "u_bulk")
	require.NoError(t, err)
	require.Len(t, userRoles, n)

	require.NoError(t, f.a.AddRoleUsers(ctx, "shop", "role_0000", userIDs))
	boundUsers, err := f.a.ListRoleUserIDs(ctx, "shop", "role_0000")
	require.NoError(t, err)
	// u_bulk 此前已绑定到 role_0000，因此总计为 n+1 个用户。
	require.Len(t, boundUsers, n+1)
	require.NoError(t, f.a.RemoveRoleUsers(ctx, "shop", "role_0000", userIDs[:520]))
	boundUsers, err = f.a.ListRoleUserIDs(ctx, "shop", "role_0000")
	require.NoError(t, err)
	require.Len(t, boundUsers, 31)
}

func TestSQLStoreUniqueViolationsAllEntities(t *testing.T) {
	f := newFixture(t, nil)

	require.ErrorIs(t, f.a.CreateApp(ctx, perm.CreateAppInput{AppCode: "shop", AppName: "dup"}), perm.ErrAlreadyExists)
	f.role(t, "r1")
	require.ErrorIs(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "r1", RoleName: "dup"}), perm.ErrAlreadyExists)
	f.permission(t, "p1", "")
	require.ErrorIs(t, f.a.CreatePermission(ctx, "shop", perm.CreatePermissionInput{PermissionCode: "p1", PermissionName: "dup"}), perm.ErrAlreadyExists)
	f.resource(t, "p1", perm.API, "GET /items", "")
	require.ErrorIs(t, f.a.CreateResource(ctx, "shop", perm.CreateResourceInput{PermissionCode: "p1", ResourceType: perm.API, ResourceKey: "GET /items"}), perm.ErrAlreadyExists)
	f.menu(t, "m1", "")
	require.ErrorIs(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{MenuCode: "m1", MenuName: "dup"}), perm.ErrAlreadyExists)
	f.rule(t, "d1", perm.In)
	require.ErrorIs(t, f.a.CreateDataRule(ctx, "shop", perm.CreateDataRuleInput{RuleCode: "d1", RuleName: "dup", ScopeType: "STORE", ExpressionType: perm.In}), perm.ErrAlreadyExists)
}
