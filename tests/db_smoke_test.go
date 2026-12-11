package perm_test

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"

	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
	"github.com/welllog/perm"
	"golang.org/x/sync/errgroup"
)

func TestMySQLSmoke(t *testing.T) {
	dsn := os.Getenv("PERM_MYSQL_DSN")
	if dsn == "" {
		t.Skip("PERM_MYSQL_DSN not set")
	}
	db, err := sql.Open("mysql", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	require.NoError(t, db.PingContext(ctx))

	runDialectSmoke(t, db, perm.MySQL, "mysql_smoke")
}

func TestPostgresSmoke(t *testing.T) {
	dsn := os.Getenv("PERM_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("PERM_POSTGRES_DSN not set")
	}
	db, err := sql.Open("pgx", dsn)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	require.NoError(t, db.PingContext(ctx))

	runDialectSmoke(t, db, perm.Postgres, "pg_smoke")
}

func runDialectSmoke(t *testing.T, db *sql.DB, dialect perm.Dialect, appPrefix string) {
	t.Helper()

	ddl, err := perm.SchemaSQL(dialect)
	require.NoError(t, err)
	require.NotEmpty(t, ddl)
	require.NoError(t, perm.Migrate(ctx, db, dialect))

	c, err := perm.New(perm.Options{DB: db, Dialect: dialect, Cache: newCache()})
	require.NoError(t, err)
	t.Cleanup(c.Close)

	appCode := fmt.Sprintf("%s_%d", appPrefix, os.Getpid())
	app := c.App(appCode)
	a := app.Admin()
	r := app.Runtime()

	_ = a.Delete(ctx, perm.DeleteOptions{Force: true})
	t.Cleanup(func() {
		_ = a.Delete(context.Background(), perm.DeleteOptions{Force: true})
	})

	require.NoError(t, c.Admin().CreateApp(ctx, perm.CreateAppInput{AppCode: appCode, AppName: "Smoke App"}))
	require.ErrorIs(t, c.Admin().CreateApp(ctx, perm.CreateAppInput{AppCode: appCode, AppName: "Dup"}), perm.ErrAlreadyExists)

	var eg errgroup.Group
	for i := range 10 {
		eg.Go(func() error {
			return a.CreatePermission(ctx, perm.CreatePermissionInput{
				PermissionCode: fmt.Sprintf("p_%02d", i),
				PermissionName: fmt.Sprintf("Perm %d", i),
			})
		})
	}
	require.NoError(t, eg.Wait())

	require.NoError(t, a.CreateRole(ctx, perm.CreateRoleInput{RoleCode: "mgr", RoleName: "Manager"}))
	require.NoError(t, a.CreateResource(ctx, perm.CreateResourceInput{
		PermissionCode: "p_00",
		ResourceType:   perm.API,
		ResourceKey:    "GET /smoke/{id}",
	}))
	require.NoError(t, a.CreateResource(ctx, perm.CreateResourceInput{
		PermissionCode: "p_00",
		ResourceType:   perm.Field,
		ResourceKey:    "secret",
	}))
	require.NoError(t, a.CreateDataRule(ctx, perm.CreateDataRuleInput{
		RuleCode:       "stores",
		RuleName:       "Stores",
		ScopeType:      "STORE",
		ExpressionType: perm.In,
	}))
	require.NoError(t, a.SetPermissionDataRules(ctx, "p_00", []string{"stores"}))
	require.NoError(t, a.AddPermissionGrants(ctx, perm.Role("mgr"), []perm.Grant{{PermissionCode: "p_00", Effect: perm.Allow}}))
	require.NoError(t, a.SetDataScopes(ctx, perm.Role("mgr"), "stores", perm.DataScopeIDs("s1")))
	require.NoError(t, a.SetFieldGrants(ctx, perm.Role("mgr"), "p_00", perm.FieldAccess{"secret": perm.Mask}))
	require.NoError(t, a.AddRoleUsers(ctx, "mgr", []string{"u1"}))

	sess := r.NewSession(perm.User("u1"))
	dec, err := sess.AuthorizeAPI(ctx, "GET", "/smoke/123")
	require.NoError(t, err)
	require.True(t, dec.Allowed())
	require.Equal(t, []string{"p_00"}, dec.Permissions())

	ok, err := dec.CheckData(ctx, "stores", "s1")
	require.NoError(t, err)
	require.True(t, ok)

	fields, err := dec.FieldAccess(ctx)
	require.NoError(t, err)
	require.Equal(t, perm.FieldAccess{"secret": perm.Mask}, fields)

	require.NoError(t, a.CreateRole(ctx, perm.CreateRoleInput{RoleCode: strings.ToUpper("mgr"), RoleName: "UpperMgr"}))
	require.NoError(t, a.SetUserRoles(ctx, "u2", []string{"mgr"}))
	require.NoError(t, a.PurgeSubject(ctx, perm.User("u2")))
	u2Roles, err := a.GetUserRoles(ctx, "u2")
	require.NoError(t, err)
	require.Empty(t, u2Roles)

	var grantEG errgroup.Group
	for i := range 6 {
		grants := []perm.Grant{
			{PermissionCode: "p_01", Effect: perm.Allow},
			{PermissionCode: "p_02", Effect: perm.Allow},
			{PermissionCode: "p_03", Effect: perm.Deny},
		}
		if i%2 == 1 {
			grants = []perm.Grant{
				{PermissionCode: "p_03", Effect: perm.Deny},
				{PermissionCode: "p_02", Effect: perm.Allow},
				{PermissionCode: "p_01", Effect: perm.Allow},
			}
		}
		grantEG.Go(func() error {
			return a.AddPermissionGrants(ctx, perm.User("u_conc"), grants)
		})
	}
	require.NoError(t, grantEG.Wait())

	if dialect == perm.Postgres {
		require.NoError(t, a.CreateRole(ctx, perm.CreateRoleInput{RoleCode: "r_a", RoleName: "A"}))
		require.NoError(t, a.CreateRole(ctx, perm.CreateRoleInput{RoleCode: "r_b", RoleName: "B"}))
		require.NoError(t, a.CreateRole(ctx, perm.CreateRoleInput{RoleCode: "r_c", RoleName: "C"}))
		for range 10 {
			require.NoError(t, a.SetUserRoles(ctx, "u_pg_set", []string{"r_a"}))
			var setEG errgroup.Group
			setEG.Go(func() error { return a.SetUserRoles(ctx, "u_pg_set", []string{"r_b"}) })
			setEG.Go(func() error { return a.SetUserRoles(ctx, "u_pg_set", []string{"r_c"}) })
			require.NoError(t, setEG.Wait())
			gotRoles, getErr := a.GetUserRoles(ctx, "u_pg_set")
			require.NoError(t, getErr)
			require.Len(t, gotRoles, 1, "Postgres concurrent SetUserRoles must not produce union: %v", gotRoles)
		}
	}

	require.NoError(t, a.AddPermissionGrants(ctx, perm.Sub("DEPT", "d_smoke"), []perm.Grant{{PermissionCode: "p_01", Effect: perm.Allow}}))
	require.NoError(t, a.SetSubjectType(ctx, perm.SubjectTypeInput{SubjectType: "DEPT", Contributor: perm.Principal}))
	deptGrants, err := a.GetPermissionGrants(ctx, perm.Sub("DEPT", "d_smoke"), true)
	require.NoError(t, err)
	require.Empty(t, deptGrants)

	// 覆盖权限分组、视图、纯 ALLOW 接口以及批量 CASE WHEN 更新 depends_on（含非空与 NULL）
	require.NoError(t, a.CreatePermissionGroup(ctx, perm.CreatePermissionGroupInput{
		GroupCode: "g_smoke",
		GroupName: "冒烟分组",
		SortOrder: 1,
	}))
	require.NoError(t, a.UpdatePermission(ctx, perm.UpdatePermissionInput{
		PermissionCode: "p_01",
		PermissionName: "Perm 1",
		GroupCode:      "g_smoke",
		DependsOn:      []string{"p_00"},
	}))
	require.NoError(t, a.CreateMenu(ctx, perm.CreateMenuInput{
		MenuCode: "m_smoke",
		MenuName: "冒烟菜单",
	}))
	require.NoError(t, a.SetMenuPermissions(ctx, "m_smoke", []string{"p_00", "p_01"}))
	groupView, err := a.GetPermissionGroupView(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, groupView)
	menuPermTree, err := a.GetMenuPermissionTree(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, menuPermTree)

	require.NoError(t, a.SetAllowPermissions(ctx, perm.Role("mgr"), []string{"p_00", "p_01", "p_00"}))
	allowCodes, err := a.GetAllowPermissions(ctx, perm.Role("mgr"), false)
	require.NoError(t, err)
	require.Equal(t, []string{"p_00", "p_01"}, allowCodes)

	exported, err := a.ExportConfig(ctx)
	require.NoError(t, err)
	for i := range exported.Permissions {
		switch exported.Permissions[i].PermissionCode {
		case "p_01":
			exported.Permissions[i].DependsOn = nil // 触发 CASE WHEN ... THEN NULL
		case "p_02":
			exported.Permissions[i].GroupCode = "g_smoke"
			exported.Permissions[i].DependsOn = []string{"p_00"} // 触发 CASE WHEN ... THEN ?
		}
	}
	require.NoError(t, a.ImportConfig(ctx, exported, perm.ImportOptions{}))
	p01, err := a.GetPermission(ctx, "p_01")
	require.NoError(t, err)
	require.Empty(t, p01.DependsOn)
	p02, err := a.GetPermission(ctx, "p_02")
	require.NoError(t, err)
	require.Equal(t, []string{"p_00"}, p02.DependsOn)

	require.ErrorIs(t, a.Delete(ctx, perm.DeleteOptions{}), perm.ErrProtected)
	require.NoError(t, a.Delete(ctx, perm.DeleteOptions{Force: true}))
	_, err = a.Get(ctx)
	require.ErrorIs(t, err, perm.ErrNotFound)
}
