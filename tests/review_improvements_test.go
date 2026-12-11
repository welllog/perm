package perm_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/welllog/perm"

	"github.com/stretchr/testify/require"
)

func TestTimezoneLocationDefaultAndCustom(t *testing.T) {
	// 1. 默认 Location 为 time.Local。
	fDefault := newFixture(t, nil)
	appDefault, err := fDefault.a.GetApp(ctx, "shop")
	require.NoError(t, err)
	require.Equal(t, time.Local, appDefault.CreatedAt.Location())
	require.Equal(t, time.Local, appDefault.UpdatedAt.Location())

	// 2. 自定义东 8 区与西 5 区，验证写入/读取均准确使用目标时区。
	for _, tc := range []struct {
		name   string
		loc    *time.Location
		offset string
	}{
		{"CST+8", time.FixedZone("CST", 8*3600), "+08:00"},
		{"EST-5", time.FixedZone("EST", -5*3600), "-05:00"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proxy := newSQLProxy(t)
			require.NoError(t, perm.Migrate(ctx, proxy.proxyDB, perm.SQLite))
			client, err := perm.New(perm.Options{
				DB:       proxy.proxyDB,
				Dialect:  perm.SQLite,
				Location: tc.loc,
			})
			require.NoError(t, err)
			t.Cleanup(client.Close)

			a := client.Admin()
			require.NoError(t, a.CreateApp(ctx, perm.CreateAppInput{AppCode: "tz_app", AppName: "时区应用"}))
			require.NoError(t, a.CreateRole(ctx, "tz_app", perm.CreateRoleInput{RoleCode: "r1", RoleName: "角色1"}))
			require.NoError(t, a.CreatePermission(ctx, "tz_app", perm.CreatePermissionInput{PermissionCode: "p1", PermissionName: "权限1"}))
			require.NoError(t, a.CreateMenu(ctx, "tz_app", perm.CreateMenuInput{MenuCode: "m1", MenuName: "菜单1"}))
			require.NoError(t, a.CreateDataRule(ctx, "tz_app", perm.CreateDataRuleInput{
				RuleCode:       "dr1",
				RuleName:       "规则1",
				ScopeType:      "STORE",
				ExpressionType: perm.In,
			}))

			app, err := a.GetApp(ctx, "tz_app")
			require.NoError(t, err)
			require.Equal(t, tc.loc, app.CreatedAt.Location())
			require.Equal(t, tc.loc, app.UpdatedAt.Location())
			encodedApp, err := json.Marshal(app)
			require.NoError(t, err)
			require.Contains(t, string(encodedApp), tc.offset)

			role, err := a.GetRole(ctx, "tz_app", "r1")
			require.NoError(t, err)
			require.Equal(t, tc.loc, role.CreatedAt.Location())

			p, err := a.GetPermission(ctx, "tz_app", "p1")
			require.NoError(t, err)
			require.Equal(t, tc.loc, p.CreatedAt.Location())

			m, err := a.GetMenu(ctx, "tz_app", "m1")
			require.NoError(t, err)
			require.Equal(t, tc.loc, m.CreatedAt.Location())

			dr, err := a.GetDataRule(ctx, "tz_app", "dr1")
			require.NoError(t, err)
			require.Equal(t, tc.loc, dr.CreatedAt.Location())
		})
	}
}

func TestUpdateAppAndSetAppStatusSingleUpdateSQL(t *testing.T) {
	f := newFixture(t, newCache())

	// 1. UpdateApp 同时改名称与状态：对 auth_app 仅发 1 条 UPDATE SQL，同时递增 revision。
	revBefore := f.appRevision(t, "shop")
	f.proxy.resetCounts()
	require.NoError(t, f.a.UpdateApp(ctx, "shop", perm.UpdateAppInput{
		AppName: "新商城",
		Status:  perm.Disabled,
	}))
	require.Equal(t, revBefore+1, f.appRevision(t, "shop"))
	require.EqualValues(t, 1, f.proxy.totalWrites.Load(), "UpdateApp with status change must execute single UPDATE")
	require.EqualValues(t, 1, f.proxy.bumpRevisionCalls.Load())

	// 2. UpdateApp 名称与状态均未变化：0 写库，revision 不变。
	revBefore = f.appRevision(t, "shop")
	f.proxy.resetCounts()
	require.NoError(t, f.a.UpdateApp(ctx, "shop", perm.UpdateAppInput{
		AppName: "新商城",
		Status:  perm.Disabled,
	}))
	require.Equal(t, revBefore, f.appRevision(t, "shop"))
	require.Zero(t, f.proxy.totalWrites.Load())

	// 3. SetAppStatus 状态变化：对 auth_app 仅发 1 条 UPDATE SQL，同时递增 revision。
	revBefore = f.appRevision(t, "shop")
	f.proxy.resetCounts()
	require.NoError(t, f.a.SetAppStatus(ctx, "shop", perm.Enabled))
	require.Equal(t, revBefore+1, f.appRevision(t, "shop"))
	require.EqualValues(t, 1, f.proxy.totalWrites.Load(), "SetAppStatus must execute single UPDATE")
	require.EqualValues(t, 1, f.proxy.bumpRevisionCalls.Load())

	// 4. SetAppStatus 同状态幂等：0 写库。
	f.proxy.resetCounts()
	require.NoError(t, f.a.SetAppStatus(ctx, "shop", perm.Enabled))
	require.Zero(t, f.proxy.totalWrites.Load())

	// 5. ImportConfig 同时修改 AppName 与 Status：对 auth_app 合并为单条 UPDATE SQL，同时递增 revision。
	revBefore = f.appRevision(t, "shop")
	f.proxy.resetCounts()
	require.NoError(t, f.a.ImportConfig(ctx, perm.AppConfig{
		App: perm.AppConfigInfo{
			AppCode: "shop",
			AppName: "导入改名并停用",
			Status:  perm.Disabled,
		},
	}, perm.ImportOptions{}))
	require.Equal(t, revBefore+1, f.appRevision(t, "shop"))
	require.EqualValues(t, 1, f.proxy.totalWrites.Load(), "ImportConfig updating app + bumping revision must execute single UPDATE")
	require.EqualValues(t, 1, f.proxy.bumpRevisionCalls.Load())
}

func TestDataRuleUpdateRevisionPolicy(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache)
	f.permission(t, "orders:view", "")
	f.grant(t, perm.User("u1"), "orders:view", perm.Allow)
	// 0. 创建禁用态数据规则不递增版本；创建启用态数据规则递增版本。
	revBeforeCreate := f.appRevision(t, "shop")
	require.NoError(t, f.a.CreateDataRule(ctx, "shop", perm.CreateDataRuleInput{
		RuleCode:       "disabled_init",
		RuleName:       "初始禁用规则",
		ScopeType:      "ORDER",
		ExpressionType: perm.In,
		Status:         perm.Disabled,
	}))
	require.Equal(t, revBeforeCreate, f.appRevision(t, "shop"))

	require.NoError(t, f.a.CreateDataRule(ctx, "shop", perm.CreateDataRuleInput{
		RuleCode:       "owner_only",
		RuleName:       "本人数据",
		ScopeType:      "ORDER",
		ExpressionType: perm.Custom,
		Expression:     "owner_id = :user_id",
		Description:    "初始描述",
	}))
	require.Equal(t, revBeforeCreate+1, f.appRevision(t, "shop"))
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "orders:view", []string{"owner_only"}))

	// 1. 启用态仅改 RuleName / Description：落库成功但 revision 不递增。
	revBefore := f.appRevision(t, "shop")
	require.NoError(t, f.a.UpdateDataRule(ctx, "shop", perm.UpdateDataRuleInput{
		RuleCode:    "owner_only",
		RuleName:    "本人订单",
		Expression:  "owner_id = :user_id",
		Description: "更新后的说明",
	}))
	require.Equal(t, revBefore, f.appRevision(t, "shop"))
	dr, err := f.a.GetDataRule(ctx, "shop", "owner_only")
	require.NoError(t, err)
	require.Equal(t, "本人订单", dr.RuleName)
	require.Equal(t, "更新后的说明", dr.Description)

	// ImportConfig 仅改 RuleName / Description 同样不递增版本。
	cfg, err := f.a.ExportConfig(ctx, "shop")
	require.NoError(t, err)
	for i := range cfg.DataRules {
		if cfg.DataRules[i].RuleCode == "owner_only" {
			cfg.DataRules[i].RuleName = "导入改名"
			cfg.DataRules[i].Description = "导入改描述"
		}
	}
	require.NoError(t, f.a.ImportConfig(ctx, cfg, perm.ImportOptions{}))
	require.Equal(t, revBefore, f.appRevision(t, "shop"))

	// 2. 启用态修改 Expression：递增 revision，且运行时立即可见新表达式。
	require.NoError(t, f.a.UpdateDataRule(ctx, "shop", perm.UpdateDataRuleInput{
		RuleCode:    "owner_only",
		RuleName:    "导入改名",
		Expression:  "owner_id = :user_id AND amount > 100",
		Description: "导入改描述",
	}))
	require.Equal(t, revBefore+1, f.appRevision(t, "shop"))
	scopes, err := f.r.NewSession("shop", perm.User("u1")).Permission("orders:view").DataScopes(ctx)
	require.NoError(t, err)
	require.Len(t, scopes, 1)
	require.Equal(t, "owner_id = :user_id AND amount > 100", scopes[0].Rule.Expression)

	// 3. 禁用该规则：递增 revision。
	revBefore = f.appRevision(t, "shop")
	require.NoError(t, f.a.SetDataRuleStatus(ctx, "shop", "owner_only", perm.Disabled))
	require.Equal(t, revBefore+1, f.appRevision(t, "shop"))

	// 4. 持续禁用态下修改 Expression / RuleName / Description：落库成功但 revision 不递增。
	revBefore = f.appRevision(t, "shop")
	require.NoError(t, f.a.UpdateDataRule(ctx, "shop", perm.UpdateDataRuleInput{
		RuleCode:    "owner_only",
		RuleName:    "禁用态改名",
		Expression:  "owner_id = :user_id AND amount > 500",
		Description: "禁用态改描述",
	}))
	require.Equal(t, revBefore, f.appRevision(t, "shop"))

	// ImportConfig 在禁用态下改 Expression 同样不递增版本。
	cfg, err = f.a.ExportConfig(ctx, "shop")
	require.NoError(t, err)
	for i := range cfg.DataRules {
		if cfg.DataRules[i].RuleCode == "owner_only" {
			cfg.DataRules[i].Expression = "owner_id = :user_id AND amount > 999"
		}
	}
	require.NoError(t, f.a.ImportConfig(ctx, cfg, perm.ImportOptions{}))
	require.Equal(t, revBefore, f.appRevision(t, "shop"))

	// 5. 重新启用后递增 revision，运行时立刻拿到新表达式。
	require.NoError(t, f.a.UpdateDataRule(ctx, "shop", perm.UpdateDataRuleInput{
		RuleCode:    "owner_only",
		RuleName:    "禁用态改名",
		Expression:  "owner_id = :user_id AND amount > 999",
		Description: "禁用态改描述",
		Status:      perm.Enabled,
	}))
	require.Equal(t, revBefore+1, f.appRevision(t, "shop"))
	scopes, err = f.r.NewSession("shop", perm.User("u1")).Permission("orders:view").DataScopes(ctx)
	require.NoError(t, err)
	require.Len(t, scopes, 1)
	require.Equal(t, "owner_id = :user_id AND amount > 999", scopes[0].Rule.Expression)
}

func TestAppConfigAndJSONYAMLImportExportRoundtrip(t *testing.T) {
	type customMenuMeta struct {
		perm.MenuMeta
		KeepAlive bool  `json:"keep_alive,omitempty" yaml:"keep_alive,omitempty"`
		Snowflake int64 `json:"snowflake,omitempty" yaml:"snowflake,omitempty"`
	}
	type customFieldMeta struct {
		perm.FieldMeta
		Editable bool `json:"editable,omitempty" yaml:"editable,omitempty"`
	}

	f := newFixture(t, newCache())

	menuMeta, err := perm.EncodeMenuMeta(customMenuMeta{
		MenuMeta:  perm.MenuMeta{Path: "/orders", Icon: "shopping-cart"},
		KeepAlive: true,
		Snowflake: 9007199254740993,
	})
	require.NoError(t, err)

	fieldMeta, err := perm.EncodeResourceMeta(customFieldMeta{
		FieldMeta: perm.FieldMeta{Label: "买家手机号", MaskRule: "phone"},
		Editable:  true,
	})
	require.NoError(t, err)

	falseMeta, err := perm.EncodeResourceMeta(false)
	require.NoError(t, err)

	inputRules := []string{"stores", "owner_only"}
	inputMenuPerms := []string{"orders:export", "orders:view"}
	cfg := perm.AppConfig{
		App: perm.AppConfigInfo{
			AppCode: "cfg_app",
			AppName: "配置化应用",
		},
		SubjectTypes: []perm.SubjectTypeInput{
			{SubjectType: "DEPT", Contributor: perm.Principal},
		},
		DataRules: []perm.DataRuleConfig{
			{RuleCode: "stores", RuleName: "门店", ScopeType: "STORE", ExpressionType: perm.In},
			{RuleCode: "owner_only", RuleName: "本人", ScopeType: "ORDER", ExpressionType: perm.Custom, Expression: "a < b && c > 0", Status: perm.Disabled},
		},
		PermissionGroups: []perm.PermissionGroupConfig{
			{
				GroupCode: "orders",
				GroupName: "订单",
				SortOrder: 1,
			},
		},
		Permissions: []perm.PermissionConfig{
			{
				PermissionCode: "orders:view",
				PermissionName: "查看订单",
				GroupCode:      "orders",
				SortOrder:      1,
				DataRules:      inputRules,
				Resources: []perm.ResourceConfig{
					{Type: perm.API, Key: "GET /orders/{id}"},
					{Type: perm.Button, Key: "btn_flag", Meta: falseMeta},
					{Type: perm.Field, Key: "buyer_phone", Meta: fieldMeta},
				},
			},
			{
				PermissionCode: "orders:export",
				PermissionName: "导出订单",
				GroupCode:      "orders",
				DependsOn:      []string{"orders:view"},
				SortOrder:      2,
				Status:         perm.Disabled,
			},
		},
		Menus: []perm.MenuConfig{
			{
				MenuCode:    "order_page",
				MenuName:    "订单页",
				SortOrder:   1,
				Meta:        menuMeta,
				Permissions: inputMenuPerms,
			},
		},
	}

	require.NoError(t, f.a.ImportConfig(ctx, cfg, perm.ImportOptions{}))
	// 确认未原地修改调用方传入切片。
	require.Equal(t, []string{"stores", "owner_only"}, inputRules)
	require.Equal(t, []string{"orders:export", "orders:view"}, inputMenuPerms)

	// ExportConfig 结构验证 + Meta 强类型解码。
	appAdmin := f.c.App("cfg_app").Admin()
	exported, err := appAdmin.ExportConfig(ctx)
	require.NoError(t, err)
	require.Equal(t, "cfg_app", exported.App.AppCode)
	require.Len(t, exported.Menus, 1)
	stdMenu, err := exported.Menus[0].Meta.Standard()
	require.NoError(t, err)
	require.Equal(t, "/orders", stdMenu.Path)
	require.Equal(t, "shopping-cart", stdMenu.Icon)
	var decodedMenu customMenuMeta
	require.NoError(t, exported.Menus[0].Meta.Decode(&decodedMenu))
	require.Equal(t, int64(9007199254740993), decodedMenu.Snowflake)
	require.True(t, decodedMenu.KeepAlive)

	res, err := appAdmin.GetResource(ctx, perm.ResourceKey{
		PermissionCode: "orders:view",
		ResourceType:   perm.Field,
		ResourceKey:    "buyer_phone",
	})
	require.NoError(t, err)
	stdField, err := res.MetaInfo.FieldMeta()
	require.NoError(t, err)
	require.Equal(t, perm.FieldMeta{Label: "买家手机号", MaskRule: "phone"}, stdField)
	var decodedField customFieldMeta
	require.NoError(t, res.MetaInfo.Decode(&decodedField))
	require.True(t, decodedField.Editable)

	// ExportJSON 验证格式（无 HTML 转义、保留大整数与 false）。
	var jsonBuf bytes.Buffer
	require.NoError(t, appAdmin.ExportJSON(ctx, &jsonBuf))
	jsonText := jsonBuf.String()
	require.Contains(t, jsonText, `"a < b && c > 0"`)
	require.Contains(t, jsonText, `9007199254740993`)
	require.Contains(t, jsonText, `"meta": false`)

	// ImportJSON 幂等重导：0 写库、revision 不变。
	revBefore := f.appRevision(t, "cfg_app")
	f.proxy.resetCounts()
	require.NoError(t, f.a.ImportJSON(ctx, strings.NewReader(jsonText), perm.ImportOptions{}))
	require.Equal(t, revBefore, f.appRevision(t, "cfg_app"))
	require.Zero(t, f.proxy.totalWrites.Load())

	// 同一份 JSON 直接交给 ImportYAML 同样幂等成功。
	f.proxy.resetCounts()
	require.NoError(t, f.a.ImportYAML(ctx, strings.NewReader(jsonText), perm.ImportOptions{}))
	require.Equal(t, revBefore, f.appRevision(t, "cfg_app"))
	require.Zero(t, f.proxy.totalWrites.Load())

	// ExportYAML 导出并重导回 ImportYAML 同样 0 写库。
	var yamlBuf bytes.Buffer
	require.NoError(t, appAdmin.ExportYAML(ctx, &yamlBuf))
	require.Contains(t, yamlBuf.String(), "meta: false")
	require.Contains(t, yamlBuf.String(), "9007199254740993")
	f.proxy.resetCounts()
	require.NoError(t, f.a.ImportYAML(ctx, bytes.NewReader(yamlBuf.Bytes()), perm.ImportOptions{}))
	require.Equal(t, revBefore, f.appRevision(t, "cfg_app"))
	require.Zero(t, f.proxy.totalWrites.Load())

	// ImportJSON 严格校验边界：nil reader、未知字段、尾随文档、菜单非对象 meta、删除保护。
	require.ErrorIs(t, f.a.ImportJSON(ctx, nil, perm.ImportOptions{}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.ImportJSON(ctx, strings.NewReader(`{"app":{"app_code":"cfg_app","app_name":"x"},"unknown_field":1}`), perm.ImportOptions{}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.ImportJSON(ctx, strings.NewReader(`{"app":{"app_code":"cfg_app","app_name":"x"}}{"extra":1}`), perm.ImportOptions{}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.ImportJSON(ctx, strings.NewReader(`{"app":{"app_code":"cfg_app","app_name":"x"},"menus":[{"menu_code":"m","menu_name":"m","meta":[1,2]}]}`), perm.ImportOptions{}), perm.ErrInvalid)
	require.ErrorIs(t, f.a.ImportJSON(ctx, strings.NewReader(`{"app":{"app_code":"cfg_app","app_name":"配置化应用"}}`), perm.ImportOptions{}), perm.ErrProtected)
}

func TestDynamicGrantsDiffPreservesUnchangedAndSkipsNoop(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache)
	for _, p := range []string{"p1", "p2", "p3", "p4", "p5"} {
		f.permission(t, p, "")
	}
	for _, r := range []string{"r1", "r2", "r3"} {
		f.role(t, r)
	}
	f.rule(t, "stores", perm.In)
	for _, field := range []string{"f1", "f2", "f3", "f4", "f5"} {
		f.resource(t, "p1", perm.Field, field, "")
	}

	type rowMeta struct {
		id        int64
		createdAt string
		updatedAt string
	}
	readGrantRow := func(sub, code string) rowMeta {
		t.Helper()
		var rm rowMeta
		require.NoError(t, f.proxy.rawDB.QueryRowContext(ctx,
			`SELECT id, created_at, updated_at FROM auth_grant WHERE app_code = 'shop' AND subject = ? AND permission_code = ?`,
			sub, code).Scan(&rm.id, &rm.createdAt, &rm.updatedAt))
		return rm
	}
	readUserRoleRow := func(uid, role string) rowMeta {
		t.Helper()
		var rm rowMeta
		require.NoError(t, f.proxy.rawDB.QueryRowContext(ctx,
			`SELECT id, created_at, updated_at FROM auth_user_role WHERE app_code = 'shop' AND user_id = ? AND role_code = ?`,
			uid, role).Scan(&rm.id, &rm.createdAt, &rm.updatedAt))
		return rm
	}
	readDataScopeRow := func(sub, rule, scopeID string) rowMeta {
		t.Helper()
		var rm rowMeta
		require.NoError(t, f.proxy.rawDB.QueryRowContext(ctx,
			`SELECT id, created_at, updated_at FROM auth_grant_data_scope WHERE app_code = 'shop' AND subject = ? AND rule_code = ? AND scope_id = ?`,
			sub, rule, scopeID).Scan(&rm.id, &rm.createdAt, &rm.updatedAt))
		return rm
	}
	readFieldRow := func(sub, permCode, field string) rowMeta {
		t.Helper()
		var rm rowMeta
		require.NoError(t, f.proxy.rawDB.QueryRowContext(ctx,
			`SELECT id, created_at, updated_at FROM auth_grant_field_rule WHERE app_code = 'shop' AND subject = ? AND permission_code = ? AND field_code = ?`,
			sub, permCode, field).Scan(&rm.id, &rm.createdAt, &rm.updatedAt))
		return rm
	}

	// --- 1. SetPermissionGrants Diff ---
	user := perm.User("u1")
	require.NoError(t, f.a.SetPermissionGrants(ctx, "shop", user, []perm.Grant{
		{PermissionCode: "p1", Effect: perm.Allow},
		{PermissionCode: "p2", Effect: perm.Allow},
		{PermissionCode: "p3", Effect: perm.Deny},
		{PermissionCode: "p4", Effect: perm.Allow},
	}))
	// 预热 gr: 缓存。
	ok, err := f.r.CheckPermission(ctx, "shop", "p1", user)
	require.NoError(t, err)
	require.True(t, ok)

	p1Before := readGrantRow(user.String(), "p1")
	p2Before := readGrantRow(user.String(), "p2")
	p3Before := readGrantRow(user.String(), "p3")

	// 无变更（顺序不同）：0 写库且不删 gr: 缓存。
	f.proxy.resetCounts()
	require.NoError(t, f.a.SetPermissionGrants(ctx, "shop", user, []perm.Grant{
		{PermissionCode: "p4", Effect: perm.Allow},
		{PermissionCode: "p3", Effect: perm.Deny},
		{PermissionCode: "p2", Effect: perm.Allow},
		{PermissionCode: "p1", Effect: perm.Allow},
	}))
	require.Zero(t, f.proxy.totalWrites.Load())
	_, hit, err := cache.Get(ctx, testGRKey("shop", user))
	require.NoError(t, err)
	require.True(t, hit, "unchanged SetPermissionGrants must not evict gr: cache")

	time.Sleep(15 * time.Millisecond)

	// 部分变更：p1 不变、p2+p3 改 effect（触发多条 CASE WHEN）、p4 删除、p5 新增。
	require.NoError(t, f.a.SetPermissionGrants(ctx, "shop", user, []perm.Grant{
		{PermissionCode: "p1", Effect: perm.Allow},
		{PermissionCode: "p2", Effect: perm.Deny},
		{PermissionCode: "p3", Effect: perm.Allow},
		{PermissionCode: "p5", Effect: perm.Allow},
	}))
	_, hit, err = cache.Get(ctx, testGRKey("shop", user))
	require.NoError(t, err)
	require.False(t, hit, "changed SetPermissionGrants must evict gr: cache")

	p1After := readGrantRow(user.String(), "p1")
	p2After := readGrantRow(user.String(), "p2")
	p3After := readGrantRow(user.String(), "p3")
	require.Equal(t, p1Before, p1After, "unchanged grant row must keep id/created_at/updated_at")
	require.Equal(t, p2Before.id, p2After.id, "updated grant row must keep id")
	require.Equal(t, p2Before.createdAt, p2After.createdAt, "updated grant row must keep created_at")
	require.Equal(t, p3Before.id, p3After.id)
	require.Equal(t, p3Before.createdAt, p3After.createdAt)

	allowed, err := f.r.GetPermissions(ctx, "shop", user)
	require.NoError(t, err)
	require.Equal(t, []string{"p1", "p3", "p5"}, allowed)

	// --- 2. SetUserRoles Diff ---
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"r1", "r2"}))
	_, err = f.r.CheckPermission(ctx, "shop", "p1", user)
	require.NoError(t, err)
	r1Before := readUserRoleRow("u1", "r1")

	f.proxy.resetCounts()
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"r2", "r1"}))
	require.Zero(t, f.proxy.totalWrites.Load())
	_, urHit, err := cache.Get(ctx, testURKey("shop", "u1"))
	require.NoError(t, err)
	require.True(t, urHit, "unchanged SetUserRoles must not evict ur: cache")

	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"r1", "r3"}))
	_, urHit, err = cache.Get(ctx, testURKey("shop", "u1"))
	require.NoError(t, err)
	require.False(t, urHit, "changed SetUserRoles must evict ur: cache")
	require.Equal(t, r1Before, readUserRoleRow("u1", "r1"))
	gotRoles, err := f.a.GetUserRoles(ctx, "shop", "u1")
	require.NoError(t, err)
	require.Equal(t, []string{"r1", "r3"}, gotRoles)

	// --- 3. SetDataScopes Diff ---
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", user, "stores", perm.DataScopeIDs("s1", "s2")))
	s1Before := readDataScopeRow(user.String(), "stores", "s1")

	f.proxy.resetCounts()
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", user, "stores", perm.DataScopeIDs("s2", "s1")))
	require.Zero(t, f.proxy.totalWrites.Load())

	require.NoError(t, f.a.SetDataScopes(ctx, "shop", user, "stores", perm.DataScopeIDs("s1", "s3")))
	require.Equal(t, s1Before, readDataScopeRow(user.String(), "stores", "s1"))
	gotScopes, err := f.a.GetDataScopes(ctx, "shop", user, "stores")
	require.NoError(t, err)
	require.Equal(t, []string{"s1", "s3"}, gotScopes.IDs)

	// --- 4. SetFieldGrants Diff ---
	require.NoError(t, f.a.SetFieldGrants(ctx, "shop", user, "p1", perm.FieldAccess{
		"f1": perm.Read,
		"f2": perm.Read,
		"f3": perm.Mask,
		"f4": perm.Write,
	}))
	f1Before := readFieldRow(user.String(), "p1", "f1")
	f2Before := readFieldRow(user.String(), "p1", "f2")
	f3Before := readFieldRow(user.String(), "p1", "f3")

	f.proxy.resetCounts()
	require.NoError(t, f.a.SetFieldGrants(ctx, "shop", user, "p1", perm.FieldAccess{
		"f1": perm.Read,
		"f2": perm.Read,
		"f3": perm.Mask,
		"f4": perm.Write,
	}))
	require.Zero(t, f.proxy.totalWrites.Load())

	time.Sleep(15 * time.Millisecond)

	// f1 不变，f2/f3 改 effect（触发 CASE WHEN），f4 删除，f5 新增。
	require.NoError(t, f.a.SetFieldGrants(ctx, "shop", user, "p1", perm.FieldAccess{
		"f1": perm.Read,
		"f2": perm.Write,
		"f3": perm.FieldDeny,
		"f5": perm.Mask,
	}))
	require.Equal(t, f1Before, readFieldRow(user.String(), "p1", "f1"))
	f2After := readFieldRow(user.String(), "p1", "f2")
	f3After := readFieldRow(user.String(), "p1", "f3")
	require.Equal(t, f2Before.id, f2After.id)
	require.Equal(t, f2Before.createdAt, f2After.createdAt)
	require.Equal(t, f3Before.id, f3After.id)
	require.Equal(t, f3Before.createdAt, f3After.createdAt)
	gotFields, err := f.a.GetFieldGrants(ctx, "shop", user, "p1")
	require.NoError(t, err)
	require.Equal(t, perm.FieldAccess{
		"f1": perm.Read,
		"f2": perm.Write,
		"f3": perm.FieldDeny,
		"f5": perm.Mask,
	}, gotFields)
}

func TestListAndGrantQueriesIncludeDisabledFilter(t *testing.T) {
	f := newFixture(t, nil)
	appAdmin := f.c.App("shop").Admin()

	// 权限：p_dis(禁用)，以及启用 p_child / p_en。
	require.NoError(t, appAdmin.CreatePermissions(ctx, []perm.CreatePermissionInput{
		{PermissionCode: "p_dis", PermissionName: "禁用项", Status: perm.Disabled},
		{PermissionCode: "p_child", PermissionName: "启用子", Status: perm.Enabled},
		{PermissionCode: "p_en", PermissionName: "启用项", Status: perm.Enabled},
	}))

	// 菜单：m_dis(禁用父) -> m_child(启用子)，以及独立启用 m_en。
	require.NoError(t, appAdmin.CreateMenu(ctx, perm.CreateMenuInput{MenuCode: "m_dis", MenuName: "禁用父菜单", Status: perm.Disabled}))
	require.NoError(t, appAdmin.CreateMenu(ctx, perm.CreateMenuInput{MenuCode: "m_child", ParentCode: "m_dis", MenuName: "启用子菜单", Status: perm.Enabled}))
	require.NoError(t, appAdmin.CreateMenu(ctx, perm.CreateMenuInput{MenuCode: "m_en", MenuName: "启用菜单", Status: perm.Enabled}))

	// 数据规则：r_en(启用) + r_dis(禁用)。
	require.NoError(t, appAdmin.CreateDataRule(ctx, perm.CreateDataRuleInput{
		RuleCode: "r_en", RuleName: "启用规则", ScopeType: "STORE", ExpressionType: perm.In, Status: perm.Enabled,
	}))
	require.NoError(t, appAdmin.CreateDataRule(ctx, perm.CreateDataRuleInput{
		RuleCode: "r_dis", RuleName: "禁用规则", ScopeType: "STORE", ExpressionType: perm.In, Status: perm.Disabled,
	}))

	// 授权：同时授予启用和禁用权限。
	require.NoError(t, appAdmin.SetPermissionGrants(ctx, perm.User("u1"), []perm.Grant{
		{PermissionCode: "p_dis", Effect: perm.Allow},
		{PermissionCode: "p_child", Effect: perm.Deny},
		{PermissionCode: "p_en", Effect: perm.Allow},
	}))

	// 1. ListPermissions
	enPerms, err := appAdmin.ListPermissions(ctx, false)
	require.NoError(t, err)
	require.Len(t, enPerms, 2)
	allPerms, err := appAdmin.ListPermissions(ctx, true)
	require.NoError(t, err)
	require.Len(t, allPerms, 3)

	// GetPermissionGroupView 仅返回启用权限。
	permGroups, err := appAdmin.GetPermissionGroupView(ctx)
	require.NoError(t, err)
	require.Len(t, permGroups, 1)
	require.Empty(t, permGroups[0].GroupCode)
	require.Len(t, permGroups[0].Permissions, 2)

	// 2. ListMenus
	enMenus, err := appAdmin.ListMenus(ctx, false)
	require.NoError(t, err)
	require.Len(t, enMenus, 2)
	allMenus, err := appAdmin.ListMenus(ctx, true)
	require.NoError(t, err)
	require.Len(t, allMenus, 3)

	// GetMenuTree 仍能正确级联裁剪禁用祖先分支（m_child 不应泄漏）。
	menuTree, err := appAdmin.GetMenuTree(ctx)
	require.NoError(t, err)
	require.Len(t, menuTree, 1)
	require.Equal(t, "m_en", menuTree[0].MenuCode)

	// 3. ListDataRules
	enRules, err := appAdmin.ListDataRules(ctx, false)
	require.NoError(t, err)
	require.Len(t, enRules, 1)
	require.Equal(t, "r_en", enRules[0].RuleCode)
	allRules, err := appAdmin.ListDataRules(ctx, true)
	require.NoError(t, err)
	require.Len(t, allRules, 2)

	// 4. GetPermissionGrants
	enGrants, err := appAdmin.GetPermissionGrants(ctx, perm.User("u1"), false)
	require.NoError(t, err)
	require.Equal(t, []perm.Grant{
		{PermissionCode: "p_child", Effect: perm.Deny},
		{PermissionCode: "p_en", Effect: perm.Allow},
	}, enGrants)

	allGrants, err := appAdmin.GetPermissionGrants(ctx, perm.User("u1"), true)
	require.NoError(t, err)
	require.Equal(t, []perm.Grant{
		{PermissionCode: "p_child", Effect: perm.Deny},
		{PermissionCode: "p_dis", Effect: perm.Allow},
		{PermissionCode: "p_en", Effect: perm.Allow},
	}, allGrants)
}

func TestPlainCacheKeysAndAutoRouteStyles(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache)

	// 1. appCode 禁止包含 ':' 或空白字符。
	for _, badApp := range []string{"a:b", "shop:1", "my app", "shop\t1"} {
		require.ErrorIs(t, f.a.CreateApp(ctx, perm.CreateAppInput{AppCode: badApp, AppName: "非法"}), perm.ErrInvalid)
		require.ErrorIs(t, f.a.ImportConfig(ctx, perm.AppConfig{
			App: perm.AppConfigInfo{AppCode: badApp, AppName: "非法"},
		}, perm.ImportOptions{}), perm.ErrInvalid)
		_, err := f.r.CheckPermission(ctx, badApp, "p1", perm.User("u1"))
		require.ErrorIs(t, err, perm.ErrInvalid)
		require.ErrorIs(t, f.c.SyncCache(ctx, badApp), perm.ErrInvalid)
	}

	// 2. 验证明文缓存键（ver:shop / ur:shop:u:1 / gr:shop:USER:u:1）实际写入与定向失效。
	f.permission(t, "p1", "")
	f.role(t, "r1")
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u:1", []string{"r1"}))
	f.grant(t, perm.User("u:1"), "p1", perm.Allow)

	ok, err := f.r.CheckPermission(ctx, "shop", "p1", perm.User("u:1"))
	require.NoError(t, err)
	require.True(t, ok)

	_, verHit, err := cache.Get(ctx, "ver:shop")
	require.NoError(t, err)
	require.True(t, verHit)
	_, urHit, err := cache.Get(ctx, "ur:shop:u:1")
	require.NoError(t, err)
	require.True(t, urHit)
	_, grHit, err := cache.Get(ctx, "gr:shop:USER:u:1")
	require.NoError(t, err)
	require.True(t, grHit)

	require.NoError(t, f.c.InvalidateUserRolesCache(ctx, "shop", "u:1"))
	_, urHit, err = cache.Get(ctx, "ur:shop:u:1")
	require.NoError(t, err)
	require.False(t, urHit)

	require.NoError(t, f.c.InvalidateSubjectGrantsCache(ctx, "shop", perm.User("u:1")))
	_, grHit, err = cache.Get(ctx, "gr:shop:USER:u:1")
	require.NoError(t, err)
	require.False(t, grHit)

	// 3. ImportConfig 拦截同应用混用 Brace/Colon 以及手写 {$}，同时支持纯 Colon 自动转换与精准尾斜杠匹配。
	require.ErrorIs(t, f.a.ImportConfig(ctx, perm.AppConfig{
		App: perm.AppConfigInfo{AppCode: "mixed_app", AppName: "混用应用"},
		Permissions: []perm.PermissionConfig{
			{
				PermissionCode: "p1",
				PermissionName: "P1",
				Resources:      []perm.ResourceConfig{{Type: perm.API, Key: "GET /orders/:id"}},
			},
			{
				PermissionCode: "p2",
				PermissionName: "P2",
				Resources:      []perm.ResourceConfig{{Type: perm.API, Key: "GET /users/{id}"}},
			},
		},
	}, perm.ImportOptions{}), perm.ErrInvalid)

	require.ErrorIs(t, f.a.ImportConfig(ctx, perm.AppConfig{
		App: perm.AppConfigInfo{AppCode: "dollar_app", AppName: "非法精确语法"},
		Permissions: []perm.PermissionConfig{
			{
				PermissionCode: "p1",
				PermissionName: "P1",
				Resources:      []perm.ResourceConfig{{Type: perm.API, Key: "GET /{$}"}},
			},
		},
	}, perm.ImportOptions{}), perm.ErrInvalid)

	require.NoError(t, f.a.ImportConfig(ctx, perm.AppConfig{
		App: perm.AppConfigInfo{AppCode: "colon_app", AppName: "Colon应用"},
		Permissions: []perm.PermissionConfig{
			{
				PermissionCode: "p1",
				PermissionName: "P1",
				Resources: []perm.ResourceConfig{
					{Type: perm.API, Key: "GET /"},
					{Type: perm.API, Key: "/orders/:id"},
					{Type: perm.API, Key: "GET /files/*path"},
				},
			},
		},
	}, perm.ImportOptions{}))
	require.NoError(t, f.a.AddPermissionGrants(ctx, "colon_app", perm.User("u1"), []perm.Grant{{PermissionCode: "p1", Effect: perm.Allow}}))

	for _, tc := range []struct {
		method, path string
		wantMatch    bool
	}{
		{"GET", "/", true},
		{"GET", "/unknown", false},
		{"PUT", "/orders/42", true},
		{"GET", "/files/a/b.txt", true},
		{"GET", "/files", false},
	} {
		dec, err := f.r.NewSession("colon_app", perm.User("u1")).AuthorizeAPI(ctx, tc.method, tc.path)
		require.NoError(t, err)
		require.Equal(t, tc.wantMatch, dec.Matched(), "%s %s", tc.method, tc.path)
		require.Equal(t, tc.wantMatch, dec.Allowed(), "%s %s", tc.method, tc.path)
	}
}
