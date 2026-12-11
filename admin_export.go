package perm

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"unicode/utf8"

	"github.com/welllog/golib/setz"
	"gopkg.in/yaml.v3"
)

// ExportConfig 在只读一致性快照事务中导出应用的完整静态声明式配置 [AppConfig]，
// 输出结果可直接传入 [Admin.ImportConfig] 幂等重导，或自行序列化为 JSON/YAML（不含角色及动态主体授权）。
// 为保持配置简洁，Enabled 状态的默认 status 字段会自动省略，Disabled 状态显式输出。
func (a *Admin) ExportConfig(ctx context.Context, appCode string) (AppConfig, error) {
	if !validateAppCode(appCode) {
		return AppConfig{}, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	var snap appConfigSnapshot
	if err := a.client.store.ReadTransaction(ctx, func(r storeReader) error {
		var err error
		snap, err = loadAppConfigSnapshot(ctx, r, appCode)
		return err
	}); err != nil {
		return AppConfig{}, err
	}
	return buildExportAppConfig(snap)
}

// ExportYAML 将应用的静态声明式配置导出为标准 YAML，输出内容可直接交由 [Admin.ImportYAML] 幂等导入（不含角色及动态主体授权）。
func (a *Admin) ExportYAML(ctx context.Context, appCode string, writer io.Writer) error {
	if !validateAppCode(appCode) {
		return fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if writer == nil {
		return fmt.Errorf("%w: YAML writer is nil", ErrInvalid)
	}
	cfg, err := a.ExportConfig(ctx, appCode)
	if err != nil {
		return err
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(cfg); err != nil {
		_ = enc.Close()
		return err
	}
	if err := enc.Close(); err != nil {
		return err
	}
	_, err = buf.WriteTo(writer)
	return err
}

// ExportJSON 将应用的静态声明式配置导出为格式化 JSON，输出内容可直接交由 [Admin.ImportJSON] 幂等导入（不含角色及动态主体授权）。
func (a *Admin) ExportJSON(ctx context.Context, appCode string, writer io.Writer) error {
	if !validateAppCode(appCode) {
		return fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if writer == nil {
		return fmt.Errorf("%w: JSON writer is nil", ErrInvalid)
	}
	cfg, err := a.ExportConfig(ctx, appCode)
	if err != nil {
		return err
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(cfg); err != nil {
		return err
	}
	_, err = buf.WriteTo(writer)
	return err
}

type appConfigSnapshot struct {
	app              App
	subjectTypes     []SubjectType
	dataRules        []DataRule
	permissionGroups []PermissionGroup
	permissions      []Permission
	resources        []Resource
	menus            []Menu
	permDataRules    []PermissionDataRule
	menuPermissions  []MenuPermission
}

func loadAppConfigSnapshot(ctx context.Context, r storeReader, appCode string) (appConfigSnapshot, error) {
	var (
		snap appConfigSnapshot
		err  error
	)
	if snap.app, err = r.GetApp(ctx, appCode); err != nil {
		return appConfigSnapshot{}, err
	}
	if snap.subjectTypes, err = r.ListSubjectTypes(ctx, appCode); err != nil {
		return appConfigSnapshot{}, err
	}
	if snap.dataRules, err = r.ListDataRules(ctx, appCode, true); err != nil {
		return appConfigSnapshot{}, err
	}
	if snap.permissionGroups, err = r.ListPermissionGroups(ctx, appCode); err != nil {
		return appConfigSnapshot{}, err
	}
	if snap.permissions, err = r.ListPermissions(ctx, appCode, true); err != nil {
		return appConfigSnapshot{}, err
	}
	if snap.resources, err = r.ListResources(ctx, appCode, ResourceFilter{}); err != nil {
		return appConfigSnapshot{}, err
	}
	if snap.menus, err = r.ListMenus(ctx, appCode, true); err != nil {
		return appConfigSnapshot{}, err
	}
	if snap.permDataRules, err = r.ListAllPermissionDataRules(ctx, appCode); err != nil {
		return appConfigSnapshot{}, err
	}
	if snap.menuPermissions, err = r.ListAllMenuPermissions(ctx, appCode); err != nil {
		return appConfigSnapshot{}, err
	}
	return snap, nil
}

func exportStatus(status Status) Status {
	if status == Enabled {
		return ""
	}
	return status
}

func buildExportAppConfig(snap appConfigSnapshot) (AppConfig, error) {
	cfg := AppConfig{
		App: AppConfigInfo{
			AppCode: snap.app.AppCode,
			AppName: snap.app.AppName,
			Status:  exportStatus(snap.app.Status),
		},
	}

	if len(snap.subjectTypes) > 0 {
		slices.SortFunc(snap.subjectTypes, func(a, b SubjectType) int {
			return cmp.Compare(a.SubjectType, b.SubjectType)
		})
		cfg.SubjectTypes = make([]SubjectTypeInput, len(snap.subjectTypes))
		for i, st := range snap.subjectTypes {
			cfg.SubjectTypes[i] = SubjectTypeInput{
				SubjectType: st.SubjectType,
				Contributor: st.Contributor,
			}
		}
	}

	if len(snap.dataRules) > 0 {
		slices.SortFunc(snap.dataRules, func(a, b DataRule) int {
			return cmp.Compare(a.RuleCode, b.RuleCode)
		})
		cfg.DataRules = make([]DataRuleConfig, len(snap.dataRules))
		for i, dr := range snap.dataRules {
			cfg.DataRules[i] = DataRuleConfig{
				RuleCode:       dr.RuleCode,
				RuleName:       dr.RuleName,
				ScopeType:      dr.ScopeType,
				ExpressionType: dr.ExpressionType,
				Expression:     dr.Expression,
				Description:    dr.Description,
				Status:         exportStatus(dr.Status),
			}
		}
	}

	if len(snap.permissionGroups) > 0 {
		slices.SortFunc(snap.permissionGroups, func(a, b PermissionGroup) int {
			return cmp.Or(cmp.Compare(a.SortOrder, b.SortOrder), cmp.Compare(a.GroupCode, b.GroupCode))
		})
		cfg.PermissionGroups = make([]PermissionGroupConfig, len(snap.permissionGroups))
		for i, g := range snap.permissionGroups {
			cfg.PermissionGroups[i] = PermissionGroupConfig{
				GroupCode:   g.GroupCode,
				GroupName:   g.GroupName,
				Description: g.Description,
				SortOrder:   g.SortOrder,
			}
		}
	}

	exportedMenus, err := buildExportMenus(snap.menus, snap.menuPermissions)
	if err != nil {
		return AppConfig{}, err
	}
	cfg.Menus = exportedMenus

	exportedPerms, err := buildExportPermissions(snap.permissions, snap.resources, snap.permDataRules)
	if err != nil {
		return AppConfig{}, err
	}
	cfg.Permissions = exportedPerms

	return cfg, nil
}

func groupUniqueSorted[T any](items []T, keyOf, valOf func(T) string) map[string][]string {
	grouped := make(map[string][]string)
	for _, item := range items {
		k := keyOf(item)
		grouped[k] = append(grouped[k], valOf(item))
	}
	for k, vals := range grouped {
		grouped[k] = uniqueSortedInPlace(vals)
	}
	return grouped
}

func buildExportTree[T any, N any](
	items []T,
	codeOf func(T) string,
	parentOf func(T) string,
	buildNode func(item T, children []N) N,
) []N {
	byCode := make(map[string]T, len(items))
	for _, item := range items {
		byCode[codeOf(item)] = item
	}

	childrenByParent := make(map[string][]string, len(items))
	var rootCodes []string
	for _, item := range items {
		code := codeOf(item)
		parent := parentOf(item)
		if parent == "" || parent == code {
			rootCodes = append(rootCodes, code)
			continue
		}
		if _, ok := byCode[parent]; !ok {
			rootCodes = append(rootCodes, code)
			continue
		}
		childrenByParent[parent] = append(childrenByParent[parent], code)
	}

	visited := make(map[string]bool, len(items))
	var walk func(code string) N
	walk = func(code string) N {
		visited[code] = true
		var children []N
		if childCodes := childrenByParent[code]; len(childCodes) > 0 {
			children = make([]N, 0, len(childCodes))
			for _, childCode := range childCodes {
				if visited[childCode] {
					continue
				}
				children = append(children, walk(childCode))
			}
		}
		return buildNode(byCode[code], children)
	}

	result := make([]N, 0, len(rootCodes))
	for _, code := range rootCodes {
		if !visited[code] {
			result = append(result, walk(code))
		}
	}
	// 防御异常环路：将未能从根节点触达的节点提升为根节点，避免丢失数据。
	for _, item := range items {
		if code := codeOf(item); !visited[code] {
			result = append(result, walk(code))
		}
	}
	return result
}

func buildExportPermissions(
	permissions []Permission,
	resources []Resource,
	permDataRules []PermissionDataRule,
) ([]PermissionConfig, error) {
	if len(permissions) == 0 {
		return nil, nil
	}
	slices.SortFunc(permissions, func(a, b Permission) int {
		return cmp.Or(cmp.Compare(a.SortOrder, b.SortOrder), cmp.Compare(a.PermissionCode, b.PermissionCode))
	})

	slices.SortFunc(resources, func(a, b Resource) int {
		return cmp.Or(
			cmp.Compare(a.PermissionCode, b.PermissionCode),
			cmp.Compare(a.ResourceType, b.ResourceType),
			cmp.Compare(a.ResourceKey, b.ResourceKey),
		)
	})

	resByPerm := make(map[string][]ResourceConfig)
	for _, r := range resources {
		var meta ResourceMetaJSON
		if trimmed := bytes.TrimSpace(r.MetaInfo); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
			if !utf8.Valid(trimmed) || !json.Valid(trimmed) {
				return nil, fmt.Errorf("%w: resource %s %q meta_info: invalid JSON", ErrInvalid, r.ResourceType, r.ResourceKey)
			}
			meta = ResourceMetaJSON(trimmed)
		}
		resByPerm[r.PermissionCode] = append(resByPerm[r.PermissionCode], ResourceConfig{
			Type:        r.ResourceType,
			Key:         r.ResourceKey,
			Description: r.Description,
			Status:      exportStatus(r.Status),
			Meta:        meta,
		})
	}

	rulesByPerm := groupUniqueSorted(
		permDataRules,
		func(l PermissionDataRule) string { return l.PermissionCode },
		func(l PermissionDataRule) string { return l.RuleCode },
	)

	definedPerms := make(setz.Set[string], len(permissions))
	for _, p := range permissions {
		definedPerms.Add(p.PermissionCode)
	}

	result := make([]PermissionConfig, len(permissions))
	for i, p := range permissions {
		// 单条写/删权限 API 不清理其他权限中的悬空 depends_on；导出时剔除已不存在的依赖编码，
		// 确保导出的 AppConfig 可直接传入 ImportConfig 幂等重导（已存在的禁用权限依赖保留）。
		deps := filterDependsOn(p.DependsOn, func(dep string) bool {
			return dep != p.PermissionCode && definedPerms.Has(dep)
		})
		result[i] = PermissionConfig{
			PermissionCode: p.PermissionCode,
			PermissionName: p.PermissionName,
			Description:    p.Description,
			GroupCode:      p.GroupCode,
			DependsOn:      deps,
			SortOrder:      p.SortOrder,
			Status:         exportStatus(p.Status),
			Resources:      resByPerm[p.PermissionCode],
			DataRules:      rulesByPerm[p.PermissionCode],
		}
	}
	return result, nil
}

func buildExportMenus(menus []Menu, menuPermissions []MenuPermission) ([]MenuConfig, error) {
	if len(menus) == 0 {
		return nil, nil
	}
	slices.SortFunc(menus, func(a, b Menu) int {
		return cmp.Or(cmp.Compare(a.SortOrder, b.SortOrder), cmp.Compare(a.MenuCode, b.MenuCode))
	})

	metaByCode := make(map[string]MenuMetaJSON, len(menus))
	for _, m := range menus {
		if trimmed := bytes.TrimSpace(m.Meta); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
			if !utf8.Valid(trimmed) || !json.Valid(trimmed) {
				return nil, fmt.Errorf("%w: menu %s meta: invalid JSON", ErrInvalid, m.MenuCode)
			}
			if trimmed[0] != '{' {
				return nil, fmt.Errorf("%w: menu %s meta must be a JSON object", ErrInvalid, m.MenuCode)
			}
			metaByCode[m.MenuCode] = MenuMetaJSON(trimmed)
		}
	}

	permsByMenu := groupUniqueSorted(
		menuPermissions,
		func(l MenuPermission) string { return l.MenuCode },
		func(l MenuPermission) string { return l.PermissionCode },
	)

	return buildExportTree(
		menus,
		func(m Menu) string { return m.MenuCode },
		func(m Menu) string { return m.ParentCode },
		func(m Menu, children []MenuConfig) MenuConfig {
			return MenuConfig{
				MenuCode:    m.MenuCode,
				MenuName:    m.MenuName,
				SortOrder:   m.SortOrder,
				IsPublic:    m.IsPublic,
				Status:      exportStatus(m.Status),
				Meta:        metaByCode[m.MenuCode],
				Permissions: permsByMenu[m.MenuCode],
				Children:    children,
			}
		},
	), nil
}
