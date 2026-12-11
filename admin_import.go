package perm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"

	"github.com/welllog/golib/setz"
	"gopkg.in/yaml.v3"
)

const maxImportBytes = 16 << 20

// ImportConfig 在单个事务中以全量声明式语义幂等同步 [AppConfig] 描述的应用配置、主体类型、数据规则、权限分组、功能权限与菜单树；
// 角色与全部动态主体授权不在导入范围内，已有权限原地更新并完整保留 perm_uid。
//
// 删除保护与状态约定：
//   - 默认（AllowDelete=false）下，若导入会导致删除存量顶级定义（权限、数据规则、菜单、主体类型）
//     或 FIELD 资源（防止级联清空关联字段授权），则返回 [ErrProtected] 并原子回滚；设 AllowDelete=true 时放行级联删除；
//   - permission_groups 仅用于管理端展示，导入时移除未使用的分组不受 AllowDelete 阻塞且不递增 revision；
//   - 仍在配置中的权限/菜单内部属性变更（API/BUTTON 资源、权限-规则绑定、菜单-权限关联）始终按配置全量同步；
//   - 省略 status 默认取 [Enabled]；临时停用某项（保留历史授权）请显式声明 [Disabled]。
func (a *Admin) ImportConfig(ctx context.Context, cfg AppConfig, opts ImportOptions) error {
	parsed, err := parseAppConfig(cfg)
	if err != nil {
		return err
	}
	appCode := parsed.appCode

	var (
		rev        uint64
		deleteKeys []string
	)
	err = a.client.store.Transaction(ctx, func(tx storeTx) error {
		snap, err := loadImportSnapshot(ctx, tx, appCode, parsed.app)
		if err != nil {
			return err
		}

		plan, err := buildImportPlan(parsed, snap, opts)
		if err != nil {
			return err
		}
		bumpRev := !snap.createApp && plan.needsRevisionBump(snap)
		if snap.createApp {
			rev = snap.revision
		} else if bumpRev {
			if !plan.updateApp {
				if err := tx.IncrementAppRevision(ctx, appCode); err != nil {
					return err
				}
			}
			rev = snap.revision + 1
		}
		deleteKeys, err = executeImportPlan(ctx, tx, appCode, plan, bumpRev, a.client.cache != nil)
		return err
	})
	if err != nil {
		return err
	}
	return a.syncAfterCommit(ctx, appCode, rev, deleteKeys)
}

// ImportYAML 从严格校验的单个 YAML 文档（不超过 16 MiB）解析 [AppConfig] 并调用 [Admin.ImportConfig] 执行全量声明式同步。
// 由于 YAML 1.2 兼容 JSON，亦可直接通过 [Admin.ImportJSON] 以原生 JSON 严格解码导入。
func (a *Admin) ImportYAML(ctx context.Context, reader io.Reader, opts ImportOptions) error {
	cfg, err := decodeAppConfigYAML(reader)
	if err != nil {
		return err
	}
	return a.ImportConfig(ctx, cfg, opts)
}

// ImportJSON 从严格校验的单个 JSON 文档（不允许未知字段，不超过 16 MiB）解析 [AppConfig] 并调用 [Admin.ImportConfig] 执行全量声明式同步。
func (a *Admin) ImportJSON(ctx context.Context, reader io.Reader, opts ImportOptions) error {
	cfg, err := decodeAppConfigJSON(reader)
	if err != nil {
		return err
	}
	return a.ImportConfig(ctx, cfg, opts)
}

func decodeAppConfigYAML(reader io.Reader) (AppConfig, error) {
	return decodeSingleAppConfig(reader, "YAML", func(r io.Reader) singleDocDecoder {
		dec := yaml.NewDecoder(r)
		dec.KnownFields(true)
		return dec
	})
}

func decodeAppConfigJSON(reader io.Reader) (AppConfig, error) {
	return decodeSingleAppConfig(reader, "JSON", func(r io.Reader) singleDocDecoder {
		dec := json.NewDecoder(r)
		dec.DisallowUnknownFields()
		return dec
	})
}

type singleDocDecoder interface {
	Decode(any) error
}

func decodeSingleAppConfig(reader io.Reader, format string, makeDecoder func(io.Reader) singleDocDecoder) (AppConfig, error) {
	if reader == nil {
		return AppConfig{}, fmt.Errorf("%w: %s reader is nil", ErrInvalid, format)
	}
	var cfg AppConfig
	limited := &io.LimitedReader{R: reader, N: maxImportBytes + 1}
	decoder := makeDecoder(limited)
	if err := decoder.Decode(&cfg); err != nil {
		if limited.N == 0 {
			return AppConfig{}, fmt.Errorf("%w: %s exceeds 16 MiB", ErrInvalid, format)
		}
		if errors.Is(err, ErrInvalid) {
			return AppConfig{}, err
		}
		return AppConfig{}, fmt.Errorf("%w: %s: %w", ErrInvalid, format, err)
	}
	var extra any
	extraErr := decoder.Decode(&extra)
	if limited.N == 0 {
		return AppConfig{}, fmt.Errorf("%w: %s exceeds 16 MiB", ErrInvalid, format)
	}
	if !errors.Is(extraErr, io.EOF) {
		return AppConfig{}, fmt.Errorf("%w: exactly one %s document required", ErrInvalid, format)
	}
	return cfg, nil
}

type resourceCompositeKey struct {
	typ ResourceType
	key string
}

type parsedPermission struct {
	input         UpdatePermissionInput
	resources     []UpdateResourceInput
	seenResources setz.Set[resourceCompositeKey]
	dataRules     []string
}

type parsedMenu struct {
	input       UpdateMenuInput
	permissions []string
}

type parsedAppConfig struct {
	appCode              string
	app                  UpdateAppInput
	subjectTypes         []SubjectTypeInput
	seenSubjectTypes     setz.Set[string]
	dataRules            []CreateDataRuleInput
	seenDataRules        setz.Set[string]
	permissionGroups     []CreatePermissionGroupInput
	seenPermissionGroups setz.Set[string]
	permissions          []parsedPermission
	permByCode           map[string]*parsedPermission
	menus                []parsedMenu
	seenMenus            setz.Set[string]
}

func parseAppConfig(config AppConfig) (*parsedAppConfig, error) {
	createApp := CreateAppInput{
		AppCode: config.App.AppCode,
		AppName: config.App.AppName,
		Status:  config.App.Status,
	}
	if err := validateCreateApp(&createApp); err != nil {
		return nil, err
	}
	appCode := createApp.AppCode
	appInput := UpdateAppInput{
		AppName: createApp.AppName,
		Status:  createApp.Status,
	}

	subjectTypes, seenSubjectTypes, err := parseSubjectTypes(config.SubjectTypes)
	if err != nil {
		return nil, err
	}
	dataRules, seenDataRules, err := parseDataRules(config.DataRules)
	if err != nil {
		return nil, err
	}
	permissionGroups, seenPermissionGroups, err := parsePermissionGroups(config.PermissionGroups)
	if err != nil {
		return nil, err
	}
	permissions, permByCode, err := parsePermissions(config.Permissions, seenDataRules, seenPermissionGroups)
	if err != nil {
		return nil, err
	}
	menus, seenMenus, err := parseMenus(config.Menus, permByCode)
	if err != nil {
		return nil, err
	}

	return &parsedAppConfig{
		appCode:              appCode,
		app:                  appInput,
		subjectTypes:         subjectTypes,
		seenSubjectTypes:     seenSubjectTypes,
		dataRules:            dataRules,
		seenDataRules:        seenDataRules,
		permissionGroups:     permissionGroups,
		seenPermissionGroups: seenPermissionGroups,
		permissions:          permissions,
		permByCode:           permByCode,
		menus:                menus,
		seenMenus:            seenMenus,
	}, nil
}

func parseSubjectTypes(items []SubjectTypeInput) ([]SubjectTypeInput, setz.Set[string], error) {
	seen := make(setz.Set[string], len(items))
	out := make([]SubjectTypeInput, 0, len(items))
	for _, item := range items {
		if seen.Has(item.SubjectType) {
			return nil, nil, fmt.Errorf("%w: duplicate subject_type %s", ErrInvalid, item.SubjectType)
		}
		if !validateSubjectType(item.SubjectType) {
			return nil, nil, fmt.Errorf("%w: subject_type", ErrInvalid)
		}
		if item.Contributor != Qualified && item.Contributor != Principal {
			return nil, nil, fmt.Errorf("%w: subject_type %s contributor", ErrInvalid, item.SubjectType)
		}
		seen.Add(item.SubjectType)
		out = append(out, SubjectTypeInput{
			SubjectType: item.SubjectType,
			Contributor: item.Contributor,
		})
	}
	return out, seen, nil
}

func parseDataRules(items []DataRuleConfig) ([]CreateDataRuleInput, setz.Set[string], error) {
	seen := make(setz.Set[string], len(items))
	out := make([]CreateDataRuleInput, 0, len(items))
	for _, item := range items {
		if seen.Has(item.RuleCode) {
			return nil, nil, fmt.Errorf("%w: duplicate data_rule %s", ErrInvalid, item.RuleCode)
		}
		seen.Add(item.RuleCode)
		input := CreateDataRuleInput{
			RuleCode:       item.RuleCode,
			RuleName:       item.RuleName,
			ScopeType:      item.ScopeType,
			ExpressionType: item.ExpressionType,
			Expression:     item.Expression,
			Description:    item.Description,
			Status:         item.Status,
		}
		if err := validateCreateDataRuleInput(&input); err != nil {
			return nil, nil, err
		}
		out = append(out, input)
	}
	return out, seen, nil
}

func parsePermissionGroups(items []PermissionGroupConfig) ([]CreatePermissionGroupInput, setz.Set[string], error) {
	seen := make(setz.Set[string], len(items))
	out := make([]CreatePermissionGroupInput, 0, len(items))
	for _, item := range items {
		if seen.Has(item.GroupCode) {
			return nil, nil, fmt.Errorf("%w: duplicate permission_group %s", ErrInvalid, item.GroupCode)
		}
		groupName := item.GroupName
		if err := validatePermissionGroupFields(item.GroupCode, &groupName, item.Description, item.SortOrder); err != nil {
			return nil, nil, err
		}
		seen.Add(item.GroupCode)
		out = append(out, CreatePermissionGroupInput{
			GroupCode:   item.GroupCode,
			GroupName:   groupName,
			Description: item.Description,
			SortOrder:   item.SortOrder,
		})
	}
	return out, seen, nil
}

func parsePermissions(
	nodes []PermissionConfig,
	seenDataRules setz.Set[string],
	seenPermissionGroups setz.Set[string],
) ([]parsedPermission, map[string]*parsedPermission, error) {
	permissions := make([]parsedPermission, 0, len(nodes))
	seenPermCodes := make(setz.Set[string], len(nodes))
	apiEntries := make([]routeEntry, 0)

	for _, node := range nodes {
		if seenPermCodes.Has(node.PermissionCode) {
			return nil, nil, fmt.Errorf("%w: duplicate permission %s", ErrInvalid, node.PermissionCode)
		}
		seenPermCodes.Add(node.PermissionCode)
		status := node.Status
		permName := node.PermissionName
		if err := validatePermissionFields(node.PermissionCode, &permName, node.Description, node.SortOrder, &status, true); err != nil {
			return nil, nil, err
		}
		if node.GroupCode != "" {
			if !validateCode(node.GroupCode) {
				return nil, nil, fmt.Errorf("%w: group_code %q", ErrInvalid, node.GroupCode)
			}
			if !seenPermissionGroups.Has(node.GroupCode) {
				return nil, nil, fmt.Errorf("%w: permission group %s", ErrNotFound, node.GroupCode)
			}
		}
		deps, err := validateDependsOn(node.PermissionCode, node.DependsOn)
		if err != nil {
			return nil, nil, err
		}

		seenRes := make(setz.Set[resourceCompositeKey], len(node.Resources))
		resources := make([]UpdateResourceInput, 0, len(node.Resources))
		for _, item := range node.Resources {
			resInput := UpdateResourceInput{
				PermissionCode: node.PermissionCode,
				ResourceType:   item.Type,
				ResourceKey:    item.Key,
				Description:    item.Description,
				MetaInfo:       item.Meta,
				Status:         item.Status,
			}
			if err := validateResourceInput(&resInput, true); err != nil {
				return nil, nil, err
			}
			ck := resourceCompositeKey{typ: resInput.ResourceType, key: resInput.ResourceKey}
			if seenRes.Has(ck) {
				return nil, nil, fmt.Errorf("%w: duplicate resource %s %q in permission %s", ErrInvalid, resInput.ResourceType, resInput.ResourceKey, node.PermissionCode)
			}
			seenRes.Add(ck)
			resources = append(resources, resInput)
			if resInput.ResourceType == API {
				apiEntries = append(apiEntries, routeEntry{
					PermissionCode: resInput.PermissionCode,
					Key:            resInput.ResourceKey,
					Status:         resInput.Status,
				})
			}
		}

		for _, ruleCode := range node.DataRules {
			if !validateCode(ruleCode) {
				return nil, nil, fmt.Errorf("%w: data_rule %q", ErrInvalid, ruleCode)
			}
			if !seenDataRules.Has(ruleCode) {
				return nil, nil, fmt.Errorf("%w: data rule %s", ErrNotFound, ruleCode)
			}
		}

		permissions = append(permissions, parsedPermission{
			input: UpdatePermissionInput{
				PermissionCode: node.PermissionCode,
				PermissionName: permName,
				Description:    node.Description,
				GroupCode:      node.GroupCode,
				DependsOn:      deps,
				SortOrder:      node.SortOrder,
				Status:         status,
			},
			resources:     resources,
			seenResources: seenRes,
			dataRules:     uniqueSorted(node.DataRules),
		})
	}
	if _, err := buildRouteEntries(apiEntries); err != nil {
		return nil, nil, err
	}
	permByCode := make(map[string]*parsedPermission, len(permissions))
	for i := range permissions {
		permByCode[permissions[i].input.PermissionCode] = &permissions[i]
	}
	for _, p := range permissions {
		for _, dep := range p.input.DependsOn {
			if _, ok := permByCode[dep]; !ok {
				return nil, nil, fmt.Errorf("%w: depends_on permission %s", ErrNotFound, dep)
			}
		}
	}
	return permissions, permByCode, nil
}

func parseMenus(nodes []MenuConfig, permByCode map[string]*parsedPermission) ([]parsedMenu, setz.Set[string], error) {
	menus := make([]parsedMenu, 0)
	seenMenus := make(setz.Set[string])

	var walk func([]MenuConfig, string) error
	walk = func(list []MenuConfig, parent string) error {
		for _, node := range list {
			if seenMenus.Has(node.MenuCode) {
				return fmt.Errorf("%w: duplicate menu %s", ErrInvalid, node.MenuCode)
			}
			seenMenus.Add(node.MenuCode)
			input := UpdateMenuInput{
				MenuCode:   node.MenuCode,
				ParentCode: parent,
				MenuName:   node.MenuName,
				SortOrder:  node.SortOrder,
				IsPublic:   node.IsPublic,
				Meta:       node.Meta,
				Status:     node.Status,
			}
			if err := validateMenuInput(&input, true); err != nil {
				return err
			}
			for _, permCode := range node.Permissions {
				if !validateCode(permCode) {
					return fmt.Errorf("%w: permission %q", ErrInvalid, permCode)
				}
				if _, ok := permByCode[permCode]; !ok {
					return fmt.Errorf("%w: permission %s", ErrNotFound, permCode)
				}
			}
			menus = append(menus, parsedMenu{
				input:       input,
				permissions: uniqueSorted(node.Permissions),
			})
			if err := walk(node.Children, node.MenuCode); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(nodes, ""); err != nil {
		return nil, nil, err
	}
	return menus, seenMenus, nil
}

type importSnapshot struct {
	createApp bool
	revision  uint64
	appConfigSnapshot
}

func loadImportSnapshot(ctx context.Context, tx storeTx, appCode string, appInput UpdateAppInput) (*importSnapshot, error) {
	oldMeta, err := tx.LockApp(ctx, appCode)
	createApp := errors.Is(err, ErrNotFound)
	if err != nil && !createApp {
		return nil, err
	}
	if createApp {
		if err := tx.CreateApp(ctx, CreateAppInput{
			AppCode: appCode,
			AppName: appInput.AppName,
			Status:  appInput.Status,
		}); err != nil {
			return nil, err
		}
		return &importSnapshot{createApp: true, revision: 1}, nil
	}

	cfgSnap, err := loadAppConfigSnapshot(ctx, tx, appCode)
	if err != nil {
		return nil, err
	}
	return &importSnapshot{
		createApp:         false,
		revision:          oldMeta.Revision,
		appConfigSnapshot: cfgSnap,
	}, nil
}

type importPlan struct {
	updateApp              bool
	appInput               UpdateAppInput
	upsertSubjectTypes     []SubjectTypeInput
	principalSubjectTypes  []string
	deleteSubjectTypes     []string
	upsertDataRules        []CreateDataRuleInput
	dataRuleRuntimeChanged bool
	deleteDataRules        []string
	upsertPermissionGroups []CreatePermissionGroupInput
	deletePermissionGroups []string
	createPermissions      []UpdatePermissionInput
	updatePermissions      []UpdatePermissionInput
	permStatusChanged      bool
	deletePermissions      []string
	upsertResources        []UpdateResourceInput
	deleteResources        []ResourceKey
	replacePermDataRules   map[string][]string
	upsertMenus            []UpdateMenuInput
	deleteMenus            []string
	replaceMenuPerms       map[string][]string
}

func (p *importPlan) needsRevisionBump(snap *importSnapshot) bool {
	return (p.updateApp && snap.app.Status != p.appInput.Status) ||
		len(p.upsertSubjectTypes) > 0 ||
		len(p.deleteSubjectTypes) > 0 ||
		p.dataRuleRuntimeChanged ||
		len(p.deleteDataRules) > 0 ||
		len(p.createPermissions) > 0 ||
		p.permStatusChanged ||
		len(p.deletePermissions) > 0 ||
		len(p.upsertResources) > 0 ||
		len(p.deleteResources) > 0 ||
		len(p.replacePermDataRules) > 0 ||
		len(p.upsertMenus) > 0 ||
		len(p.deleteMenus) > 0 ||
		len(p.replaceMenuPerms) > 0
}

func buildImportPlan(parsed *parsedAppConfig, snap *importSnapshot, opts ImportOptions) (*importPlan, error) {
	plan := &importPlan{
		updateApp:            !snap.createApp && (snap.app.AppName != parsed.app.AppName || snap.app.Status != parsed.app.Status),
		appInput:             parsed.app,
		replacePermDataRules: make(map[string][]string),
		replaceMenuPerms:     make(map[string][]string),
	}

	planSubjectTypes(plan, parsed, snap)
	deletedDataRules, err := planDataRules(plan, parsed, snap)
	if err != nil {
		return nil, err
	}
	planPermissionGroups(plan, parsed, snap)
	deletedPermissions := planPermissions(plan, parsed, snap)
	deletedFields := planResourcesAndRules(plan, parsed, snap, deletedPermissions, deletedDataRules)
	planMenusAndPerms(plan, parsed, snap, deletedPermissions)

	if !opts.AllowDelete {
		if summary := formatProtectedDeletes(
			plan.deletePermissions,
			plan.deleteDataRules,
			plan.deleteMenus,
			plan.deleteSubjectTypes,
			deletedFields,
		); summary != "" {
			return nil, fmt.Errorf("%w: import would delete existing definitions (%s); set AllowDelete=true to proceed", ErrProtected, summary)
		}
	}
	return plan, nil
}

func planSubjectTypes(plan *importPlan, parsed *parsedAppConfig, snap *importSnapshot) {
	oldSubjectTypes := make(map[string]Contributor, len(snap.subjectTypes))
	for _, st := range snap.subjectTypes {
		oldSubjectTypes[st.SubjectType] = st.Contributor
		if !parsed.seenSubjectTypes.Has(st.SubjectType) {
			plan.deleteSubjectTypes = append(plan.deleteSubjectTypes, st.SubjectType)
		}
	}
	for _, st := range parsed.subjectTypes {
		if oldContrib, ok := oldSubjectTypes[st.SubjectType]; !ok || oldContrib != st.Contributor {
			plan.upsertSubjectTypes = append(plan.upsertSubjectTypes, st)
			if !snap.createApp && st.Contributor == Principal {
				plan.principalSubjectTypes = append(plan.principalSubjectTypes, st.SubjectType)
			}
		}
	}
}

func planDataRules(plan *importPlan, parsed *parsedAppConfig, snap *importSnapshot) (setz.Set[string], error) {
	oldDataRules := make(map[string]DataRule, len(snap.dataRules))
	deleted := make(setz.Set[string])
	for _, dr := range snap.dataRules {
		oldDataRules[dr.RuleCode] = dr
		if !parsed.seenDataRules.Has(dr.RuleCode) {
			plan.deleteDataRules = append(plan.deleteDataRules, dr.RuleCode)
			deleted.Add(dr.RuleCode)
		}
	}
	for _, dr := range parsed.dataRules {
		if old, ok := oldDataRules[dr.RuleCode]; ok {
			if old.ScopeType != dr.ScopeType || old.ExpressionType != dr.ExpressionType {
				return nil, fmt.Errorf("%w: data rule %s cannot change scope_type or expression_type", ErrInvalid, dr.RuleCode)
			}
			if dataRuleChanged(old, dr) {
				plan.upsertDataRules = append(plan.upsertDataRules, dr)
				if dataRuleRuntimeChanged(old, dr) {
					plan.dataRuleRuntimeChanged = true
				}
			}
		} else {
			plan.upsertDataRules = append(plan.upsertDataRules, dr)
			if dr.Status == Enabled {
				plan.dataRuleRuntimeChanged = true
			}
		}
	}
	return deleted, nil
}

func planPermissionGroups(plan *importPlan, parsed *parsedAppConfig, snap *importSnapshot) {
	oldGroups := make(map[string]PermissionGroup, len(snap.permissionGroups))
	for _, g := range snap.permissionGroups {
		oldGroups[g.GroupCode] = g
		if !parsed.seenPermissionGroups.Has(g.GroupCode) {
			plan.deletePermissionGroups = append(plan.deletePermissionGroups, g.GroupCode)
		}
	}
	for _, g := range parsed.permissionGroups {
		if old, ok := oldGroups[g.GroupCode]; !ok || permissionGroupChanged(old, UpdatePermissionGroupInput(g)) {
			plan.upsertPermissionGroups = append(plan.upsertPermissionGroups, g)
		}
	}
}

func planPermissions(plan *importPlan, parsed *parsedAppConfig, snap *importSnapshot) setz.Set[string] {
	oldPermissions := make(map[string]Permission, len(snap.permissions))
	deleted := make(setz.Set[string])
	for _, p := range snap.permissions {
		oldPermissions[p.PermissionCode] = p
		if _, ok := parsed.permByCode[p.PermissionCode]; !ok {
			plan.deletePermissions = append(plan.deletePermissions, p.PermissionCode)
			deleted.Add(p.PermissionCode)
		}
	}
	for _, p := range parsed.permissions {
		if old, ok := oldPermissions[p.input.PermissionCode]; ok {
			if permissionChanged(old, p.input) {
				if old.Status != p.input.Status {
					plan.permStatusChanged = true
				}
				plan.updatePermissions = append(plan.updatePermissions, p.input)
			}
		} else {
			plan.createPermissions = append(plan.createPermissions, p.input)
		}
	}
	return deleted
}

func planResourcesAndRules(
	plan *importPlan,
	parsed *parsedAppConfig,
	snap *importSnapshot,
	deletedPermissions, deletedDataRules setz.Set[string],
) []string {
	oldResByPerm := make(map[string]map[resourceCompositeKey]Resource, len(parsed.permissions))
	var deletedFields []string
	for _, res := range snap.resources {
		if deletedPermissions.Has(res.PermissionCode) {
			continue
		}
		declPerm := parsed.permByCode[res.PermissionCode]
		if declPerm == nil {
			continue
		}
		ck := resourceCompositeKey{typ: res.ResourceType, key: res.ResourceKey}
		if !declPerm.seenResources.Has(ck) {
			plan.deleteResources = append(plan.deleteResources, ResourceKey{
				PermissionCode: res.PermissionCode,
				ResourceType:   res.ResourceType,
				ResourceKey:    res.ResourceKey,
			})
			if res.ResourceType == Field {
				deletedFields = append(deletedFields, res.PermissionCode+":"+res.ResourceKey)
			}
			continue
		}
		sub := oldResByPerm[res.PermissionCode]
		if sub == nil {
			sub = make(map[resourceCompositeKey]Resource)
			oldResByPerm[res.PermissionCode] = sub
		}
		sub[ck] = res
	}

	oldRulesByPerm := make(map[string][]string, len(parsed.permissions))
	for _, link := range snap.permDataRules {
		if deletedPermissions.Has(link.PermissionCode) || deletedDataRules.Has(link.RuleCode) {
			continue
		}
		oldRulesByPerm[link.PermissionCode] = append(oldRulesByPerm[link.PermissionCode], link.RuleCode)
	}
	for permCode, codes := range oldRulesByPerm {
		oldRulesByPerm[permCode] = uniqueSortedInPlace(codes)
	}

	for _, p := range parsed.permissions {
		permCode := p.input.PermissionCode
		oldResMap := oldResByPerm[permCode]
		for _, resInput := range p.resources {
			ck := resourceCompositeKey{typ: resInput.ResourceType, key: resInput.ResourceKey}
			if old, ok := oldResMap[ck]; !ok || resourceChanged(old, resInput) {
				plan.upsertResources = append(plan.upsertResources, resInput)
			}
		}
		if !slices.Equal(oldRulesByPerm[permCode], p.dataRules) {
			plan.replacePermDataRules[permCode] = p.dataRules
		}
	}
	return deletedFields
}

func planMenusAndPerms(
	plan *importPlan,
	parsed *parsedAppConfig,
	snap *importSnapshot,
	deletedPermissions setz.Set[string],
) {
	oldMenus := make(map[string]Menu, len(snap.menus))
	deletedMenus := make(setz.Set[string])
	for _, m := range snap.menus {
		oldMenus[m.MenuCode] = m
		if !parsed.seenMenus.Has(m.MenuCode) {
			plan.deleteMenus = append(plan.deleteMenus, m.MenuCode)
			deletedMenus.Add(m.MenuCode)
		}
	}

	oldPermsByMenu := make(map[string][]string, len(parsed.menus))
	for _, link := range snap.menuPermissions {
		if deletedMenus.Has(link.MenuCode) || deletedPermissions.Has(link.PermissionCode) {
			continue
		}
		oldPermsByMenu[link.MenuCode] = append(oldPermsByMenu[link.MenuCode], link.PermissionCode)
	}
	for menuCode, codes := range oldPermsByMenu {
		oldPermsByMenu[menuCode] = uniqueSortedInPlace(codes)
	}

	for _, m := range parsed.menus {
		menuCode := m.input.MenuCode
		if old, ok := oldMenus[menuCode]; !ok || menuChanged(old, m.input) {
			plan.upsertMenus = append(plan.upsertMenus, m.input)
		}
		if !slices.Equal(oldPermsByMenu[menuCode], m.permissions) {
			plan.replaceMenuPerms[menuCode] = m.permissions
		}
	}
}

func formatProtectedDeletes(perms, rules, menus, subjectTypes, fields []string) string {
	const maxItemsPerKind = 5
	formatKind := func(label string, items []string) string {
		if len(items) == 0 {
			return ""
		}
		sorted := uniqueSortedInPlace(items)
		if len(sorted) <= maxItemsPerKind {
			return fmt.Sprintf("%s=[%s]", label, strings.Join(sorted, ", "))
		}
		return fmt.Sprintf("%s=[%s, ... (%d total)]", label, strings.Join(sorted[:maxItemsPerKind], ", "), len(sorted))
	}
	parts := make([]string, 0, 5)
	for _, entry := range []struct {
		label string
		items []string
	}{
		{"permissions", perms},
		{"data_rules", rules},
		{"menus", menus},
		{"subject_types", subjectTypes},
		{"fields", fields},
	} {
		if s := formatKind(entry.label, entry.items); s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, "; ")
}

func executeImportPlan(ctx context.Context, tx storeTx, appCode string, plan *importPlan, bumpRev bool, collectCacheKeys bool) ([]string, error) {
	if plan.updateApp {
		if err := tx.UpdateApp(ctx, appCode, plan.appInput, bumpRev); err != nil {
			return nil, err
		}
	}

	var deleteKeys []string
	if len(plan.upsertSubjectTypes) > 0 {
		if err := tx.UpsertSubjectTypes(ctx, appCode, plan.upsertSubjectTypes); err != nil {
			return nil, err
		}
	}
	if len(plan.principalSubjectTypes) > 0 {
		purged, err := tx.PurgeSubjectTypesFunctionalGrants(ctx, appCode, plan.principalSubjectTypes, collectCacheKeys)
		if err != nil {
			return nil, err
		}
		deleteKeys = uniqueSortedInPlace(cacheKeysSubjectGrants(appCode, purged))
	}
	if len(plan.deleteSubjectTypes) > 0 {
		if err := tx.DeleteSubjectTypes(ctx, appCode, plan.deleteSubjectTypes); err != nil {
			return nil, err
		}
	}

	if len(plan.upsertDataRules) > 0 {
		if err := tx.UpsertDataRules(ctx, appCode, plan.upsertDataRules); err != nil {
			return nil, err
		}
	}
	if len(plan.deleteDataRules) > 0 {
		if err := tx.DeleteDataRulesCascade(ctx, appCode, plan.deleteDataRules); err != nil {
			return nil, err
		}
	}

	if len(plan.upsertPermissionGroups) > 0 {
		if err := tx.UpsertPermissionGroups(ctx, appCode, plan.upsertPermissionGroups); err != nil {
			return nil, err
		}
	}

	if len(plan.createPermissions) > 0 {
		startUID, err := tx.ReservePermUIDs(ctx, appCode, uint64(len(plan.createPermissions)))
		if err != nil {
			return nil, err
		}
		newRows := make([]newPermission, len(plan.createPermissions))
		for i, input := range plan.createPermissions {
			newRows[i] = newPermission{
				AppCode:        appCode,
				PermissionCode: input.PermissionCode,
				PermissionName: input.PermissionName,
				Description:    input.Description,
				GroupCode:      input.GroupCode,
				DependsOn:      input.DependsOn,
				SortOrder:      input.SortOrder,
				Status:         input.Status,
				PermUID:        startUID + uint64(i),
			}
		}
		if err := tx.CreatePermissions(ctx, newRows); err != nil {
			return nil, err
		}
	}
	if len(plan.updatePermissions) > 0 {
		if err := tx.UpdatePermissions(ctx, appCode, plan.updatePermissions); err != nil {
			return nil, err
		}
	}
	if len(plan.deletePermissions) > 0 {
		if err := tx.DeletePermissionsCascade(ctx, appCode, plan.deletePermissions); err != nil {
			return nil, err
		}
	}
	if len(plan.deletePermissionGroups) > 0 {
		if err := tx.DeletePermissionGroups(ctx, appCode, plan.deletePermissionGroups); err != nil {
			return nil, err
		}
	}

	if len(plan.upsertResources) > 0 {
		if err := tx.UpsertResources(ctx, appCode, plan.upsertResources); err != nil {
			return nil, err
		}
	}
	if len(plan.deleteResources) > 0 {
		if err := tx.DeleteResourcesCascade(ctx, appCode, plan.deleteResources); err != nil {
			return nil, err
		}
	}
	if len(plan.replacePermDataRules) > 0 {
		if err := tx.ReplacePermissionsDataRules(ctx, appCode, plan.replacePermDataRules); err != nil {
			return nil, err
		}
	}

	if len(plan.upsertMenus) > 0 {
		if err := tx.UpsertMenus(ctx, appCode, plan.upsertMenus); err != nil {
			return nil, err
		}
	}
	if len(plan.replaceMenuPerms) > 0 {
		if err := tx.ReplaceMenusPermissions(ctx, appCode, plan.replaceMenuPerms); err != nil {
			return nil, err
		}
	}
	if len(plan.deleteMenus) > 0 {
		if err := tx.DeleteMenusCascade(ctx, appCode, plan.deleteMenus); err != nil {
			return nil, err
		}
	}

	return deleteKeys, nil
}

func dataRuleChanged(old DataRule, next CreateDataRuleInput) bool {
	return old.RuleName != next.RuleName ||
		old.Expression != next.Expression ||
		old.Description != next.Description ||
		old.Status != next.Status
}

func dataRuleRuntimeChanged(old DataRule, next CreateDataRuleInput) bool {
	if old.Status != next.Status {
		return true
	}
	return next.Status == Enabled && old.Expression != next.Expression
}

func permissionChanged(old Permission, next UpdatePermissionInput) bool {
	return old.PermissionName != next.PermissionName ||
		old.Description != next.Description ||
		old.GroupCode != next.GroupCode ||
		!slices.Equal(old.DependsOn, next.DependsOn) ||
		old.SortOrder != next.SortOrder ||
		old.Status != next.Status
}

func resourceChanged(old Resource, next UpdateResourceInput) bool {
	return old.Description != next.Description ||
		old.Status != next.Status ||
		!jsonEqual(old.MetaInfo, next.MetaInfo)
}

func menuChanged(old Menu, next UpdateMenuInput) bool {
	return old.ParentCode != next.ParentCode ||
		old.MenuName != next.MenuName ||
		old.SortOrder != next.SortOrder ||
		old.IsPublic != next.IsPublic ||
		old.Status != next.Status ||
		!jsonEqual(old.Meta, next.Meta)
}

func jsonEqual(a, b []byte) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	if bytes.Equal(a, b) {
		return true
	}
	va, errA := decodeSingleJSON(a)
	vb, errB := decodeSingleJSON(b)
	if errA == nil && errB == nil {
		return reflect.DeepEqual(va, vb)
	}
	return false
}
