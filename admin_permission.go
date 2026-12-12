package perm

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/welllog/golib/setz"
)

var menuKeySegmentEscaper = strings.NewReplacer("%", "%25", "/", "%2F")

// CreatePermissionGroup 创建功能权限分组；仅用于管理端分组展示，不递增应用元数据版本。
func (a *Admin) CreatePermissionGroup(ctx context.Context, appCode string, input CreatePermissionGroupInput) error {
	if err := validatePermissionGroupFields(input.GroupCode, &input.GroupName, input.Description, input.SortOrder); err != nil {
		return err
	}
	return a.writeMetaIfChanged(ctx, appCode, func(tx storeTx, _ appRuntime) (bool, error) {
		return false, tx.CreatePermissionGroup(ctx, appCode, input)
	})
}

// UpdatePermissionGroup 更新功能权限分组名称、描述与排序；不递增应用元数据版本。
func (a *Admin) UpdatePermissionGroup(ctx context.Context, appCode string, input UpdatePermissionGroupInput) error {
	if err := validatePermissionGroupFields(input.GroupCode, &input.GroupName, input.Description, input.SortOrder); err != nil {
		return err
	}
	return a.writeMetaIfChanged(ctx, appCode, func(tx storeTx, _ appRuntime) (bool, error) {
		old, err := tx.GetPermissionGroup(ctx, appCode, input.GroupCode)
		if err != nil {
			return false, err
		}
		if !permissionGroupChanged(old, input) {
			return false, nil
		}
		return false, tx.UpdatePermissionGroup(ctx, appCode, input)
	})
}

// DeletePermissionGroup 删除功能权限分组，并将归属该分组的权限 group_code 置空；不递增应用元数据版本。
func (a *Admin) DeletePermissionGroup(ctx context.Context, appCode, groupCode string) error {
	if !validateCode(groupCode) {
		return fmt.Errorf("%w: group_code", ErrInvalid)
	}
	return a.writeMetaIfChanged(ctx, appCode, func(tx storeTx, _ appRuntime) (bool, error) {
		if _, err := tx.GetPermissionGroup(ctx, appCode, groupCode); err != nil {
			return false, err
		}
		return false, tx.DeletePermissionGroups(ctx, appCode, []string{groupCode})
	})
}

// GetPermissionGroup 读取单个功能权限分组定义。
func (a *Admin) GetPermissionGroup(ctx context.Context, appCode, groupCode string) (PermissionGroup, error) {
	if !validateAppCode(appCode) {
		return PermissionGroup{}, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if !validateCode(groupCode) {
		return PermissionGroup{}, fmt.Errorf("%w: group_code", ErrInvalid)
	}
	return a.client.store.GetPermissionGroup(ctx, appCode, groupCode)
}

// ListPermissionGroups 返回应用下全部权限分组定义，按 sort_order、group_code 稳定排序。
func (a *Admin) ListPermissionGroups(ctx context.Context, appCode string) ([]PermissionGroup, error) {
	if !validateAppCode(appCode) {
		return nil, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	return a.client.store.ListPermissionGroups(ctx, appCode)
}

// CreatePermission 创建单个功能权限并分配永不复用的紧凑 UID。
func (a *Admin) CreatePermission(ctx context.Context, appCode string, input CreatePermissionInput) error {
	return a.CreatePermissions(ctx, appCode, []CreatePermissionInput{input})
}

// CreatePermissions 在单个事务中段式预分配连续 UID 并批量插入功能权限；
// 若指定了非空 GroupCode，则对应的权限分组必须已存在。
func (a *Admin) CreatePermissions(ctx context.Context, appCode string, inputs []CreatePermissionInput) error {
	if !validateAppCode(appCode) {
		return fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if len(inputs) == 0 {
		return nil
	}
	validated := make([]CreatePermissionInput, len(inputs))
	seenCodes := make(setz.Set[string], len(inputs))
	groupCodes := make([]string, 0)
	for idx, input := range inputs {
		if err := validatePermissionFields(input.PermissionCode, &input.PermissionName, input.Description, input.SortOrder, &input.Status, true); err != nil {
			return err
		}
		if input.GroupCode != "" {
			if !validateCode(input.GroupCode) {
				return fmt.Errorf("%w: group_code", ErrInvalid)
			}
			groupCodes = append(groupCodes, input.GroupCode)
		}
		deps, err := validateDependsOn(input.PermissionCode, input.DependsOn)
		if err != nil {
			return err
		}
		input.DependsOn = deps
		if !seenCodes.Add(input.PermissionCode) {
			return fmt.Errorf("%w: duplicate permission_code %s", ErrAlreadyExists, input.PermissionCode)
		}
		validated[idx] = input
	}
	uniqueGroups := uniqueSortedInPlace(groupCodes)
	return a.writeMeta(ctx, appCode, func(tx storeTx, _ appRuntime) error {
		if err := ensurePermissionGroupsExist(ctx, tx, appCode, uniqueGroups); err != nil {
			return err
		}
		startUID, err := tx.ReservePermUIDs(ctx, appCode, uint64(len(validated)))
		if err != nil {
			return err
		}
		rows := make([]newPermission, len(validated))
		for idx, input := range validated {
			rows[idx] = newPermission{
				AppCode:        appCode,
				PermissionCode: input.PermissionCode,
				PermissionName: input.PermissionName,
				Description:    input.Description,
				GroupCode:      input.GroupCode,
				DependsOn:      input.DependsOn,
				SortOrder:      input.SortOrder,
				Status:         input.Status,
				PermUID:        startUID + uint64(idx),
			}
		}
		return tx.CreatePermissions(ctx, rows)
	})
}

// UpdatePermission 更新权限定义；Status 为空时保持原状态不变，仅在 Status 实际变化时递增元数据版本。
// 修改 GroupCode、DependsOn、名称、描述或排序不影响运行时鉴权，不递增元数据版本。
func (a *Admin) UpdatePermission(ctx context.Context, appCode string, input UpdatePermissionInput) error {
	if err := validatePermissionFields(input.PermissionCode, &input.PermissionName, input.Description, input.SortOrder, &input.Status, false); err != nil {
		return err
	}
	if input.GroupCode != "" && !validateCode(input.GroupCode) {
		return fmt.Errorf("%w: group_code", ErrInvalid)
	}
	deps, err := validateDependsOn(input.PermissionCode, input.DependsOn)
	if err != nil {
		return err
	}
	input.DependsOn = deps
	return a.writeMetaIfChanged(ctx, appCode, func(tx storeTx, _ appRuntime) (bool, error) {
		old, err := tx.GetPermission(ctx, appCode, input.PermissionCode)
		if err != nil {
			return false, err
		}
		if input.Status == "" {
			input.Status = old.Status
		}
		if !permissionChanged(old, input) {
			return false, nil
		}
		if input.GroupCode != "" && old.GroupCode != input.GroupCode {
			if err := ensurePermissionGroupsExist(ctx, tx, appCode, []string{input.GroupCode}); err != nil {
				return false, err
			}
		}
		if err := tx.UpdatePermission(ctx, appCode, input); err != nil {
			return false, err
		}
		return old.Status != input.Status, nil
	})
}

// SetPermissionStatus 启停单个权限。
func (a *Admin) SetPermissionStatus(ctx context.Context, appCode, permCode string, status Status) error {
	if !validateCode(permCode) {
		return fmt.Errorf("%w: permission_code", ErrInvalid)
	}
	if status != Enabled && status != Disabled {
		return fmt.Errorf("%w: status", ErrInvalid)
	}
	return a.writeMetaIfChanged(ctx, appCode, func(tx storeTx, _ appRuntime) (bool, error) {
		old, err := tx.GetPermission(ctx, appCode, permCode)
		if err != nil {
			return false, err
		}
		if old.Status == status {
			return false, nil
		}
		return true, tx.UpdatePermissionStatus(ctx, appCode, permCode, status)
	})
}

// DeletePermission 删除功能权限，并级联清理其附属资源、功能授权、字段授权、数据规则绑定与菜单关联。
func (a *Admin) DeletePermission(ctx context.Context, appCode, permCode string) error {
	if !validateCode(permCode) {
		return fmt.Errorf("%w: permission_code", ErrInvalid)
	}
	// 设计取舍（Intentional Trade-off）：删除权限故意不扫描 auth_grant 并逐键清理 L2 主体位图缓存（gr:），
	// 以避免在大规模主体场景下引发全表扫描与海量 Redis DEL 风暴。
	// 适用前提与安全性依据：每个权限的 perm_uid 由 auth_app.perm_uid_seq 单调递增分配且永不复用；
	// 本操作递增应用 revision 后，新版 permsMeta.active 不再包含已删 perm_uid，运行时读取存量 gr: 位图时
	// 通过 Mask(permsMeta.active) 原地自动清零该位，即便同名权限后续重建也会获得全新 perm_uid，绝无残余权限泄漏。
	return a.writeMeta(ctx, appCode, func(tx storeTx, _ appRuntime) error {
		if _, err := tx.GetPermission(ctx, appCode, permCode); err != nil {
			return err
		}
		return tx.DeletePermissionsCascade(ctx, appCode, []string{permCode})
	})
}

// GetPermission 读取单个功能权限定义。
func (a *Admin) GetPermission(ctx context.Context, appCode, permCode string) (Permission, error) {
	if !validateAppCode(appCode) {
		return Permission{}, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if !validateCode(permCode) {
		return Permission{}, fmt.Errorf("%w: permission_code", ErrInvalid)
	}
	return a.client.store.GetPermission(ctx, appCode, permCode)
}

// ListPermissions 返回应用下权限定义，按 sort_order、permission_code 稳定排序；
// includeDisabled 为 false 时仅返回启用权限，为 true 时包含禁用权限。
func (a *Admin) ListPermissions(ctx context.Context, appCode string, includeDisabled bool) ([]Permission, error) {
	if !validateAppCode(appCode) {
		return nil, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	return a.client.store.ListPermissions(ctx, appCode, includeDisabled)
}

// GetPermissionGroupView 返回管理端两级权限分组视图（仅包含启用权限）。
// 已定义的分组按 sort_order、group_code 稳定排序并跳过无启用权限的空分组；
// 未分组（group_code == ""）的启用权限统一归入末尾的 GroupCode="" 节点；
// 返回权限的 DependsOn 会自动过滤掉已禁用或不存在的依赖编码（前端联动仍需防范多跳环）。
func (a *Admin) GetPermissionGroupView(ctx context.Context, appCode string) ([]PermissionGroupView, error) {
	if !validateAppCode(appCode) {
		return nil, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	var (
		groups []PermissionGroup
		perms  []Permission
	)
	if err := a.client.store.ReadTransaction(ctx, func(r storeReader) error {
		var err error
		if groups, err = r.ListPermissionGroups(ctx, appCode); err != nil {
			return err
		}
		perms, err = r.ListPermissions(ctx, appCode, false)
		return err
	}); err != nil {
		return nil, err
	}

	defined := make(setz.Set[string], len(groups))
	for _, g := range groups {
		defined.Add(g.GroupCode)
	}
	enabledPerms := make(setz.Set[string], len(perms))
	for _, p := range perms {
		enabledPerms.Add(p.PermissionCode)
	}

	byGroup := make(map[string][]Permission, len(groups))
	var ungrouped []Permission
	for _, p := range perms {
		p.DependsOn = filterDependsOn(p.DependsOn, enabledPerms.Has)
		if p.GroupCode != "" && defined.Has(p.GroupCode) {
			byGroup[p.GroupCode] = append(byGroup[p.GroupCode], p)
		} else {
			ungrouped = append(ungrouped, p)
		}
	}

	views := make([]PermissionGroupView, 0, len(groups)+1)
	for _, g := range groups {
		items := byGroup[g.GroupCode]
		if len(items) == 0 {
			continue
		}
		views = append(views, PermissionGroupView{
			GroupCode:   g.GroupCode,
			GroupName:   g.GroupName,
			Description: g.Description,
			SortOrder:   g.SortOrder,
			Permissions: items,
		})
	}
	if len(ungrouped) > 0 {
		views = append(views, PermissionGroupView{
			Permissions: ungrouped,
		})
	}
	return views, nil
}

// GetMenuPermissionTree 返回管理端多级菜单权限树视图（仅包含启用菜单与启用权限）。
// 规则：
//   - 禁用菜单及其整个分支被裁剪；公共菜单（is_public=true）不挂载权限节点，若无有效子菜单则被裁剪；
//   - 非公共菜单若既无关联启用权限也无有效子菜单则被裁剪；同菜单下子菜单排在直属权限之前；
//   - 未挂载到任何保留菜单的启用权限直接作为一级节点（Key="perm//<permission_code>"）追加在末尾；
//   - 同一权限关联多个菜单时会以不同 Key、相同 Code 出现多次，前端勾选需按 Code 同步；
//   - 权限节点的 DependsOn 会自动过滤掉已禁用或不存在的依赖编码（前端联动仍需防范多跳环）；
//   - 菜单节点 Key="menu/<menu_code>"，菜单下权限节点 Key="perm/<escaped_menu_code>/<permission_code>"（转义 % 与 /），Code 始终为原始编码。
func (a *Admin) GetMenuPermissionTree(ctx context.Context, appCode string) ([]*MenuPermissionNode, error) {
	if !validateAppCode(appCode) {
		return nil, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	var (
		menus []Menu
		perms []Permission
		links []MenuPermission
	)
	if err := a.client.store.ReadTransaction(ctx, func(r storeReader) error {
		var err error
		if menus, err = r.ListMenus(ctx, appCode, false); err != nil {
			return err
		}
		if perms, err = r.ListPermissions(ctx, appCode, false); err != nil {
			return err
		}
		links, err = r.ListAllMenuPermissions(ctx, appCode)
		return err
	}); err != nil {
		return nil, err
	}

	enabledMenus := make(map[string]Menu, len(menus))
	for _, m := range menus {
		if m.Status == Enabled {
			enabledMenus[m.MenuCode] = m
		}
	}

	const (
		menuUnvisited uint8 = 0
		menuVisiting  uint8 = 1
		menuReachable uint8 = 2
	)
	state := make(map[string]uint8, len(enabledMenus))
	var isReachable func(string) bool
	isReachable = func(code string) bool {
		if state[code] != menuUnvisited {
			return state[code] == menuReachable
		}
		state[code] = menuVisiting
		m, ok := enabledMenus[code]
		if !ok {
			return false
		}
		if m.ParentCode != "" && !isReachable(m.ParentCode) {
			return false
		}
		state[code] = menuReachable
		return true
	}

	var rootMenus []Menu
	childrenByParent := make(map[string][]Menu)
	for code, m := range enabledMenus {
		if !isReachable(code) {
			continue
		}
		if m.ParentCode == "" {
			rootMenus = append(rootMenus, m)
		} else {
			childrenByParent[m.ParentCode] = append(childrenByParent[m.ParentCode], m)
		}
	}
	slices.SortFunc(rootMenus, cmpMenuOrder)
	for parent, children := range childrenByParent {
		slices.SortFunc(children, cmpMenuOrder)
		childrenByParent[parent] = children
	}

	enabledPerms := make(setz.Set[string], len(perms))
	for _, p := range perms {
		enabledPerms.Add(p.PermissionCode)
	}
	permByCode := make(map[string]Permission, len(perms))
	for i := range perms {
		perms[i].DependsOn = filterDependsOn(perms[i].DependsOn, enabledPerms.Has)
		permByCode[perms[i].PermissionCode] = perms[i]
	}
	permsByMenu := make(map[string][]Permission)
	for _, link := range links {
		if state[link.MenuCode] != menuReachable {
			continue
		}
		m := enabledMenus[link.MenuCode]
		if m.IsPublic {
			continue
		}
		if p, ok := permByCode[link.PermissionCode]; ok {
			permsByMenu[link.MenuCode] = append(permsByMenu[link.MenuCode], p)
		}
	}
	for menuCode, list := range permsByMenu {
		slices.SortFunc(list, func(a, b Permission) int {
			return cmp.Or(cmp.Compare(a.SortOrder, b.SortOrder), cmp.Compare(a.PermissionCode, b.PermissionCode))
		})
		permsByMenu[menuCode] = list
	}

	attached := make(setz.Set[string], len(perms))
	var buildMenuNode func(m Menu) *MenuPermissionNode
	buildMenuNode = func(m Menu) *MenuPermissionNode {
		var children []*MenuPermissionNode
		for _, child := range childrenByParent[m.MenuCode] {
			if node := buildMenuNode(child); node != nil {
				children = append(children, node)
			}
		}
		if !m.IsPublic {
			for _, p := range permsByMenu[m.MenuCode] {
				attached.Add(p.PermissionCode)
				children = append(children, &MenuPermissionNode{
					Key:         menuPermissionPermKey(m.MenuCode, p.PermissionCode),
					Type:        MenuPermissionNodePermission,
					Code:        p.PermissionCode,
					Name:        p.PermissionName,
					Description: p.Description,
					DependsOn:   slices.Clone(p.DependsOn),
				})
			}
		}
		if len(children) == 0 {
			return nil
		}
		return &MenuPermissionNode{
			Key:      menuPermissionMenuKey(m.MenuCode),
			Type:     MenuPermissionNodeMenu,
			Code:     m.MenuCode,
			Name:     m.MenuName,
			Children: children,
		}
	}

	roots := make([]*MenuPermissionNode, 0, len(rootMenus))
	for _, rm := range rootMenus {
		if node := buildMenuNode(rm); node != nil {
			roots = append(roots, node)
		}
	}
	for _, p := range perms {
		if !attached.Has(p.PermissionCode) {
			roots = append(roots, &MenuPermissionNode{
				Key:         menuPermissionRootPermKey(p.PermissionCode),
				Type:        MenuPermissionNodePermission,
				Code:        p.PermissionCode,
				Name:        p.PermissionName,
				Description: p.Description,
				DependsOn:   p.DependsOn,
			})
		}
	}
	return roots, nil
}

func menuPermissionMenuKey(menuCode string) string {
	return "menu/" + menuCode
}

func menuPermissionPermKey(menuCode, permCode string) string {
	return "perm/" + menuKeySegmentEscaper.Replace(menuCode) + "/" + permCode
}

func menuPermissionRootPermKey(permCode string) string {
	return "perm//" + permCode
}

// filterDependsOn 原地过滤 depends_on 切片（调用方仅传入 DB 刚查出的一次性切片）；全保留时零分配返回原切片。
func filterDependsOn(deps []string, keep func(string) bool) []string {
	if len(deps) == 0 {
		return nil
	}
	n := 0
	for _, dep := range deps {
		if keep(dep) {
			deps[n] = dep
			n++
		}
	}
	if n == 0 {
		return nil
	}
	clear(deps[n:])
	return deps[:n]
}

func validatePermissionGroupFields(code string, name *string, desc string, sortOrder int) error {
	if !validateCode(code) {
		return fmt.Errorf("%w: group_code", ErrInvalid)
	}
	if !normalizeName(name, 128) {
		return fmt.Errorf("%w: group_name", ErrInvalid)
	}
	if !validateText(desc, 512) {
		return fmt.Errorf("%w: description", ErrInvalid)
	}
	if !validateSortOrder(sortOrder) {
		return fmt.Errorf("%w: sort_order", ErrInvalid)
	}
	return nil
}

func validatePermissionFields(code string, name *string, desc string, sortOrder int, status *Status, defaultSt bool) error {
	if !validateCode(code) {
		return fmt.Errorf("%w: permission_code", ErrInvalid)
	}
	if !normalizeName(name, 128) {
		return fmt.Errorf("%w: permission_name", ErrInvalid)
	}
	if !validateText(desc, 512) {
		return fmt.Errorf("%w: description", ErrInvalid)
	}
	if !validateSortOrder(sortOrder) {
		return fmt.Errorf("%w: sort_order", ErrInvalid)
	}
	if defaultSt {
		return defaultStatus(status)
	}
	return optionalStatus(*status)
}

// validateDependsOn 对单条权限的 depends_on 做格式、数量上限与自引用校验，并去重排序。
// 设计取舍（Intentional Trade-off）：单条控制平面写接口（CreatePermission / CreatePermissions / UpdatePermission）
// 刻意不校验 depends_on 目标是否存在于数据库，删除权限时也不扫描清理其他权限的 depends_on（JSON 文本列无索引），
// 以解除创建顺序耦合与删权全表扫描开销；全量声明式 ImportConfig 会校验配置内存在性，管理端授权视图（GetPermissionGroupView /
// GetMenuPermissionTree）会自动过滤已禁用或不存在的依赖项。
// 适用前提：depends_on 仅作为前端展示/联动元数据，不参与后端运行时鉴权，且前端需对多跳环做 visited 防护。
func validateDependsOn(permCode string, deps []string) ([]string, error) {
	if len(deps) == 0 {
		return nil, nil
	}
	if len(deps) > MaxPermissionDependsOn {
		return nil, fmt.Errorf("%w: depends_on exceeds %d items", ErrInvalid, MaxPermissionDependsOn)
	}
	for i, dep := range deps {
		if !validateCode(dep) {
			return nil, fmt.Errorf("%w: depends_on at index %d", ErrInvalid, i)
		}
		if dep == permCode {
			return nil, fmt.Errorf("%w: depends_on cannot reference self %s", ErrInvalid, permCode)
		}
	}
	return uniqueSorted(deps), nil
}

func ensurePermissionGroupsExist(ctx context.Context, tx storeReader, appCode string, groupCodes []string) error {
	if len(groupCodes) == 0 {
		return nil
	}
	existing, err := tx.ListExistingPermissionGroupCodes(ctx, appCode, groupCodes)
	if err != nil {
		return err
	}
	for _, code := range groupCodes {
		if !existing[code] {
			return fmt.Errorf("%w: permission group %s", ErrNotFound, code)
		}
	}
	return nil
}

func permissionGroupChanged(old PermissionGroup, next UpdatePermissionGroupInput) bool {
	return old.GroupName != next.GroupName ||
		old.Description != next.Description ||
		old.SortOrder != next.SortOrder
}
