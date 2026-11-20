package perm

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
)

// Admin 管理定义与授权；读取直接访问数据库。
type Admin struct{ c *Client }

func jsonText(b json.RawMessage) any {
	if len(b) == 0 {
		return nil
	}
	return string(b)
}

func (a *Admin) write(ctx context.Context, app string, fn func(Tx, App) error) error {
	if !validCode(app) {
		return ErrInvalid
	}
	var rev uint64
	e := a.c.store.Transaction(ctx, func(t Tx) error {
		x, e := t.LockApp(ctx, app)
		if e != nil {
			return e
		}
		rev = x.Revision
		return fn(t, x)
	})
	if e != nil {
		return e
	}
	return a.c.publish(ctx, app, rev)
}
func validateApp(v *App) error {
	if !validCode(v.AppCode) || v.AppName == "" || len(v.AppName) > 128 {
		return ErrInvalid
	}
	if v.Config.Mode == "" {
		v.Config.Mode = DualTrack
	}
	if !validMode(v.Config.Mode) {
		return ErrMode
	}
	return defaultStatus(&v.Status)
}

// CreateApp 创建应用，序号与版本由库管理。
func (a *Admin) CreateApp(ctx context.Context, v App) error {
	if e := validateApp(&v); e != nil {
		return e
	}
	v.Record = Record{}
	v.PermUIDSeq = 0
	v.Revision = 1
	e := a.c.store.Transaction(ctx, func(t Tx) error { return t.Insert(ctx, &v) })
	if e != nil {
		return e
	}
	return a.c.publish(ctx, v.AppCode, v.Revision)
}

// UpdateApp 更新名称、状态和模式；模式切换仅允许在没有菜单定义及 MENU 资源时进行。
func (a *Admin) UpdateApp(ctx context.Context, v App) error {
	if e := validateApp(&v); e != nil {
		return e
	}
	return a.write(ctx, v.AppCode, func(t Tx, old App) error {
		return updateApp(ctx, t, old, v)
	})
}

func updateApp(ctx context.Context, t Tx, old, v App) error {
	if old.Config.Mode != v.Config.Mode {
		n, e := t.Count(ctx, where(v.AppCode), &Menu{})
		if e != nil {
			return e
		}
		m, e := t.Count(ctx, eq(v.AppCode, "resource_type", MenuResource), &Resource{})
		if e != nil {
			return e
		}
		if n+m > 0 {
			return fmt.Errorf("%w: mode change requires removing menus first", ErrMode)
		}
	}
	b, e := json.Marshal(v.Config)
	if e != nil {
		return e
	}
	return t.Update(ctx, &App{}, where(v.AppCode), map[string]any{"app_name": v.AppName, "status": v.Status, "config": string(b)})
}

// SetAppStatus 启停应用。
func (a *Admin) SetAppStatus(ctx context.Context, app string, status Status) error {
	if status != Enabled && status != Disabled {
		return ErrInvalid
	}
	return a.write(ctx, app, func(t Tx, _ App) error { return t.Update(ctx, &App{}, where(app), map[string]any{"status": status}) })
}
func pageFilter(f Filter, o PageOptions) Filter {
	if f.Equal == nil {
		f.Equal = make(map[string]any)
	}
	if !o.IncludeDisabled {
		f.Equal["status"] = Enabled
	}
	f.Offset = o.Offset
	f.Limit = o.Limit
	if f.Offset < 0 {
		f.Offset = 0
	}
	if f.Limit <= 0 {
		f.Limit = 50
	}
	if f.Limit > 1000 {
		f.Limit = 1000
	}
	f.Order = []string{"id ASC"}
	return f
}
func listPage[T any](ctx context.Context, r Reader, f Filter) (Page[T], error) {
	n, e := r.Count(ctx, f, new(T))
	if e != nil {
		return Page[T]{}, e
	}
	items, e := many[T](ctx, r, f)
	return Page[T]{items, n}, e
}

// ListApps 分页查询应用。
func (a *Admin) ListApps(ctx context.Context, o PageOptions) (Page[App], error) {
	return listPage[App](ctx, a.c.store, pageFilter(Filter{}, o))
}

// GetApp 读取应用定义。
func (a *Admin) GetApp(ctx context.Context, app string) (App, error) {
	return one[App](ctx, a.c.store, where(app))
}

// SetSubjectType 设置主体贡献类别；未配置类型默认为 QUALIFIED。
func (a *Admin) SetSubjectType(ctx context.Context, v SubjectType) error {
	if !Sub(v.SubjectType, "x").valid() || len(v.SubjectType) > 32 || (v.Contributor != Qualified && v.Contributor != Principal) {
		return ErrInvalid
	}
	return a.write(ctx, v.AppCode, func(t Tx, _ App) error { return upsertSubjectType(ctx, t, v) })
}
func upsertSubjectType(ctx context.Context, t Tx, v SubjectType) error {
	_, e := one[SubjectType](ctx, t, eq(v.AppCode, "subject_type", v.SubjectType))
	if isNotFound(e) {
		v.Record = Record{}
		return t.Insert(ctx, &v)
	}
	if e != nil {
		return e
	}
	return t.Update(ctx, &SubjectType{}, eq(v.AppCode, "subject_type", v.SubjectType), map[string]any{"contributor": v.Contributor})
}

// DeleteSubjectType 删除类别配置，恢复默认 QUALIFIED。
func (a *Admin) DeleteSubjectType(ctx context.Context, app, kind string) error {
	return a.write(ctx, app, func(t Tx, _ App) error { return t.Delete(ctx, &SubjectType{}, eq(app, "subject_type", kind)) })
}

// ListSubjectTypes 读取显式主体类型配置。
func (a *Admin) ListSubjectTypes(ctx context.Context, app string) ([]SubjectType, error) {
	return many[SubjectType](ctx, a.c.store, where(app))
}
func validateRole(v *RoleInfo) error {
	if !validCode(v.RoleCode) || v.RoleName == "" || len(v.RoleName) > 128 || len(v.Description) > 512 {
		return ErrInvalid
	}
	return defaultStatus(&v.Status)
}

// CreateRole 创建内置角色。
func (a *Admin) CreateRole(ctx context.Context, v RoleInfo) error {
	if e := validateRole(&v); e != nil {
		return e
	}
	v.Record = Record{}
	return a.write(ctx, v.AppCode, func(t Tx, _ App) error { return t.Insert(ctx, &v) })
}

// UpdateRole 更新角色定义。
func (a *Admin) UpdateRole(ctx context.Context, v RoleInfo) error {
	if e := validateRole(&v); e != nil {
		return e
	}
	return a.write(ctx, v.AppCode, func(t Tx, _ App) error {
		if _, e := one[RoleInfo](ctx, t, eq(v.AppCode, "role_code", v.RoleCode)); e != nil {
			return e
		}
		return t.Update(ctx, &RoleInfo{}, eq(v.AppCode, "role_code", v.RoleCode), map[string]any{"role_name": v.RoleName, "description": v.Description, "status": v.Status})
	})
}

// ListRoles 分页查询角色。
func (a *Admin) ListRoles(ctx context.Context, app string, o PageOptions) (Page[RoleInfo], error) {
	if !validCode(app) {
		return Page[RoleInfo]{}, ErrInvalid
	}
	return listPage[RoleInfo](ctx, a.c.store, pageFilter(where(app), o))
}

type RoleBrief struct {
	RoleCode, RoleName string
	Status             Status
}

// ListRoleBriefs 默认只返回启用角色，不做分页。
func (a *Admin) ListRoleBriefs(ctx context.Context, app string, includeDisabled bool) ([]RoleBrief, error) {
	f := where(app)
	if !includeDisabled {
		f.Equal["status"] = Enabled
	}
	f.Order = []string{"role_code ASC"}
	vs, e := many[RoleInfo](ctx, a.c.store, f)
	if e != nil {
		return nil, e
	}
	result := make([]RoleBrief, 0, len(vs))
	for _, v := range vs {
		result = append(result, RoleBrief{v.RoleCode, v.RoleName, v.Status})
	}
	return result, nil
}

// DeleteRole 默认阻止删除仍绑定用户的角色，Force 同时清理绑定与全部角色授权。
func (a *Admin) DeleteRole(ctx context.Context, app, code string, o DeleteOptions) error {
	return a.write(ctx, app, func(t Tx, _ App) error {
		if _, e := one[RoleInfo](ctx, t, eq(app, "role_code", code)); e != nil {
			return e
		}
		n, e := t.Count(ctx, eq(app, "role_code", code), &UserRole{})
		if e != nil {
			return e
		}
		if n > 0 && !o.Force {
			return ErrProtected
		}
		if e = t.Delete(ctx, &UserRole{}, eq(app, "role_code", code)); e != nil {
			return e
		}
		for _, model := range []any{&Grant{}, &MenuGrant{}, &DataGrant{}, &FieldGrant{}} {
			if e = t.Delete(ctx, model, eq(app, "subject", Role(code).String())); e != nil {
				return e
			}
		}
		return t.Delete(ctx, &RoleInfo{}, eq(app, "role_code", code))
	})
}
func validatePermission(v *Permission) error {
	if !validCode(v.PermissionCode) || v.PermissionName == "" || len(v.PermissionName) > 128 || len(v.Description) > 512 {
		return ErrInvalid
	}
	return defaultStatus(&v.Status)
}
func validateParent(ctx context.Context, t Reader, app, code, parent string, menu bool) error {
	seen := map[string]bool{code: true}
	for parent != "" {
		if seen[parent] {
			return fmt.Errorf("%w: tree cycle", ErrInvalid)
		}
		seen[parent] = true
		if menu {
			p, e := one[Menu](ctx, t, eq(app, "menu_code", parent))
			if e != nil {
				return e
			}
			parent = p.ParentCode
		} else {
			p, e := one[Permission](ctx, t, eq(app, "permission_code", parent))
			if e != nil {
				return e
			}
			parent = p.ParentCode
		}
	}
	return nil
}

// CreatePermission 分配永不复用的应用内 UID。
func (a *Admin) CreatePermission(ctx context.Context, v Permission) error {
	return a.CreatePermissions(ctx, v.AppCode, []Permission{v})
}

// CreatePermissions 在单个事务中预分配连续 UID 并批量插入，不要求父子声明顺序。
func (a *Admin) CreatePermissions(ctx context.Context, app string, vs []Permission) error {
	return a.write(ctx, app, func(t Tx, _ App) error {
		start, e := t.ReserveUIDs(ctx, app, uint64(len(vs)))
		if e != nil {
			return e
		}
		rows := make([]Permission, 0, len(vs))
		for i, v := range vs {
			v.AppCode = app
			if e = validatePermission(&v); e != nil {
				return e
			}
			v.Record = Record{}
			v.PermUID = start + uint64(i)
			rows = append(rows, v)
		}
		if len(rows) > 0 {
			if e = t.Insert(ctx, &rows); e != nil {
				return e
			}
		}
		for _, v := range rows {
			if e = validateParent(ctx, t, app, v.PermissionCode, v.ParentCode, false); e != nil {
				return e
			}
		}
		return nil
	})
}
func permissionValues(v Permission) map[string]any {
	return map[string]any{"permission_name": v.PermissionName, "description": v.Description, "parent_code": v.ParentCode, "sort_order": v.SortOrder, "status": v.Status}
}

// UpdatePermission 更新定义并验证树无环，不修改 UID。
func (a *Admin) UpdatePermission(ctx context.Context, v Permission) error {
	if e := validatePermission(&v); e != nil {
		return e
	}
	return a.write(ctx, v.AppCode, func(t Tx, _ App) error {
		if _, e := one[Permission](ctx, t, eq(v.AppCode, "permission_code", v.PermissionCode)); e != nil {
			return e
		}
		if e := validateParent(ctx, t, v.AppCode, v.PermissionCode, v.ParentCode, false); e != nil {
			return e
		}
		return t.Update(ctx, &Permission{}, eq(v.AppCode, "permission_code", v.PermissionCode), permissionValues(v))
	})
}

// MovePermission 调整父级与排序。
func (a *Admin) MovePermission(ctx context.Context, app, code, parent string, order int) error {
	return a.move(ctx, app, code, parent, order, false)
}
func (a *Admin) move(ctx context.Context, app, code, parent string, order int, menu bool) error {
	return a.write(ctx, app, func(t Tx, x App) error {
		var model any = &Permission{}
		column := "permission_code"
		if menu {
			if x.Config.Mode == UnifiedTree {
				return ErrMode
			}
			model = &Menu{}
			column = "menu_code"
		}
		if e := t.Find(ctx, eq(app, column, code), model); e != nil {
			return e
		}
		if e := validateParent(ctx, t, app, code, parent, menu); e != nil {
			return e
		}
		return t.Update(ctx, model, eq(app, column, code), map[string]any{"parent_code": parent, "sort_order": order})
	})
}
func descendants(code string, parents map[string]string, force bool) ([]string, error) {
	selected := map[string]bool{code: true}
	for changed := true; changed; {
		changed = false
		for child, parent := range parents {
			if selected[parent] && !selected[child] {
				if !force {
					return nil, ErrProtected
				}
				selected[child] = true
				changed = true
			}
		}
	}
	return sortedKeys(selected), nil
}
func deletePermissions(ctx context.Context, t Tx, app string, codes []string) error {
	f := in(app, "permission_code", codes)
	for _, model := range []any{&Resource{}, &Grant{}, &FieldGrant{}, &PermissionDataRule{}, &MenuPermission{}, &Permission{}} {
		if e := t.Delete(ctx, model, f); e != nil {
			return e
		}
	}
	return nil
}

// DeletePermission 强制删除时级联清理后代、资源、授权及关联。
func (a *Admin) DeletePermission(ctx context.Context, app, code string, o DeleteOptions) error {
	return a.write(ctx, app, func(t Tx, _ App) error {
		if _, e := one[Permission](ctx, t, eq(app, "permission_code", code)); e != nil {
			return e
		}
		vs, e := many[Permission](ctx, t, where(app))
		if e != nil {
			return e
		}
		parents := map[string]string{}
		for _, v := range vs {
			parents[v.PermissionCode] = v.ParentCode
		}
		codes, e := descendants(code, parents, o.Force)
		if e != nil {
			return e
		}
		return deletePermissions(ctx, t, app, codes)
	})
}

// ListPermissions 返回所有权限定义，包括禁用项。
func (a *Admin) ListPermissions(ctx context.Context, app string) ([]Permission, error) {
	f := where(app)
	f.Order = []string{"sort_order ASC", "permission_code ASC"}
	return many[Permission](ctx, a.c.store, f)
}

// SetPermissionStatus 只启停自身，不级联子权限。
func (a *Admin) SetPermissionStatus(ctx context.Context, app, code string, s Status) error {
	return a.setStatus(ctx, app, "permission_code", code, &Permission{}, s)
}

// SetRoleStatus 启停角色。
func (a *Admin) SetRoleStatus(ctx context.Context, app, code string, s Status) error {
	return a.setStatus(ctx, app, "role_code", code, &RoleInfo{}, s)
}

// SetMenuStatus 启停菜单，运行时裁剪其整个分支。
func (a *Admin) SetMenuStatus(ctx context.Context, app, code string, s Status) error {
	return a.setStatus(ctx, app, "menu_code", code, &Menu{}, s)
}

// SetDataRuleStatus 启停数据规则。
func (a *Admin) SetDataRuleStatus(ctx context.Context, app, code string, s Status) error {
	return a.setStatus(ctx, app, "rule_code", code, &DataRule{}, s)
}
func (a *Admin) setStatus(ctx context.Context, app, column, code string, model any, s Status) error {
	if s != Enabled && s != Disabled {
		return ErrInvalid
	}
	return a.write(ctx, app, func(t Tx, _ App) error {
		f := eq(app, column, code)
		if e := t.Find(ctx, f, model); e != nil {
			return e
		}
		return t.Update(ctx, model, f, map[string]any{"status": s})
	})
}
func resourceFilter(v Resource) Filter {
	f := eq(v.AppCode, "permission_code", v.PermissionCode)
	f.Equal["resource_type"] = v.ResourceType
	f.Equal["resource_key"] = v.ResourceKey
	return f
}
func validateResource(v *Resource, mode Mode) error {
	if len(v.MetaInfo) == 0 {
		v.MetaInfo = nil
	}
	if !validCode(v.PermissionCode) || v.ResourceKey == "" || len(v.ResourceKey) > 255 || len(v.Description) > 512 {
		return ErrInvalid
	}
	if e := defaultStatus(&v.Status); e != nil {
		return e
	}
	if len(v.MetaInfo) > 0 && !json.Valid(v.MetaInfo) {
		return fmt.Errorf("%w: resource metadata JSON", ErrInvalid)
	}
	switch v.ResourceType {
	case API, Button:
	case Field:
		if len(v.ResourceKey) > 64 {
			return ErrInvalid
		}
	case MenuResource:
		if mode != UnifiedTree {
			return ErrMode
		}
		var m MenuMeta
		if len(v.MetaInfo) > 0 {
			if e := json.Unmarshal(v.MetaInfo, &m); e != nil {
				return e
			}
		}
		if m.MenuType != Directory && m.MenuType != PageMenu {
			return fmt.Errorf("%w: MENU requires menu_type", ErrInvalid)
		}
	default:
		return ErrInvalid
	}
	return nil
}
func (a *Admin) putResource(ctx context.Context, v Resource, create bool) error {
	return a.write(ctx, v.AppCode, func(t Tx, x App) error {
		if e := validateResource(&v, x.Config.Mode); e != nil {
			return e
		}
		if _, e := one[Permission](ctx, t, eq(v.AppCode, "permission_code", v.PermissionCode)); e != nil {
			return e
		}
		all, e := many[Resource](ctx, t, where(v.AppCode))
		if e != nil {
			return e
		}
		filtered := make([]Resource, 0, len(all)+1)
		for _, r := range all {
			if r.PermissionCode == v.PermissionCode && r.ResourceType == v.ResourceType && r.ResourceKey == v.ResourceKey {
				continue
			}
			filtered = append(filtered, r)
		}
		filtered = append(filtered, v)
		if e = validateResources(a.c.style, x.Config.Mode, filtered); e != nil {
			return e
		}
		if create {
			v.Record = Record{}
			return t.Insert(ctx, &v)
		}
		if _, e := one[Resource](ctx, t, resourceFilter(v)); e != nil {
			return e
		}
		return t.Update(ctx, &Resource{}, resourceFilter(v), map[string]any{"description": v.Description, "meta_info": jsonText(v.MetaInfo), "status": v.Status})
	})
}
func validateResources(style RouteStyle, mode Mode, all []Resource) error {
	menuOwners := map[string]bool{}
	menuKeys := map[string]bool{}
	for _, r := range all {
		if r.ResourceType == MenuResource {
			if mode != UnifiedTree || menuOwners[r.PermissionCode] || menuKeys[r.ResourceKey] {
				return fmt.Errorf("%w: one MENU per permission and unique menu keys required", ErrInvalid)
			}
			menuOwners[r.PermissionCode] = true
			menuKeys[r.ResourceKey] = true
		}
	}
	_, e := buildRoutes(style, all)
	return e
}

// CreateResource 挂载资源，API 复用路由引擎校验所有模式（包括禁用项）。
func (a *Admin) CreateResource(ctx context.Context, v Resource) error {
	return a.putResource(ctx, v, true)
}

// UpdateResource 更新资源元数据和状态；资源业务键不可变。
func (a *Admin) UpdateResource(ctx context.Context, v Resource) error {
	return a.putResource(ctx, v, false)
}

// DeleteResource 移除资源；字段资源同时清理对应字段授权。
func (a *Admin) DeleteResource(ctx context.Context, v Resource) error {
	return a.write(ctx, v.AppCode, func(t Tx, _ App) error {
		if e := t.Delete(ctx, &Resource{}, resourceFilter(v)); e != nil {
			return e
		}
		if v.ResourceType == Field {
			f := eq(v.AppCode, "permission_code", v.PermissionCode)
			f.Equal["field_code"] = v.ResourceKey
			return t.Delete(ctx, &FieldGrant{}, f)
		}
		return nil
	})
}

// SetResourceStatus 启停指定资源。
func (a *Admin) SetResourceStatus(ctx context.Context, v Resource, s Status) error {
	if s != Enabled && s != Disabled {
		return ErrInvalid
	}
	return a.write(ctx, v.AppCode, func(t Tx, _ App) error {
		if _, e := one[Resource](ctx, t, resourceFilter(v)); e != nil {
			return e
		}
		return t.Update(ctx, &Resource{}, resourceFilter(v), map[string]any{"status": s})
	})
}

// ListResources 查询权限的资源定义，包括禁用项。
func (a *Admin) ListResources(ctx context.Context, app, code string) ([]Resource, error) {
	return many[Resource](ctx, a.c.store, eq(app, "permission_code", code))
}
func validateMenu(v *Menu) error {
	if len(v.Meta) == 0 {
		v.Meta = nil
	}
	if !validCode(v.MenuCode) || v.MenuName == "" || len(v.MenuName) > 128 || (v.MenuType != Directory && v.MenuType != PageMenu) || len(v.Path) > 255 || len(v.Component) > 255 || len(v.Icon) > 255 || len(v.Redirect) > 255 {
		return ErrInvalid
	}
	if v.IsVisible == nil {
		yes := true
		v.IsVisible = &yes
	}
	if len(v.Meta) > 0 && !json.Valid(v.Meta) {
		return ErrInvalid
	}
	return defaultStatus(&v.Status)
}
func menuValues(v Menu) map[string]any {
	return map[string]any{"parent_code": v.ParentCode, "menu_name": v.MenuName, "menu_type": v.MenuType, "path": v.Path, "component": v.Component, "icon": v.Icon, "sort_order": v.SortOrder, "is_visible": v.IsVisible, "redirect": v.Redirect, "meta": jsonText(v.Meta), "status": v.Status}
}
func (a *Admin) putMenu(ctx context.Context, v Menu, create bool) error {
	if e := validateMenu(&v); e != nil {
		return e
	}
	return a.write(ctx, v.AppCode, func(t Tx, x App) error {
		if x.Config.Mode == UnifiedTree {
			return ErrMode
		}
		if e := validateParent(ctx, t, v.AppCode, v.MenuCode, v.ParentCode, true); e != nil {
			return e
		}
		if create {
			v.Record = Record{}
			return t.Insert(ctx, &v)
		}
		if _, e := one[Menu](ctx, t, eq(v.AppCode, "menu_code", v.MenuCode)); e != nil {
			return e
		}
		return t.Update(ctx, &Menu{}, eq(v.AppCode, "menu_code", v.MenuCode), menuValues(v))
	})
}

// CreateMenu 创建独立菜单，统一树模式不适用。
func (a *Admin) CreateMenu(ctx context.Context, v Menu) error { return a.putMenu(ctx, v, true) }

// UpdateMenu 更新独立菜单。
func (a *Admin) UpdateMenu(ctx context.Context, v Menu) error { return a.putMenu(ctx, v, false) }

// MoveMenu 调整菜单父级与排序。
func (a *Admin) MoveMenu(ctx context.Context, app, code, parent string, order int) error {
	return a.move(ctx, app, code, parent, order, true)
}
func deleteMenus(ctx context.Context, t Tx, app string, codes []string) error {
	for _, model := range []any{&MenuGrant{}, &MenuPermission{}, &Menu{}} {
		if e := t.Delete(ctx, model, in(app, "menu_code", codes)); e != nil {
			return e
		}
	}
	return nil
}

// DeleteMenu 默认保护子菜单，Force 级联删除。
func (a *Admin) DeleteMenu(ctx context.Context, app, code string, o DeleteOptions) error {
	return a.write(ctx, app, func(t Tx, x App) error {
		if x.Config.Mode == UnifiedTree {
			return ErrMode
		}
		if _, e := one[Menu](ctx, t, eq(app, "menu_code", code)); e != nil {
			return e
		}
		vs, e := many[Menu](ctx, t, where(app))
		if e != nil {
			return e
		}
		parents := map[string]string{}
		for _, v := range vs {
			parents[v.MenuCode] = v.ParentCode
		}
		codes, e := descendants(code, parents, o.Force)
		if e != nil {
			return e
		}
		return deleteMenus(ctx, t, app, codes)
	})
}

// ListMenus 返回全部独立菜单定义。
func (a *Admin) ListMenus(ctx context.Context, app string) ([]Menu, error) {
	return many[Menu](ctx, a.c.store, where(app))
}
func validateRule(v *DataRule) error {
	if !validCode(v.RuleCode) || v.RuleName == "" || len(v.RuleName) > 128 || v.ScopeType == "" || len(v.ScopeType) > 32 || len(v.Description) > 512 {
		return ErrInvalid
	}
	if v.ExpressionType == "" {
		v.ExpressionType = Custom
	}
	if v.ExpressionType != In && v.ExpressionType != Custom {
		return ErrInvalid
	}
	return defaultStatus(&v.Status)
}
func ruleValues(v DataRule) map[string]any {
	return map[string]any{"rule_name": v.RuleName, "scope_type": v.ScopeType, "expression_type": v.ExpressionType, "expression": v.Expression, "description": v.Description, "status": v.Status}
}
func (a *Admin) putRule(ctx context.Context, v DataRule, create bool) error {
	if e := validateRule(&v); e != nil {
		return e
	}
	return a.write(ctx, v.AppCode, func(t Tx, _ App) error {
		if create {
			v.Record = Record{}
			return t.Insert(ctx, &v)
		}
		if _, e := one[DataRule](ctx, t, eq(v.AppCode, "rule_code", v.RuleCode)); e != nil {
			return e
		}
		return t.Update(ctx, &DataRule{}, eq(v.AppCode, "rule_code", v.RuleCode), ruleValues(v))
	})
}

// CreateDataRule 创建 IN 或 CUSTOM 规则。
func (a *Admin) CreateDataRule(ctx context.Context, v DataRule) error { return a.putRule(ctx, v, true) }

// UpdateDataRule 更新规则定义。
func (a *Admin) UpdateDataRule(ctx context.Context, v DataRule) error {
	return a.putRule(ctx, v, false)
}
func deleteRules(ctx context.Context, t Tx, app string, codes []string) error {
	for _, model := range []any{&PermissionDataRule{}, &DataGrant{}, &DataRule{}} {
		if e := t.Delete(ctx, model, in(app, "rule_code", codes)); e != nil {
			return e
		}
	}
	return nil
}

// DeleteDataRule 同时清理授权及关联，引用记录不会阻止删除。
func (a *Admin) DeleteDataRule(ctx context.Context, app, code string) error {
	return a.write(ctx, app, func(t Tx, _ App) error {
		if _, e := one[DataRule](ctx, t, eq(app, "rule_code", code)); e != nil {
			return e
		}
		return deleteRules(ctx, t, app, []string{code})
	})
}

// ListDataRules 返回所有数据规则定义。
func (a *Admin) ListDataRules(ctx context.Context, app string) ([]DataRule, error) {
	return many[DataRule](ctx, a.c.store, where(app))
}

// GetPermissionTree 返回管理端启用权限树；禁用分组下的启用子权限提升至最近启用祖先。
func (a *Admin) GetPermissionTree(ctx context.Context, app string) ([]*PermissionNode, error) {
	vs, e := a.ListPermissions(ctx, app)
	if e != nil {
		return nil, e
	}
	all := map[string]Permission{}
	nodes := map[string]*PermissionNode{}
	for _, v := range vs {
		all[v.PermissionCode] = v
		if v.Status == Enabled {
			nodes[v.PermissionCode] = &PermissionNode{Permission: v}
		}
	}
	roots := []*PermissionNode{}
	for _, v := range vs {
		n := nodes[v.PermissionCode]
		if n == nil {
			continue
		}
		parent := v.ParentCode
		seen := map[string]bool{}
		for parent != "" && nodes[parent] == nil && !seen[parent] {
			seen[parent] = true
			p, ok := all[parent]
			if !ok {
				parent = ""
				break
			}
			parent = p.ParentCode
		}
		if p := nodes[parent]; p != nil {
			p.Children = append(p.Children, n)
		} else {
			roots = append(roots, n)
		}
	}
	return roots, nil
}

// GetMenuTree 返回启用的独立管理菜单树，禁用祖先的分支被裁剪。
func (a *Admin) GetMenuTree(ctx context.Context, app string) ([]*MenuNode, error) {
	vs, e := a.ListMenus(ctx, app)
	if e != nil {
		return nil, e
	}
	ms := map[string]Menu{}
	selected := map[string]bool{}
	for _, v := range vs {
		ms[v.MenuCode] = v
		selected[v.MenuCode] = v.Status == Enabled
	}
	return buildMenuTree(ms, selected), nil
}
func unique(values []string) []string {
	m := map[string]bool{}
	for _, s := range values {
		m[s] = true
	}
	return sortedKeys(m)
}
func sortMenus(nodes []*MenuNode) {
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].SortOrder != nodes[j].SortOrder {
			return nodes[i].SortOrder < nodes[j].SortOrder
		}
		return nodes[i].MenuCode < nodes[j].MenuCode
	})
	for _, n := range nodes {
		sortMenus(n.Children)
	}
}
