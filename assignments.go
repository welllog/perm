package perm

import (
	"context"
	"fmt"
)

// SaveOptions 的 Replace 为 true 时全量覆盖当前主体的该类授权，否则只覆盖提交的业务键。
type SaveOptions struct{ Replace bool }

func checkSubject(ctx context.Context, t Reader, app string, s Subject, functional bool) error {
	if !s.valid() {
		return fmt.Errorf("%w: subject", ErrInvalid)
	}
	if s.kind == "ROLE" {
		if _, e := one[RoleInfo](ctx, t, eq(app, "role_code", s.key)); e != nil {
			return e
		}
	}
	if functional {
		v, e := one[SubjectType](ctx, t, eq(app, "subject_type", s.kind))
		if e != nil && !isNotFound(e) {
			return e
		}
		if e == nil && v.Contributor == Principal {
			return fmt.Errorf("%w: PRINCIPAL cannot receive functional grants", ErrInvalid)
		}
	}
	return nil
}

// SetUserRoles 全量覆盖用户绑定角色；角色必须存在，可预先绑定禁用角色。
func (a *Admin) SetUserRoles(ctx context.Context, app, user string, codes []string) error {
	if user == "" || len(user) > 128 {
		return ErrInvalid
	}
	return a.write(ctx, app, func(t Tx, _ App) error {
		codes = unique(codes)
		for _, code := range codes {
			if _, e := one[RoleInfo](ctx, t, eq(app, "role_code", code)); e != nil {
				return e
			}
		}
		if e := t.Delete(ctx, &UserRole{}, eq(app, "user_id", user)); e != nil {
			return e
		}
		rows := make([]UserRole, 0, len(codes))
		for _, code := range codes {
			rows = append(rows, UserRole{AppCode: app, UserID: user, RoleCode: code})
		}
		if len(rows) > 0 {
			return t.Insert(ctx, &rows)
		}
		return nil
	})
}

// GetUserRoles 返回直接绑定的角色 code，包含禁用角色。
func (a *Admin) GetUserRoles(ctx context.Context, app, user string) ([]string, error) {
	vs, e := many[UserRole](ctx, a.c.store, eq(app, "user_id", user))
	if e != nil {
		return nil, e
	}
	result := []string{}
	for _, v := range vs {
		result = append(result, v.RoleCode)
	}
	return unique(result), nil
}

// SavePermissionGrants 保存主体功能授权；输入中的 app、subject、数据库主键被忽略。
func (a *Admin) SavePermissionGrants(ctx context.Context, app string, subject Subject, grants []Grant, o SaveOptions) error {
	return a.write(ctx, app, func(t Tx, _ App) error {
		if e := checkSubject(ctx, t, app, subject, true); e != nil {
			return e
		}
		seen := map[string]bool{}
		rows := make([]Grant, 0, len(grants))
		for _, g := range grants {
			if seen[g.PermissionCode] || (g.Effect != Allow && g.Effect != Deny) {
				return ErrInvalid
			}
			seen[g.PermissionCode] = true
			if _, e := one[Permission](ctx, t, eq(app, "permission_code", g.PermissionCode)); e != nil {
				return e
			}
			rows = append(rows, Grant{AppCode: app, Subject: subject.String(), PermissionCode: g.PermissionCode, Effect: g.Effect})
		}
		f := eq(app, "subject", subject.String())
		if !o.Replace {
			f.In = map[string][]string{"permission_code": sortedKeys(seen)}
		}
		if e := t.Delete(ctx, &Grant{}, f); e != nil {
			return e
		}
		if len(rows) > 0 {
			return t.Insert(ctx, &rows)
		}
		return nil
	})
}

// GetPermissionGrants 读取主体直接绑定的功能授权，包含 DENY 与禁用定义的授权。
func (a *Admin) GetPermissionGrants(ctx context.Context, app string, subject Subject) ([]Grant, error) {
	if !subject.valid() {
		return nil, ErrInvalid
	}
	f := eq(app, "subject", subject.String())
	f.Order = []string{"permission_code ASC"}
	return many[Grant](ctx, a.c.store, f)
}

// SaveMenuGrants 保存双轨模式的菜单授权。
func (a *Admin) SaveMenuGrants(ctx context.Context, app string, subject Subject, grants []MenuGrant, o SaveOptions) error {
	return a.write(ctx, app, func(t Tx, x App) error {
		if x.Config.Mode != DualTrack {
			return ErrMode
		}
		if e := checkSubject(ctx, t, app, subject, true); e != nil {
			return e
		}
		seen := map[string]bool{}
		rows := make([]MenuGrant, 0, len(grants))
		for _, g := range grants {
			if seen[g.MenuCode] || (g.Effect != Allow && g.Effect != Deny) {
				return ErrInvalid
			}
			seen[g.MenuCode] = true
			if _, e := one[Menu](ctx, t, eq(app, "menu_code", g.MenuCode)); e != nil {
				return e
			}
			rows = append(rows, MenuGrant{AppCode: app, Subject: subject.String(), MenuCode: g.MenuCode, Effect: g.Effect})
		}
		f := eq(app, "subject", subject.String())
		if !o.Replace {
			f.In = map[string][]string{"menu_code": sortedKeys(seen)}
		}
		if e := t.Delete(ctx, &MenuGrant{}, f); e != nil {
			return e
		}
		if len(rows) > 0 {
			return t.Insert(ctx, &rows)
		}
		return nil
	})
}

// GetMenuGrants 读取主体直接绑定的菜单授权。
func (a *Admin) GetMenuGrants(ctx context.Context, app string, subject Subject) ([]MenuGrant, error) {
	if !subject.valid() {
		return nil, ErrInvalid
	}
	f := eq(app, "subject", subject.String())
	f.Order = []string{"menu_code ASC"}
	return many[MenuGrant](ctx, a.c.store, f)
}

// SetDataScopes 全量覆盖某主体在一个规则下的 scope ID；* 表示全量。
func (a *Admin) SetDataScopes(ctx context.Context, app string, subject Subject, rule string, ids []string) error {
	return a.write(ctx, app, func(t Tx, _ App) error {
		if e := checkSubject(ctx, t, app, subject, false); e != nil {
			return e
		}
		if _, e := one[DataRule](ctx, t, eq(app, "rule_code", rule)); e != nil {
			return e
		}
		ids = unique(ids)
		rows := make([]DataGrant, 0, len(ids))
		for _, id := range ids {
			if id == "" || len(id) > 128 {
				return ErrInvalid
			}
			rows = append(rows, DataGrant{AppCode: app, Subject: subject.String(), RuleCode: rule, ScopeID: id})
		}
		f := eq(app, "subject", subject.String())
		f.Equal["rule_code"] = rule
		if e := t.Delete(ctx, &DataGrant{}, f); e != nil {
			return e
		}
		if len(rows) > 0 {
			return t.Insert(ctx, &rows)
		}
		return nil
	})
}

// GetDataScopes 读取主体直接配置的数据范围。
func (a *Admin) GetDataScopes(ctx context.Context, app string, subject Subject, rule string) ([]string, error) {
	if !subject.valid() {
		return nil, ErrInvalid
	}
	f := eq(app, "subject", subject.String())
	f.Equal["rule_code"] = rule
	rows, e := many[DataGrant](ctx, a.c.store, f)
	if e != nil {
		return nil, e
	}
	ids := []string{}
	for _, g := range rows {
		ids = append(ids, g.ScopeID)
	}
	return unique(ids), nil
}

// SetFieldRules 全量覆盖主体在某权限下的字段规则，PRINCIPAL 也可配置。
func (a *Admin) SetFieldRules(ctx context.Context, app string, subject Subject, code string, rules FieldAccess) error {
	return a.write(ctx, app, func(t Tx, _ App) error {
		if e := checkSubject(ctx, t, app, subject, false); e != nil {
			return e
		}
		if _, e := one[Permission](ctx, t, eq(app, "permission_code", code)); e != nil {
			return e
		}
		rows := make([]FieldGrant, 0, len(rules))
		for _, field := range sortedKeys(rules) {
			effect := rules[field]
			if effect != Write && effect != Read && effect != Mask && effect != FieldDeny {
				return ErrInvalid
			}
			resource := Resource{AppCode: app, PermissionCode: code, ResourceType: Field, ResourceKey: field}
			if _, e := one[Resource](ctx, t, resourceFilter(resource)); e != nil {
				return e
			}
			rows = append(rows, FieldGrant{AppCode: app, Subject: subject.String(), PermissionCode: code, FieldCode: field, Effect: effect})
		}
		f := eq(app, "subject", subject.String())
		f.Equal["permission_code"] = code
		if e := t.Delete(ctx, &FieldGrant{}, f); e != nil {
			return e
		}
		if len(rows) > 0 {
			return t.Insert(ctx, &rows)
		}
		return nil
	})
}

// GetFieldRules 读取直接配置，包含 DENY。
func (a *Admin) GetFieldRules(ctx context.Context, app string, subject Subject, code string) (FieldAccess, error) {
	if !subject.valid() {
		return nil, ErrInvalid
	}
	f := eq(app, "subject", subject.String())
	f.Equal["permission_code"] = code
	rows, e := many[FieldGrant](ctx, a.c.store, f)
	if e != nil {
		return nil, e
	}
	result := FieldAccess{}
	for _, g := range rows {
		result[g.FieldCode] = g.Effect
	}
	return result, nil
}
func setRuleLinks(ctx context.Context, t Tx, app, code string, rules []string) error {
	if _, e := one[Permission](ctx, t, eq(app, "permission_code", code)); e != nil {
		return e
	}
	rules = unique(rules)
	rows := make([]PermissionDataRule, 0, len(rules))
	for _, rule := range rules {
		if _, e := one[DataRule](ctx, t, eq(app, "rule_code", rule)); e != nil {
			return e
		}
		rows = append(rows, PermissionDataRule{AppCode: app, PermissionCode: code, RuleCode: rule})
	}
	if e := t.Delete(ctx, &PermissionDataRule{}, eq(app, "permission_code", code)); e != nil {
		return e
	}
	if len(rows) > 0 {
		return t.Insert(ctx, &rows)
	}
	return nil
}

// SetPermissionDataRules 全量覆盖权限与规则的关联，不修改主体数据授权。
func (a *Admin) SetPermissionDataRules(ctx context.Context, app, code string, rules []string) error {
	return a.write(ctx, app, func(t Tx, _ App) error { return setRuleLinks(ctx, t, app, code, rules) })
}

// GetPermissionDataRules 读取权限关联的规则 code。
func (a *Admin) GetPermissionDataRules(ctx context.Context, app, code string) ([]string, error) {
	rows, e := many[PermissionDataRule](ctx, a.c.store, eq(app, "permission_code", code))
	if e != nil {
		return nil, e
	}
	codes := []string{}
	for _, v := range rows {
		codes = append(codes, v.RuleCode)
	}
	return unique(codes), nil
}
func setMenuLinks(ctx context.Context, t Tx, app, code string, permissions []string) error {
	if _, e := one[Menu](ctx, t, eq(app, "menu_code", code)); e != nil {
		return e
	}
	permissions = unique(permissions)
	rows := make([]MenuPermission, 0, len(permissions))
	for _, p := range permissions {
		if _, e := one[Permission](ctx, t, eq(app, "permission_code", p)); e != nil {
			return e
		}
		rows = append(rows, MenuPermission{AppCode: app, MenuCode: code, PermissionCode: p})
	}
	if e := t.Delete(ctx, &MenuPermission{}, eq(app, "menu_code", code)); e != nil {
		return e
	}
	if len(rows) > 0 {
		return t.Insert(ctx, &rows)
	}
	return nil
}

// SetMenuPermissions 全量覆盖权限驱动模式下的菜单关联。
func (a *Admin) SetMenuPermissions(ctx context.Context, app, code string, permissions []string) error {
	return a.write(ctx, app, func(t Tx, x App) error {
		if x.Config.Mode != PermissionDriven {
			return ErrMode
		}
		return setMenuLinks(ctx, t, app, code, permissions)
	})
}

// GetMenuPermissions 读取菜单关联的权限 code。
func (a *Admin) GetMenuPermissions(ctx context.Context, app, code string) ([]string, error) {
	rows, e := many[MenuPermission](ctx, a.c.store, eq(app, "menu_code", code))
	if e != nil {
		return nil, e
	}
	codes := []string{}
	for _, v := range rows {
		codes = append(codes, v.PermissionCode)
	}
	return unique(codes), nil
}
