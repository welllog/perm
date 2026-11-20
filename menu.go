package perm

import (
	"context"
	"encoding/json"
)

func cloneMenuMeta(m MenuMeta) MenuMeta {
	m.Meta = append(json.RawMessage(nil), m.Meta...)
	if m.IsVisible != nil {
		b := *m.IsVisible
		m.IsVisible = &b
	}
	return m
}
func buildMenuTree(menus map[string]Menu, selected map[string]bool) []*MenuNode {
	state := map[string]uint8{}
	var visible func(string) bool
	visible = func(code string) bool {
		if state[code] != 0 {
			return state[code] == 2
		}
		state[code] = 1
		m, ok := menus[code]
		if !ok || m.Status != Enabled || !selected[code] {
			return false
		}
		if m.ParentCode != "" && !visible(m.ParentCode) {
			return false
		}
		state[code] = 2
		return true
	}
	nodes := map[string]*MenuNode{}
	for code, m := range menus {
		if visible(code) {
			nodes[code] = &MenuNode{MenuCode: code, MenuMeta: cloneMenuMeta(m.MenuMeta)}
		}
	}
	roots := []*MenuNode{}
	for code, n := range nodes {
		if p := nodes[menus[code].ParentCode]; p != nil {
			p.Children = append(p.Children, n)
		} else {
			roots = append(roots, n)
		}
	}
	sortMenus(roots)
	return roots
}

// GetMenuTree 按应用模式计算菜单，IsVisible 作为前端元数据保留。
func (r *Runtime) GetMenuTree(ctx context.Context, app string, subjects ...Subject) ([]*MenuNode, error) {
	return withSnapshot(ctx, r.c, app, func(s *snapshot) ([]*MenuNode, error) {
		if s.app.Status != Enabled {
			return []*MenuNode{}, nil
		}
		if s.app.Config.Mode == DualTrack {
			return r.dualTrackMenus(ctx, s, subjects)
		}
		v, e := r.evaluateSnapshot(ctx, s, subjects)
		if e != nil {
			return nil, e
		}
		return permissionMenus(v)
	})
}

func (r *Runtime) dualTrackMenus(ctx context.Context, s *snapshot, subjects []Subject) ([]*MenuNode, error) {
	expanded, e := r.expandSubjects(ctx, s, subjects)
	if e != nil {
		return nil, e
	}
	keys := make([]string, 0, len(expanded))
	for _, sub := range expanded {
		if s.contributors[sub.kind] != Principal {
			keys = append(keys, sub.String())
		}
	}
	if len(keys) == 0 {
		return []*MenuNode{}, nil
	}
	rows, e := snapshotRows[MenuGrant](ctx, r.c.store, s, in(s.app.AppCode, "subject", keys))
	if e != nil {
		return nil, e
	}
	selected, denied := map[string]bool{}, map[string]bool{}
	for _, g := range rows {
		if g.Effect == Allow {
			selected[g.MenuCode] = true
		} else if g.Effect == Deny {
			denied[g.MenuCode] = true
		}
	}
	for code := range denied {
		delete(selected, code)
	}
	return buildMenuTree(s.menus, selected), nil
}

func permissionMenus(v *evaluation) ([]*MenuNode, error) {
	selected := map[string]bool{}
	menus := v.s.menus
	switch v.s.app.Config.Mode {
	case PermissionDriven:
		for _, l := range v.s.menuLinks {
			if v.has(l.PermissionCode) {
				selectMenuPath(menus, selected, l.MenuCode)
			}
		}
	case UnifiedTree:
		menus = map[string]Menu{}
		resourceByPermission := map[string]Resource{}
		for code, x := range v.s.menuResources {
			if x.Status == Enabled {
				resourceByPermission[code] = x
			}
		}
		for code, x := range resourceByPermission {
			if !v.has(code) {
				continue
			}
			p := v.s.permissions[code]
			parent := p.ParentCode
			menuParent := ""
			valid := true
			seen := map[string]bool{code: true}
			for parent != "" {
				if seen[parent] || !v.has(parent) {
					valid = false
					break
				}
				seen[parent] = true
				ancestor, ok := v.s.permissions[parent]
				if !ok {
					valid = false
					break
				}
				if resource, ok := v.s.menuResources[parent]; ok && resource.Status != Enabled {
					valid = false
					break
				}
				if resource, ok := resourceByPermission[parent]; ok && menuParent == "" {
					menuParent = resource.ResourceKey
				}
				parent = ancestor.ParentCode
			}
			if !valid {
				continue
			}
			var m MenuMeta
			if e := json.Unmarshal(x.MetaInfo, &m); e != nil {
				return nil, e
			}
			if m.MenuName == "" {
				m.MenuName = p.PermissionName
			}
			m.SortOrder = p.SortOrder
			menus[x.ResourceKey] = Menu{AppCode: v.s.app.AppCode, ParentCode: menuParent, MenuCode: x.ResourceKey, MenuMeta: m, Status: Enabled}
			selected[x.ResourceKey] = true
		}
	default:
		return nil, ErrMode
	}
	return buildMenuTree(menus, selected), nil
}

func selectMenuPath(menus map[string]Menu, selected map[string]bool, code string) {
	var path []string
	seen := map[string]bool{}
	for code != "" && !selected[code] {
		m, ok := menus[code]
		if !ok || m.Status != Enabled || seen[code] {
			return
		}
		path = append(path, code)
		seen[code] = true
		code = m.ParentCode
	}
	for _, code := range path {
		selected[code] = true
	}
}
