package perm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"gopkg.in/yaml.v3"
)

// ImportOptions 仅在显式开启时删除本次 YAML 未声明的顶级定义。
type ImportOptions struct{ PrunePermissions, PruneMenus, PruneDataRules, PruneSubjectTypes bool }
type yamlApp struct {
	AppCode string `yaml:"app_code"`
	AppName string `yaml:"app_name"`
	Mode    Mode   `yaml:"mode"`
	Status  Status `yaml:"status"`
}
type yamlResource struct {
	Type        ResourceType   `yaml:"type"`
	Key         string         `yaml:"key"`
	Description string         `yaml:"description"`
	Status      Status         `yaml:"status"`
	Meta        map[string]any `yaml:"meta"`
}
type yamlPermission struct {
	Permission `yaml:",inline"`
	Resources  []yamlResource   `yaml:"resources"`
	DataRules  []string         `yaml:"data_rules"`
	Children   []yamlPermission `yaml:"children"`
}
type yamlMenu struct {
	Menu        `yaml:",inline"`
	Meta        map[string]any `yaml:"meta"`
	Permissions []string       `yaml:"permissions"`
	Children    []yamlMenu     `yaml:"children"`
}
type yamlConfig struct {
	App          yamlApp          `yaml:"app"`
	SubjectTypes []SubjectType    `yaml:"subject_types"`
	DataRules    []DataRule       `yaml:"data_rules"`
	Permissions  []yamlPermission `yaml:"permissions"`
	Menus        []yamlMenu       `yaml:"menus"`
}

// ImportYAML 在一个事务中原地更新定义，保留 UID、角色和未删除定义的授权。
func (a *Admin) ImportYAML(ctx context.Context, reader io.Reader, o ImportOptions) error {
	const maxSize = 16 << 20
	var config yamlConfig
	input := &io.LimitedReader{R: reader, N: maxSize + 1}
	decoder := yaml.NewDecoder(input)
	decoder.KnownFields(true)
	if e := decoder.Decode(&config); e != nil {
		return fmt.Errorf("%w: YAML: %v", ErrInvalid, e)
	}
	var extra any
	e := decoder.Decode(&extra)
	if input.N == 0 {
		return fmt.Errorf("%w: YAML exceeds 16 MiB", ErrInvalid)
	}
	if !errors.Is(e, io.EOF) {
		return fmt.Errorf("%w: exactly one YAML document required", ErrInvalid)
	}
	app := config.App.AppCode
	if !validCode(app) {
		return ErrInvalid
	}
	var rev uint64
	e = a.c.store.Transaction(ctx, func(t Tx) error {
		old, e := t.LockApp(ctx, app)
		create := isNotFound(e)
		if e != nil && !create {
			return e
		}
		v := App{AppCode: app, AppName: config.App.AppName, Status: config.App.Status, Config: AppConfig{Mode: config.App.Mode}}
		if v.Config.Mode == "" {
			v.Config = old.Config
		}
		if e = validateApp(&v); e != nil {
			return e
		}
		if create {
			v.Revision = 1
			rev = v.Revision
			e = t.Insert(ctx, &v)
		} else {
			rev = old.Revision
			e = updateApp(ctx, t, old, v)
		}
		if e != nil {
			return e
		}
		if e = importSubjectTypes(ctx, t, app, config.SubjectTypes, o.PruneSubjectTypes); e != nil {
			return e
		}
		if e = importRules(ctx, t, app, config.DataRules, o.PruneDataRules); e != nil {
			return e
		}
		ps := []yamlPermission{}
		seen := map[string]bool{}
		var flatten func([]yamlPermission, string) error
		flatten = func(nodes []yamlPermission, parent string) error {
			for _, node := range nodes {
				node.AppCode = app
				node.ParentCode = parent
				node.Record = Record{}
				if seen[node.PermissionCode] {
					return fmt.Errorf("%w: duplicate permission %s", ErrInvalid, node.PermissionCode)
				}
				seen[node.PermissionCode] = true
				if e := validatePermission(&node.Permission); e != nil {
					return e
				}
				ps = append(ps, node)
				if e := flatten(node.Children, node.PermissionCode); e != nil {
					return e
				}
			}
			return nil
		}
		if e = flatten(config.Permissions, ""); e != nil {
			return e
		}
		existing, e := many[Permission](ctx, t, where(app))
		if e != nil {
			return e
		}
		oldPermissions := map[string]Permission{}
		for _, p := range existing {
			oldPermissions[p.PermissionCode] = p
		}
		count := uint64(0)
		for _, p := range ps {
			if _, ok := oldPermissions[p.PermissionCode]; !ok {
				count++
			}
		}
		newRows := make([]Permission, 0, count)
		start, e := t.ReserveUIDs(ctx, app, count)
		if e != nil {
			return e
		}
		for _, p := range ps {
			if _, ok := oldPermissions[p.PermissionCode]; ok {
				if e = t.Update(ctx, &Permission{}, eq(app, "permission_code", p.PermissionCode), permissionValues(p.Permission)); e != nil {
					return e
				}
			} else {
				p.PermUID = start
				start++
				newRows = append(newRows, p.Permission)
			}
		}
		if len(newRows) > 0 {
			if e = t.Insert(ctx, &newRows); e != nil {
				return e
			}
		}
		if o.PrunePermissions {
			remove := []string{}
			for code := range oldPermissions {
				if !seen[code] {
					remove = append(remove, code)
				}
			}
			if len(remove) > 0 {
				if e = deletePermissions(ctx, t, app, remove); e != nil {
					return e
				}
			}
		}
		for _, p := range ps {
			if e = importResources(ctx, t, app, p.PermissionCode, v.Config.Mode, p.Resources); e != nil {
				return e
			}
			if e = setRuleLinks(ctx, t, app, p.PermissionCode, p.DataRules); e != nil {
				return e
			}
		}
		if v.Config.Mode != PermissionDriven {
			for _, m := range config.Menus {
				if hasMenuPermissions(m) {
					return ErrMode
				}
			}
		}
		if v.Config.Mode == UnifiedTree && len(config.Menus) > 0 {
			return ErrMode
		}
		if e = importMenus(ctx, t, app, config.Menus, v.Config.Mode, o.PruneMenus); e != nil {
			return e
		}
		allResources, e := many[Resource](ctx, t, where(app))
		if e != nil {
			return e
		}
		if e = validateResources(a.c.style, v.Config.Mode, allResources); e != nil {
			return e
		}
		allPermissions, e := many[Permission](ctx, t, where(app))
		if e != nil {
			return e
		}
		for _, p := range allPermissions {
			if e = validateParent(ctx, t, app, p.PermissionCode, p.ParentCode, false); e != nil {
				return e
			}
		}
		allMenus, e := many[Menu](ctx, t, where(app))
		if e != nil {
			return e
		}
		if v.Config.Mode == UnifiedTree && len(allMenus) > 0 {
			return fmt.Errorf("%w: independent menus remain; use PruneMenus", ErrMode)
		}
		for _, m := range allMenus {
			if e = validateParent(ctx, t, app, m.MenuCode, m.ParentCode, true); e != nil {
				return e
			}
		}
		return nil
	})
	if e != nil {
		return e
	}
	return a.c.publish(ctx, app, rev)
}
func importSubjectTypes(ctx context.Context, t Tx, app string, vs []SubjectType, prune bool) error {
	seen := map[string]bool{}
	for _, v := range vs {
		v.AppCode = app
		if seen[v.SubjectType] || !Sub(v.SubjectType, "x").valid() || len(v.SubjectType) > 32 || (v.Contributor != Qualified && v.Contributor != Principal) {
			return ErrInvalid
		}
		seen[v.SubjectType] = true
		if e := upsertSubjectType(ctx, t, v); e != nil {
			return e
		}
	}
	if prune {
		all, e := many[SubjectType](ctx, t, where(app))
		if e != nil {
			return e
		}
		for _, v := range all {
			if !seen[v.SubjectType] {
				if e = t.Delete(ctx, &SubjectType{}, eq(app, "subject_type", v.SubjectType)); e != nil {
					return e
				}
			}
		}
	}
	return nil
}
func importRules(ctx context.Context, t Tx, app string, vs []DataRule, prune bool) error {
	seen := map[string]bool{}
	for _, v := range vs {
		v.AppCode = app
		v.Record = Record{}
		if seen[v.RuleCode] {
			return ErrInvalid
		}
		seen[v.RuleCode] = true
		if e := validateRule(&v); e != nil {
			return e
		}
		_, e := one[DataRule](ctx, t, eq(app, "rule_code", v.RuleCode))
		if isNotFound(e) {
			e = t.Insert(ctx, &v)
		} else if e == nil {
			e = t.Update(ctx, &DataRule{}, eq(app, "rule_code", v.RuleCode), ruleValues(v))
		}
		if e != nil {
			return e
		}
	}
	if prune {
		all, e := many[DataRule](ctx, t, where(app))
		if e != nil {
			return e
		}
		codes := []string{}
		for _, v := range all {
			if !seen[v.RuleCode] {
				codes = append(codes, v.RuleCode)
			}
		}
		if len(codes) > 0 {
			return deleteRules(ctx, t, app, codes)
		}
	}
	return nil
}
func importResources(ctx context.Context, t Tx, app, permission string, mode Mode, vs []yamlResource) error {
	old, e := many[Resource](ctx, t, eq(app, "permission_code", permission))
	if e != nil {
		return e
	}
	key := func(typ ResourceType, key string) string { return string(typ) + "\x00" + key }
	existing := map[string]Resource{}
	for _, v := range old {
		existing[key(v.ResourceType, v.ResourceKey)] = v
	}
	seen := map[string]bool{}
	for _, x := range vs {
		v := Resource{AppCode: app, PermissionCode: permission, ResourceType: x.Type, ResourceKey: x.Key, Description: x.Description, Status: x.Status}
		if x.Meta != nil {
			b, e := json.Marshal(x.Meta)
			if e != nil {
				return e
			}
			v.MetaInfo = b
		}
		if e = validateResource(&v, mode); e != nil {
			return e
		}
		k := key(v.ResourceType, v.ResourceKey)
		if seen[k] {
			return fmt.Errorf("%w: duplicate resource", ErrInvalid)
		}
		seen[k] = true
		if _, ok := existing[k]; ok {
			e = t.Update(ctx, &Resource{}, resourceFilter(v), map[string]any{"description": v.Description, "meta_info": jsonText(v.MetaInfo), "status": v.Status})
		} else {
			e = t.Insert(ctx, &v)
		}
		if e != nil {
			return e
		}
	}
	for k, v := range existing {
		if seen[k] {
			continue
		}
		if e = t.Delete(ctx, &Resource{}, resourceFilter(v)); e != nil {
			return e
		}
		if v.ResourceType == Field {
			f := eq(app, "permission_code", permission)
			f.Equal["field_code"] = v.ResourceKey
			if e = t.Delete(ctx, &FieldGrant{}, f); e != nil {
				return e
			}
		}
	}
	return nil
}
func hasMenuPermissions(m yamlMenu) bool {
	if len(m.Permissions) > 0 {
		return true
	}
	for _, child := range m.Children {
		if hasMenuPermissions(child) {
			return true
		}
	}
	return false
}
func importMenus(ctx context.Context, t Tx, app string, vs []yamlMenu, mode Mode, prune bool) error {
	seen := map[string]bool{}
	flat := []yamlMenu{}
	var walk func([]yamlMenu, string) error
	walk = func(nodes []yamlMenu, parent string) error {
		for _, m := range nodes {
			if m.Meta != nil {
				b, e := json.Marshal(m.Meta)
				if e != nil {
					return e
				}
				m.Menu.Meta = b
			}
			m.AppCode = app
			m.ParentCode = parent
			m.Record = Record{}
			if seen[m.MenuCode] {
				return ErrInvalid
			}
			seen[m.MenuCode] = true
			if e := validateMenu(&m.Menu); e != nil {
				return e
			}
			flat = append(flat, m)
			if e := walk(m.Children, m.MenuCode); e != nil {
				return e
			}
		}
		return nil
	}
	if e := walk(vs, ""); e != nil {
		return e
	}
	for _, m := range flat {
		_, e := one[Menu](ctx, t, eq(app, "menu_code", m.MenuCode))
		if isNotFound(e) {
			e = t.Insert(ctx, &m.Menu)
		} else if e == nil {
			e = t.Update(ctx, &Menu{}, eq(app, "menu_code", m.MenuCode), menuValues(m.Menu))
		}
		if e != nil {
			return e
		}
		if mode == PermissionDriven {
			if e = setMenuLinks(ctx, t, app, m.MenuCode, m.Permissions); e != nil {
				return e
			}
		}
	}
	if prune {
		all, e := many[Menu](ctx, t, where(app))
		if e != nil {
			return e
		}
		codes := []string{}
		for _, m := range all {
			if !seen[m.MenuCode] {
				codes = append(codes, m.MenuCode)
			}
		}
		if len(codes) > 0 {
			return deleteMenus(ctx, t, app, codes)
		}
	}
	return nil
}
