package perm

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
)

type Runtime struct{ c *Client }
type evaluation struct {
	s          *snapshot
	subjects   []Subject
	perSubject map[string]subjectPerms
	allowed    bitmap
}

func (v *evaluation) has(code string) bool {
	p, ok := v.s.permissions[code]
	return ok && v.allowed.has(p.PermUID)
}

func withSnapshot[T any](ctx context.Context, c *Client, app string, read func(*snapshot) (T, error)) (T, error) {
	var zero T
	s, e := c.snapshot(ctx, app)
	if e != nil {
		return zero, e
	}
	result, e := read(s)
	if e != errRevisionChanged {
		return result, e
	}
	// 回源发现版本变化时，直接从数据库刷新快照，避免重复使用 Pin 或延迟发布的版本。
	s, e = c.loadSnapshot(ctx, app)
	if e != nil {
		return zero, e
	}
	result, e = read(s)
	if e == errRevisionChanged {
		return zero, e
	}
	return result, e
}

func (r *Runtime) expandSubjects(ctx context.Context, s *snapshot, subjects []Subject) ([]Subject, error) {
	if s.app.Status != Enabled {
		return nil, nil
	}
	set := map[string]Subject{}
	for _, sub := range subjects {
		if !sub.valid() {
			return nil, fmt.Errorf("%w: subject", ErrInvalid)
		}
		set[sub.String()] = sub
		if sub.kind == "USER" {
			roles, e := r.userRoles(ctx, s, sub.key)
			if e != nil {
				return nil, e
			}
			for _, code := range roles {
				if s.roles[code] {
					role := Role(code)
					set[role.String()] = role
				}
			}
		}
	}
	expanded := make([]Subject, 0, len(set))
	for _, key := range sortedKeys(set) {
		sub := set[key]
		if sub.kind != "ROLE" || s.roles[sub.key] {
			expanded = append(expanded, sub)
		}
	}
	return expanded, nil
}

func (r *Runtime) evaluateSnapshot(ctx context.Context, s *snapshot, subjects []Subject) (*evaluation, error) {
	expanded, e := r.expandSubjects(ctx, s, subjects)
	if e != nil {
		return nil, e
	}
	v := &evaluation{s: s, subjects: expanded, perSubject: map[string]subjectPerms{}}
	denied := map[uint64]bool{}
	for _, sub := range expanded {
		if s.contributors[sub.kind] == Principal {
			continue
		}
		p, e := r.subjectPerms(ctx, s, sub)
		if e != nil {
			return nil, e
		}
		v.perSubject[sub.String()] = p
		if len(p.allow) > len(v.allowed) {
			v.allowed = append(v.allowed, make([]byte, len(p.allow)-len(v.allowed))...)
		}
		for i, b := range p.allow {
			v.allowed[i] |= b
		}
		for _, id := range p.deny {
			denied[id] = true
		}
	}
	for uid := range denied {
		if uid/8 < uint64(len(v.allowed)) {
			v.allowed[uid/8] &^= 1 << (uid % 8)
		}
	}
	return v, nil
}

func (r *Runtime) evaluate(ctx context.Context, app string, subjects []Subject) (*evaluation, error) {
	return withSnapshot(ctx, r.c, app, func(s *snapshot) (*evaluation, error) {
		return r.evaluateSnapshot(ctx, s, subjects)
	})
}

func withEvaluation[T any](ctx context.Context, r *Runtime, app string, subjects []Subject, read func(*evaluation) (T, error)) (T, error) {
	return withSnapshot(ctx, r.c, app, func(s *snapshot) (T, error) {
		v, e := r.evaluateSnapshot(ctx, s, subjects)
		if e != nil {
			var zero T
			return zero, e
		}
		return read(v)
	})
}

func (r *Runtime) cached(ctx context.Context, s *snapshot, kind, key string, load func() ([]byte, error)) ([]byte, error) {
	if r.c.cache == nil {
		return load()
	}
	k := factKey(s.app.AppCode, s.app.Revision, kind, key)
	b, ok, e := r.c.cache.Get(ctx, k)
	if e != nil {
		return nil, e
	}
	if ok {
		return b, nil
	}
	b, e = load()
	if e != nil {
		return nil, e
	}
	if e = r.c.cache.Set(ctx, k, b, r.c.ttl); e != nil {
		return nil, e
	}
	return b, nil
}
func (r *Runtime) userRoles(ctx context.Context, s *snapshot, user string) ([]string, error) {
	b, e := r.cached(ctx, s, "roles", user, func() ([]byte, error) {
		rows, e := snapshotRows[UserRole](ctx, r.c.store, s, eq(s.app.AppCode, "user_id", user))
		if e != nil {
			return nil, e
		}
		codes := make([]string, 0, len(rows))
		for _, v := range rows {
			codes = append(codes, v.RoleCode)
		}
		return json.Marshal(codes)
	})
	if e != nil {
		return nil, e
	}
	var codes []string
	e = json.Unmarshal(b, &codes)
	return codes, e
}
func (r *Runtime) subjectPerms(ctx context.Context, s *snapshot, sub Subject) (subjectPerms, error) {
	b, e := r.cached(ctx, s, "permissions", sub.String(), func() ([]byte, error) {
		rows, e := snapshotRows[Grant](ctx, r.c.store, s, eq(s.app.AppCode, "subject", sub.String()))
		if e != nil {
			return nil, e
		}
		p := subjectPerms{}
		for _, g := range rows {
			d, ok := s.permissions[g.PermissionCode]
			if !ok {
				continue
			}
			if g.Effect == Allow {
				p.allow.set(d.PermUID)
			} else if g.Effect == Deny {
				p.deny = append(p.deny, d.PermUID)
			}
		}
		sort.Slice(p.deny, func(i, j int) bool { return p.deny[i] < p.deny[j] })
		return encodePerms(p), nil
	})
	if e != nil {
		return subjectPerms{}, e
	}
	p, e := decodePerms(b, s.app.PermUIDSeq)
	if e != nil {
		return p, e
	}
	for i := range p.allow {
		if i < len(s.active) {
			p.allow[i] &= s.active[i]
		} else {
			p.allow[i] = 0
		}
	}
	return p, nil
}

// CheckPermission 判断功能权限；显式 DENY 优先于所有主体的 ALLOW。
func (r *Runtime) CheckPermission(ctx context.Context, app, code string, subjects ...Subject) (bool, error) {
	v, e := r.evaluate(ctx, app, subjects)
	if e != nil {
		return false, e
	}
	return v.has(code), nil
}

// GetPermissions 返回有效权限 code，结果稳定排序。
func (r *Runtime) GetPermissions(ctx context.Context, app string, subjects ...Subject) ([]string, error) {
	v, e := r.evaluate(ctx, app, subjects)
	if e != nil {
		return nil, e
	}
	codes := []string{}
	for code := range v.s.permissions {
		if v.has(code) {
			codes = append(codes, code)
		}
	}
	sort.Strings(codes)
	return codes, nil
}

// GetResources 返回有效资源；MENU 统一由 GetMenuTree 下发。
func (r *Runtime) GetResources(ctx context.Context, app string, types []ResourceType, subjects ...Subject) ([]Resource, error) {
	v, e := r.evaluate(ctx, app, subjects)
	if e != nil {
		return nil, e
	}
	result := []Resource{}
	filter := map[ResourceType]bool{}
	for _, t := range types {
		filter[t] = true
	}
	for _, x := range v.s.resources {
		if x.ResourceType != MenuResource && v.has(x.PermissionCode) && (len(filter) == 0 || filter[x.ResourceType]) {
			x.MetaInfo = append(json.RawMessage(nil), x.MetaInfo...)
			result = append(result, x)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		a, b := result[i], result[j]
		if a.PermissionCode != b.PermissionCode {
			return a.PermissionCode < b.PermissionCode
		}
		if a.ResourceType != b.ResourceType {
			return a.ResourceType < b.ResourceType
		}
		return a.ResourceKey < b.ResourceKey
	})
	return result, nil
}

// CheckAPI 唯一匹配最具体路由，再对该路由的权限执行 ANY 判定。
func (r *Runtime) CheckAPI(ctx context.Context, app, method, path string, subjects ...Subject) (bool, error) {
	v, e := r.evaluate(ctx, app, subjects)
	if e != nil {
		return false, e
	}
	if v.s.app.Status != Enabled {
		return false, nil
	}
	codes, e := v.s.routes.match(method, path)
	if e != nil {
		return false, e
	}
	for _, p := range codes {
		if v.has(p) {
			return true, nil
		}
	}
	return false, nil
}
func (v *evaluation) contributors(code string) []string {
	keys := []string{}
	p := v.s.permissions[code]
	for _, sub := range v.subjects {
		if v.s.contributors[sub.kind] == Principal || v.perSubject[sub.String()].allow.has(p.PermUID) {
			keys = append(keys, sub.String())
		}
	}
	return keys
}
func (r *Runtime) scope(ctx context.Context, s *snapshot, rule DataRule, keys []string) (DataScope, error) {
	d := DataScope{Rule: rule, IDs: []string{}}
	if len(keys) == 0 {
		return d, nil
	}
	f := in(s.app.AppCode, "subject", keys)
	f.Equal["rule_code"] = rule.RuleCode
	rows, e := snapshotRows[DataGrant](ctx, r.c.store, s, f)
	if e != nil {
		return d, e
	}
	ids := map[string]bool{}
	for _, g := range rows {
		if g.ScopeID == "*" {
			d.All = true
		} else {
			ids[g.ScopeID] = true
		}
	}
	if !d.All {
		d.IDs = sortedKeys(ids)
	}
	return d, nil
}

// GetGlobalDataScope 仅接受未绑定任何功能权限的启用规则。
func (r *Runtime) GetGlobalDataScope(ctx context.Context, app, rule string, subjects ...Subject) (DataScope, error) {
	return withSnapshot(ctx, r.c, app, func(s *snapshot) (DataScope, error) {
		if s.app.Status != Enabled {
			return DataScope{}, nil
		}
		expanded, e := r.expandSubjects(ctx, s, subjects)
		if e != nil {
			return DataScope{}, e
		}
		d, ok := s.rules[rule]
		if !ok {
			return DataScope{}, ErrNotFound
		}
		if s.bound[rule] {
			return DataScope{}, ErrRuleBound
		}
		keys := make([]string, 0, len(expanded))
		for _, sub := range expanded {
			keys = append(keys, sub.String())
		}
		return r.scope(ctx, s, d, keys)
	})
}
func contains(d DataScope, id string) (bool, error) {
	if d.Rule.ExpressionType == "" {
		return false, nil
	}
	if d.Rule.ExpressionType != In {
		return false, ErrCustomRule
	}
	if id == "" || id == "*" {
		return false, fmt.Errorf("%w: concrete scope ID required", ErrInvalid)
	}
	if d.All {
		return true, nil
	}
	i := sort.SearchStrings(d.IDs, id)
	return i < len(d.IDs) && d.IDs[i] == id, nil
}

// CheckGlobalDataScope 校验全局 IN 规则中的具体 ID。
func (r *Runtime) CheckGlobalDataScope(ctx context.Context, app, rule, id string, subjects ...Subject) (bool, error) {
	d, e := r.GetGlobalDataScope(ctx, app, rule, subjects...)
	if e != nil {
		return false, e
	}
	return contains(d, id)
}
func (r *Runtime) permissionScopes(ctx context.Context, v *evaluation, code string) ([]DataScope, error) {
	result := []DataScope{}
	if !v.has(code) {
		return result, nil
	}
	keys := v.contributors(code)
	for _, rule := range v.s.links[code] {
		d, ok := v.s.rules[rule]
		if !ok {
			continue
		}
		scope, e := r.scope(ctx, v.s, d, keys)
		if e != nil {
			return nil, e
		}
		result = append(result, scope)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Rule.RuleCode < result[j].Rule.RuleCode })
	return result, nil
}

// GetPermissionDataScopes 按合格主体过滤后返回权限绑定的全部启用规则。
func (r *Runtime) GetPermissionDataScopes(ctx context.Context, app, code string, subjects ...Subject) ([]DataScope, error) {
	return withEvaluation(ctx, r, app, subjects, func(v *evaluation) ([]DataScope, error) {
		return r.permissionScopes(ctx, v, code)
	})
}

// CheckPermissionDataScope 校验某权限关联的指定 IN 规则。
func (r *Runtime) CheckPermissionDataScope(ctx context.Context, app, code, rule, id string, subjects ...Subject) (bool, error) {
	ds, e := r.GetPermissionDataScopes(ctx, app, code, subjects...)
	if e != nil {
		return false, e
	}
	for _, d := range ds {
		if d.Rule.RuleCode == rule {
			return contains(d, id)
		}
	}
	return false, nil
}
func mergeScopes(ds []DataScope) []DataScope {
	m := map[string]DataScope{}
	for _, d := range ds {
		old, ok := m[d.Rule.RuleCode]
		if !ok {
			m[d.Rule.RuleCode] = d
			continue
		}
		old.All = old.All || d.All
		if old.All {
			old.IDs = []string{}
		} else {
			ids := map[string]bool{}
			for _, id := range append(old.IDs, d.IDs...) {
				ids[id] = true
			}
			old.IDs = sortedKeys(ids)
		}
		m[d.Rule.RuleCode] = old
	}
	result := []DataScope{}
	for _, k := range sortedKeys(m) {
		result = append(result, m[k])
	}
	return result
}

// GetAPIDataScopes 合并命中路由上实际拥有的权限所贡献的数据范围。
func (r *Runtime) GetAPIDataScopes(ctx context.Context, app, method, path string, subjects ...Subject) ([]DataScope, error) {
	return withEvaluation(ctx, r, app, subjects, func(v *evaluation) ([]DataScope, error) {
		if v.s.app.Status != Enabled {
			return []DataScope{}, nil
		}
		codes, e := v.s.routes.match(method, path)
		if e != nil {
			return nil, e
		}
		ds := []DataScope{}
		for _, code := range codes {
			d, e := r.permissionScopes(ctx, v, code)
			if e != nil {
				return nil, e
			}
			ds = append(ds, d...)
		}
		return mergeScopes(ds), nil
	})
}

// CheckAPIDataScope 对命中路由的有效权限执行指定规则的 ANY 判定。
func (r *Runtime) CheckAPIDataScope(ctx context.Context, app, method, path, rule, id string, subjects ...Subject) (bool, error) {
	ds, e := r.GetAPIDataScopes(ctx, app, method, path, subjects...)
	if e != nil {
		return false, e
	}
	for _, d := range ds {
		if d.Rule.RuleCode == rule {
			return contains(d, id)
		}
	}
	return false, nil
}
func (r *Runtime) singleIn(ctx context.Context, v *evaluation, codes []string, id string) (bool, error) {
	// 先校验所有实际持有权限的契约，避免 ANY 短路掩盖错误配置。
	rules := map[string]DataRule{}
	for _, code := range codes {
		if !v.has(code) {
			continue
		}
		count := 0
		for _, key := range v.s.links[code] {
			if d, ok := v.s.rules[key]; ok && d.ExpressionType == In {
				count++
				rules[code] = d
			}
		}
		if count != 1 {
			return false, fmt.Errorf("%w: %s", ErrNotSingleInRule, code)
		}
	}
	for code, rule := range rules {
		d, e := r.scope(ctx, v.s, rule, v.contributors(code))
		if e != nil {
			return false, e
		}
		ok, e := contains(d, id)
		if e != nil || ok {
			return ok, e
		}
	}
	return false, nil
}

// CheckPermissionSingleInData 要求实际持有的目标权限恰有一条启用 IN 规则。
func (r *Runtime) CheckPermissionSingleInData(ctx context.Context, app, code, id string, subjects ...Subject) (bool, error) {
	return withEvaluation(ctx, r, app, subjects, func(v *evaluation) (bool, error) {
		return r.singleIn(ctx, v, []string{code}, id)
	})
}

// CheckAPISingleInData 校验命中权限的 SingleIn 契约，再执行 ANY。
func (r *Runtime) CheckAPISingleInData(ctx context.Context, app, method, path, id string, subjects ...Subject) (bool, error) {
	return withEvaluation(ctx, r, app, subjects, func(v *evaluation) (bool, error) {
		if v.s.app.Status != Enabled {
			return false, nil
		}
		codes, e := v.s.routes.match(method, path)
		if e != nil {
			return false, e
		}
		return r.singleIn(ctx, v, codes, id)
	})
}

// GetFieldAccess 合并字段策略：DENY 优先，其余 WRITE > READ > MASK。
func (r *Runtime) GetFieldAccess(ctx context.Context, app, code string, subjects ...Subject) (FieldAccess, error) {
	return withEvaluation(ctx, r, app, subjects, func(v *evaluation) (FieldAccess, error) {
		return r.fieldAccess(ctx, v, code)
	})
}

func (r *Runtime) fieldAccess(ctx context.Context, v *evaluation, code string) (FieldAccess, error) {
	result := FieldAccess{}
	if !v.has(code) {
		return result, nil
	}
	f := in(v.s.app.AppCode, "subject", v.contributors(code))
	f.Equal["permission_code"] = code
	rows, e := snapshotRows[FieldGrant](ctx, r.c.store, v.s, f)
	if e != nil {
		return nil, e
	}
	fields := map[string]bool{}
	for _, x := range v.s.resources {
		if x.PermissionCode == code && x.ResourceType == Field {
			fields[x.ResourceKey] = true
		}
	}
	denied := map[string]bool{}
	rank := map[FieldEffect]int{Mask: 1, Read: 2, Write: 3}
	for _, g := range rows {
		if !fields[g.FieldCode] {
			continue
		}
		if g.Effect == FieldDeny {
			denied[g.FieldCode] = true
		} else if rank[g.Effect] > rank[result[g.FieldCode]] {
			result[g.FieldCode] = g.Effect
		}
	}
	for k := range denied {
		delete(result, k)
	}
	return result, nil
}
