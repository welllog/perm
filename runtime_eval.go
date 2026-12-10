package perm

import (
	"context"
	"fmt"

	"github.com/welllog/perm/internal/bitmap"

	"github.com/welllog/golib/setz"
	"github.com/welllog/golib/slicez"
)

type resolvedSubject struct {
	sub Subject
	key string
}

type evaluation struct {
	rev        uint64
	core       *coreRuntimeMeta
	subjects   []resolvedSubject
	perSubject map[string]bitmap.SubjectPerms
	allowed    bitmap.Bitmap
	super      bool
}

func (e *evaluation) appEnabled() bool {
	return e != nil && e.core != nil && e.core.app.status == Enabled
}

func (e *evaluation) has(permCode string) bool {
	if !e.appEnabled() || e.core.perms == nil {
		return false
	}
	entry, ok := e.core.perms.byCode[permCode]
	if !ok {
		return false
	}
	if e.super {
		return entry.status == Enabled
	}
	return e.allowed.Has(entry.uid)
}

func (e *evaluation) grantedPermissionCodes() []string {
	if !e.appEnabled() || e.core.perms == nil {
		return []string{}
	}
	codes := make([]string, 0, len(e.core.perms.orderedEnabled))
	for _, item := range e.core.perms.orderedEnabled {
		if e.super || e.allowed.Has(item.uid) {
			codes = append(codes, item.code)
		}
	}
	return codes
}

func (e *evaluation) contributors(permCode string) []string {
	if !e.has(permCode) {
		return nil
	}
	entry := e.core.perms.byCode[permCode]
	subjectTypes := e.core.subjectTypes
	keys := make([]string, 0, len(e.subjects))
	for _, rs := range e.subjects {
		if subjectTypes[rs.sub.Type()] == Principal || e.perSubject[rs.key].Allow.Has(entry.uid) {
			keys = append(keys, rs.key)
		}
	}
	return keys
}

func validateSubjects(subjects []Subject) error {
	for i, sub := range subjects {
		if !sub.Valid() {
			return fmt.Errorf("%w: subject at index %d", ErrInvalid, i)
		}
	}
	return nil
}

func prefetchedRoleState(prefetched prefetchedCache, key string) (roleState, bool) {
	if len(prefetched) == 0 {
		return roleStateInactive, false
	}
	pv, ok := prefetched[key]
	if !ok || !pv.hit || isLeaseToken(pv.raw) {
		return roleStateInactive, false
	}
	return decodeRoleState(pv.raw)
}

func collectExpandInputs(
	subjects []Subject,
	rolePrefix string,
	prefetched prefetchedCache,
) (userIDs []string, directRoles []string, super bool) {
	for _, sub := range subjects {
		switch sub.Type() {
		case "ROLE":
			code := sub.Key()
			if state, ok := prefetchedRoleState(prefetched, rolePrefix+code); ok && state == roleStateSuper {
				return nil, nil, true
			}
			directRoles = append(directRoles, code)
		case "USER":
			userIDs = append(userIDs, sub.Key())
		}
	}
	userIDs = slicez.UniqueInPlace(userIDs)
	return userIDs, directRoles, false
}

func collectCandidateRoles(directRoles []string, rolesByUser map[string][]string) []string {
	total := len(directRoles)
	for _, codes := range rolesByUser {
		total += len(codes)
	}
	if total == 0 {
		return nil
	}
	candidate := make([]string, 0, total)
	candidate = append(candidate, directRoles...)
	for _, codes := range rolesByUser {
		candidate = append(candidate, codes...)
	}
	return slicez.UniqueInPlace(candidate)
}

func resolveExpandedSubjects(
	subjects []Subject,
	rolesByUser map[string][]string,
	roleStates map[string]roleState,
) ([]resolvedSubject, bool) {
	for _, state := range roleStates {
		if state == roleStateSuper {
			return nil, true
		}
	}

	seen := make(setz.Set[Subject], len(subjects)+len(rolesByUser)*2)
	expanded := make([]resolvedSubject, 0, len(subjects)+len(rolesByUser)*2)
	add := func(sub Subject) {
		if seen.Add(sub) {
			expanded = append(expanded, resolvedSubject{sub: sub, key: sub.String()})
		}
	}

	for _, sub := range subjects {
		if sub.Type() == "ROLE" && roleStates[sub.Key()] != roleStateEnabled {
			continue
		}
		add(sub)
		if sub.Type() == "USER" {
			for _, code := range rolesByUser[sub.Key()] {
				if roleStates[code] == roleStateEnabled {
					add(Role(code))
				}
			}
		}
	}
	return expanded, false
}

func (r *Runtime) expandSubjects(
	ctx context.Context,
	appCode string,
	core *coreRuntimeMeta,
	subjects []Subject,
	prefetched prefetchedCache,
) ([]resolvedSubject, bool, error) {
	if core.app.status != Enabled {
		return nil, false, nil
	}

	userIDs, directRoles, super := collectExpandInputs(subjects, core.app.rolePrefix, prefetched)
	if super {
		return nil, true, nil
	}

	rolesByUser, err := r.loadUsersRoles(ctx, appCode, core.app.urPrefix, userIDs, prefetched)
	if err != nil {
		return nil, false, err
	}
	candidateRoles := collectCandidateRoles(directRoles, rolesByUser)
	roleStates, err := r.loadRoleStates(ctx, appCode, core.app.rolePrefix, candidateRoles, prefetched)
	if err != nil {
		return nil, false, err
	}
	expanded, super := resolveExpandedSubjects(subjects, rolesByUser, roleStates)
	return expanded, super, nil
}

func (r *Runtime) expandAndBuildEvaluation(
	ctx context.Context,
	appCode string,
	rev uint64,
	core *coreRuntimeMeta,
	subjects []Subject,
	prefetched prefetchedCache,
) ([]resolvedSubject, bool, *evaluation, error) {
	if core.app.status != Enabled {
		return nil, false, &evaluation{rev: rev, core: core}, nil
	}

	userIDs, directRoles, super := collectExpandInputs(subjects, core.app.rolePrefix, prefetched)
	if super {
		return nil, true, &evaluation{rev: rev, core: core, super: true}, nil
	}

	rolesByUser, err := r.loadUsersRoles(ctx, appCode, core.app.urPrefix, userIDs, prefetched)
	if err != nil {
		return nil, false, nil, err
	}
	candidateRoles := collectCandidateRoles(directRoles, rolesByUser)

	evalPrefetched := prefetched
	if r.client.cache != nil {
		// candidateRoles 已去重，且 role:、gr:{app}:ROLE:、gr:{app}:{非ROLE}: 三类前缀数学互斥，仅多非 ROLE 主体尾部可能重复。
		batchKeys := make([]string, 0, len(candidateRoles)*2+len(subjects))
		roleQualified := core.subjectTypes["ROLE"] != Principal
		grRolePrefix := core.app.grRolePrefix
		if grRolePrefix == "" {
			grRolePrefix = core.app.grPrefix + "ROLE:"
		}
		for _, code := range candidateRoles {
			rk := core.app.rolePrefix + code
			if _, ok := prefetched[rk]; !ok {
				batchKeys = append(batchKeys, rk)
			}
			if roleQualified {
				if state, ok := prefetchedRoleState(prefetched, rk); ok && state == roleStateInactive {
					continue
				}
				batchKeys = append(batchKeys, grRolePrefix+code)
			}
		}
		nonRoleStart := len(batchKeys)
		for _, sub := range subjects {
			if sub.Type() == "ROLE" || core.subjectTypes[sub.Type()] == Principal {
				continue
			}
			batchKeys = append(batchKeys, core.app.grPrefix+sub.String())
		}
		if len(batchKeys)-nonRoleStart > 1 {
			batchKeys = batchKeys[:nonRoleStart+len(slicez.UniqueInPlace(batchKeys[nonRoleStart:]))]
		}

		// 设计取舍（Intentional Trade-off）：将待查询的 role: 与 gr: 合并为单次 MGET，保持常规鉴权热路径仍为 2 次 Redis RTT。
		// 代价：若某禁用角色的 role: 恰好未命中而历史 gr: 仍在缓存，且在本合包 MGET 读到旧 gr: 后至下方 loadRoleStates 回源 DB 前的
		// 亚毫秒窗口内，管理员恰好连续提交“清空该角色授权（DEL gr:）→ 启用该角色”两笔事务，单次并发请求会组合新启用态与旧 gr:。
		// 适用前提：该极端交错不会污染 Redis 缓存（下一请求即读到最新状态），为消除该亚毫秒只读窗口将热路径拆成 3 次 RTT 得不偿失。
		evalPrefetched, err = r.prefetchL2Keys(ctx, batchKeys, prefetched)
		if err != nil {
			return nil, false, nil, err
		}
	}

	roleStates, err := r.loadRoleStates(ctx, appCode, core.app.rolePrefix, candidateRoles, evalPrefetched)
	if err != nil {
		return nil, false, nil, err
	}
	expanded, super := resolveExpandedSubjects(subjects, rolesByUser, roleStates)
	if super {
		return nil, true, &evaluation{rev: rev, core: core, super: true}, nil
	}

	eval, err := r.buildEvaluationWithPrefetch(ctx, appCode, rev, core, expanded, false, evalPrefetched)
	if err != nil {
		return nil, false, nil, err
	}
	return expanded, false, eval, nil
}

func (r *Runtime) buildEvaluation(
	ctx context.Context,
	appCode string,
	rev uint64,
	core *coreRuntimeMeta,
	expanded []resolvedSubject,
	super bool,
) (*evaluation, error) {
	return r.buildEvaluationWithPrefetch(ctx, appCode, rev, core, expanded, super, nil)
}

func (r *Runtime) buildEvaluationWithPrefetch(
	ctx context.Context,
	appCode string,
	rev uint64,
	core *coreRuntimeMeta,
	expanded []resolvedSubject,
	super bool,
	prefetched prefetchedCache,
) (*evaluation, error) {
	if core.app.status != Enabled {
		return &evaluation{rev: rev, core: core}, nil
	}
	if super {
		return &evaluation{rev: rev, core: core, super: true}, nil
	}

	qualified := make([]resolvedSubject, 0, len(expanded))
	for _, rs := range expanded {
		if core.subjectTypes[rs.sub.Type()] != Principal {
			qualified = append(qualified, rs)
		}
	}
	perSubject, err := r.loadSubjectsPerms(ctx, appCode, core.app.grPrefix, qualified, core.perms.active, prefetched)
	if err != nil {
		return nil, err
	}

	eval := &evaluation{
		rev:        rev,
		core:       core,
		subjects:   expanded,
		perSubject: perSubject,
	}
	for _, rs := range qualified {
		eval.allowed.Or(perSubject[rs.key].Allow)
	}
	for _, rs := range qualified {
		if deny := perSubject[rs.key].Deny; len(deny) > 0 {
			eval.allowed.Clear(deny...)
		}
	}
	return eval, nil
}

func buildResourceTypeFilter(types []ResourceType) (setz.Set[ResourceType], error) {
	if len(types) == 0 {
		return nil, nil
	}
	filter := make(setz.Set[ResourceType], len(types))
	for i, typ := range types {
		if typ != API && typ != Button && typ != Field {
			return nil, fmt.Errorf("%w: resource_type at index %d", ErrInvalid, i)
		}
		filter.Add(typ)
	}
	return filter, nil
}

func filterGrantedResources(eval *evaluation, resources []Resource, filter setz.Set[ResourceType]) []Resource {
	result := make([]Resource, 0)
	for _, res := range resources {
		if !eval.has(res.PermissionCode) {
			continue
		}
		if len(filter) > 0 && !filter.Has(res.ResourceType) {
			continue
		}
		res.MetaInfo = append(ResourceMetaJSON(nil), res.MetaInfo...)
		result = append(result, res)
	}
	return result
}
