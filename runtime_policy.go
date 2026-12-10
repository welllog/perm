package perm

import (
	"context"
	"fmt"
	"slices"

	"github.com/welllog/golib/mapz"
	"github.com/welllog/golib/setz"
	"github.com/welllog/golib/slicez"
)

func resolvedSubjectKeys(expanded []resolvedSubject) []string {
	keys := make([]string, len(expanded))
	for i, sub := range expanded {
		keys[i] = sub.key
	}
	return keys
}

func prepareScopeBatch(scopeIDs []string) ([]string, map[string]bool, error) {
	for _, scopeID := range scopeIDs {
		if err := validateScopeID(scopeID); err != nil {
			return nil, nil, err
		}
	}
	uniqueScopeIDs := slicez.Unique(make([]string, 0, len(scopeIDs)), scopeIDs)
	result := make(map[string]bool, len(uniqueScopeIDs))
	for _, id := range uniqueScopeIDs {
		result[id] = false
	}
	return uniqueScopeIDs, result, nil
}

func markAllScopesTrue(result map[string]bool) {
	for id := range result {
		result[id] = true
	}
}

func applyScopeBatchRows(result map[string]bool, rows []dataGrant) {
	for _, row := range rows {
		if row.ScopeID == allDataScopeSentinel {
			markAllScopesTrue(result)
			return
		}
		if _, ok := result[row.ScopeID]; ok {
			result[row.ScopeID] = true
		}
	}
}

func (s *Session) fieldAccess(ctx context.Context, eval *evaluation, permCodes []string) (FieldAccess, error) {
	fieldsByPerm, err := s.runtime.getFieldsMeta(ctx, s.appCode, eval.rev)
	if err != nil {
		return nil, err
	}
	merged := make(FieldAccess)
	permSubs := make(map[string]setz.Set[string], len(permCodes))
	allSubjects := make(setz.Set[string])
	var activePerms []string

	for _, permCode := range permCodes {
		if !eval.has(permCode) {
			continue
		}
		definedFields := fieldsByPerm[permCode]
		if len(definedFields) == 0 {
			continue
		}
		if eval.super {
			for field := range definedFields {
				merged[field] = Write
			}
			continue
		}
		if _, seen := permSubs[permCode]; seen {
			continue
		}
		contributors := eval.contributors(permCode)
		if len(contributors) == 0 {
			continue
		}
		permSubs[permCode] = setz.FromSlice(contributors)
		allSubjects.AddAll(contributors...)
		activePerms = append(activePerms, permCode)
	}
	if len(activePerms) == 0 {
		return merged, nil
	}

	grants, err := s.runtime.client.store.ListSubjectsFieldGrants(ctx, s.appCode, mapz.Keys(allSubjects), activePerms)
	if err != nil {
		return nil, err
	}
	if len(grants) == 0 {
		return merged, nil
	}

	perPermAccess := make(map[string]FieldAccess, len(activePerms))
	perPermDenied := make(map[string]setz.Set[string])
	for _, grant := range grants {
		if !permSubs[grant.PermissionCode].Has(grant.Subject) || !fieldsByPerm[grant.PermissionCode].Has(grant.FieldCode) {
			continue
		}
		if grant.Effect == FieldDeny {
			denied := perPermDenied[grant.PermissionCode]
			if denied == nil {
				denied = make(setz.Set[string])
				perPermDenied[grant.PermissionCode] = denied
			}
			denied.Add(grant.FieldCode)
			continue
		}
		access := perPermAccess[grant.PermissionCode]
		if access == nil {
			access = make(FieldAccess)
			perPermAccess[grant.PermissionCode] = access
		}
		if fieldEffectRank(grant.Effect) > fieldEffectRank(access[grant.FieldCode]) {
			access[grant.FieldCode] = grant.Effect
		}
	}

	for _, permCode := range activePerms {
		denied := perPermDenied[permCode]
		for field, effect := range perPermAccess[permCode] {
			if !denied.Has(field) && fieldEffectRank(effect) > fieldEffectRank(merged[field]) {
				merged[field] = effect
			}
		}
	}
	return merged, nil
}

func fieldEffectRank(effect FieldEffect) int {
	switch effect {
	case Mask:
		return 1
	case Read:
		return 2
	case Write:
		return 3
	default:
		return 0
	}
}

func matchRuleContributors(
	eval *evaluation,
	rulesMeta *dataRuleRuntimeMeta,
	permCodes []string,
	ruleCode string,
) (DataRule, bool, []string) {
	rule, ok := rulesMeta.rules[ruleCode]
	if !ok {
		return DataRule{}, false, nil
	}

	matched := false
	allowedSubs := make(setz.Set[string])
	for _, permCode := range permCodes {
		if !eval.has(permCode) || !slices.Contains(rulesMeta.linksByPerm[permCode], ruleCode) {
			continue
		}
		matched = true
		if !eval.super {
			allowedSubs.AddAll(eval.contributors(permCode)...)
		}
	}
	if !matched || len(allowedSubs) == 0 {
		return rule, matched, nil
	}
	return rule, true, mapz.Keys(allowedSubs)
}

func (s *Session) checkDataScope(
	ctx context.Context,
	eval *evaluation,
	permCodes []string,
	ruleCode, scopeID string,
) (bool, error) {
	rulesMeta, err := s.runtime.getDataRulesMeta(ctx, s.appCode, eval.rev)
	if err != nil {
		return false, err
	}
	rule, matched, subjectKeys := matchRuleContributors(eval, rulesMeta, permCodes, ruleCode)
	if !matched {
		return false, nil
	}
	if rule.ExpressionType != In {
		return false, ErrCustomRule
	}
	if eval.super {
		return true, nil
	}
	if len(subjectKeys) == 0 {
		return false, nil
	}
	rows, err := s.runtime.client.store.ListSubjectsDataGrantsForScopes(ctx, s.appCode, subjectKeys, []string{ruleCode}, []string{scopeID})
	if err != nil {
		return false, err
	}
	return len(rows) > 0, nil
}

func (s *Session) checkDataScopesBatch(
	ctx context.Context,
	eval *evaluation,
	permCodes []string,
	ruleCode string,
	uniqueScopeIDs []string,
	result map[string]bool,
) (map[string]bool, error) {
	rulesMeta, err := s.runtime.getDataRulesMeta(ctx, s.appCode, eval.rev)
	if err != nil {
		return nil, err
	}
	rule, matched, subjectKeys := matchRuleContributors(eval, rulesMeta, permCodes, ruleCode)
	if !matched {
		return result, nil
	}
	if rule.ExpressionType != In {
		return nil, ErrCustomRule
	}
	if len(uniqueScopeIDs) == 0 {
		return result, nil
	}
	if eval.super {
		markAllScopesTrue(result)
		return result, nil
	}
	if len(subjectKeys) == 0 {
		return result, nil
	}
	rows, err := s.runtime.client.store.ListSubjectsDataGrantsForScopes(ctx, s.appCode, subjectKeys, []string{ruleCode}, uniqueScopeIDs)
	if err != nil {
		return nil, err
	}
	applyScopeBatchRows(result, rows)
	return result, nil
}

func (s *Session) loadDataScope(ctx context.Context, rule DataRule, subjectKeys []string) (DataScope, error) {
	scope := DataScope{Rule: rule, IDs: []string{}}
	if len(subjectKeys) == 0 {
		return scope, nil
	}
	rows, err := s.runtime.client.store.ListSubjectsDataGrants(ctx, s.appCode, subjectKeys, []string{rule.RuleCode})
	if err != nil {
		return scope, err
	}

	idSet := make(setz.Set[string], len(rows))
	for _, row := range rows {
		if row.ScopeID == allDataScopeSentinel {
			scope.All = true
			break
		}
		idSet.Add(row.ScopeID)
	}
	if !scope.All {
		scope.IDs = sortedMapKeys(idSet)
	}
	return scope, nil
}

func (s *Session) loadDataScopes(
	ctx context.Context,
	rules map[string]DataRule,
	ruleCodes []string,
	subjectKeys []string,
) (map[string]DataScope, error) {
	result := make(map[string]DataScope, len(ruleCodes))
	if len(ruleCodes) == 0 {
		return result, nil
	}
	if len(subjectKeys) == 0 {
		for _, code := range ruleCodes {
			result[code] = DataScope{Rule: rules[code], IDs: []string{}}
		}
		return result, nil
	}
	rows, err := s.runtime.client.store.ListSubjectsDataGrants(ctx, s.appCode, subjectKeys, ruleCodes)
	if err != nil {
		return nil, err
	}

	allFlags := make(map[string]bool, len(ruleCodes))
	idsByRule := make(map[string]setz.Set[string], len(ruleCodes))
	for _, row := range rows {
		if allFlags[row.RuleCode] {
			continue
		}
		if row.ScopeID == allDataScopeSentinel {
			allFlags[row.RuleCode] = true
			continue
		}
		idSet := idsByRule[row.RuleCode]
		if idSet == nil {
			idSet = make(setz.Set[string])
			idsByRule[row.RuleCode] = idSet
		}
		idSet.Add(row.ScopeID)
	}
	for _, code := range ruleCodes {
		scope := DataScope{
			Rule: rules[code],
			All:  allFlags[code],
			IDs:  []string{},
		}
		if !scope.All && len(idsByRule[code]) > 0 {
			scope.IDs = sortedMapKeys(idsByRule[code])
		}
		result[code] = scope
	}
	return result, nil
}

func (s *Session) dataScopes(ctx context.Context, eval *evaluation, permCodes []string) ([]DataScope, error) {
	rulesMeta, err := s.runtime.getDataRulesMeta(ctx, s.appCode, eval.rev)
	if err != nil {
		return nil, err
	}
	rulesByCode := make(map[string]DataRule)
	ruleSubjects := make(map[string]setz.Set[string])
	allSubjects := make(setz.Set[string])

	for _, permCode := range permCodes {
		if !eval.has(permCode) {
			continue
		}
		links := rulesMeta.linksByPerm[permCode]
		if len(links) == 0 {
			continue
		}
		var contributors []string
		if !eval.super {
			contributors = eval.contributors(permCode)
		}
		for _, ruleCode := range links {
			rule, ok := rulesMeta.rules[ruleCode]
			if !ok {
				continue
			}
			rulesByCode[ruleCode] = rule
			if eval.super || len(contributors) == 0 {
				continue
			}
			allowedSubs := ruleSubjects[ruleCode]
			if allowedSubs == nil {
				allowedSubs = make(setz.Set[string], len(contributors))
				ruleSubjects[ruleCode] = allowedSubs
			}
			allowedSubs.AddAll(contributors...)
			allSubjects.AddAll(contributors...)
		}
	}
	if len(rulesByCode) == 0 {
		return []DataScope{}, nil
	}

	sortedRuleCodes := sortedMapKeys(rulesByCode)
	if eval.super {
		result := make([]DataScope, len(sortedRuleCodes))
		for i, ruleCode := range sortedRuleCodes {
			result[i] = DataScope{Rule: rulesByCode[ruleCode], All: true, IDs: []string{}}
		}
		return result, nil
	}

	allFlags := make(map[string]bool, len(sortedRuleCodes))
	idsByRule := make(map[string]setz.Set[string], len(sortedRuleCodes))
	if len(allSubjects) > 0 {
		rows, err := s.runtime.client.store.ListSubjectsDataGrants(ctx, s.appCode, sortedMapKeys(allSubjects), sortedRuleCodes)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			if allFlags[row.RuleCode] || !ruleSubjects[row.RuleCode].Has(row.Subject) {
				continue
			}
			if row.ScopeID == allDataScopeSentinel {
				allFlags[row.RuleCode] = true
				continue
			}
			idSet := idsByRule[row.RuleCode]
			if idSet == nil {
				idSet = make(setz.Set[string])
				idsByRule[row.RuleCode] = idSet
			}
			idSet.Add(row.ScopeID)
		}
	}

	result := make([]DataScope, 0, len(sortedRuleCodes))
	for _, ruleCode := range sortedRuleCodes {
		scope := DataScope{
			Rule: rulesByCode[ruleCode],
			All:  allFlags[ruleCode],
			IDs:  []string{},
		}
		if !scope.All && len(idsByRule[ruleCode]) > 0 {
			scope.IDs = sortedMapKeys(idsByRule[ruleCode])
		}
		result = append(result, scope)
	}
	return result, nil
}

func (s *Session) checkSingleInData(ctx context.Context, eval *evaluation, permCodes []string, scopeID string) (bool, error) {
	rulesMeta, err := s.runtime.getDataRulesMeta(ctx, s.appCode, eval.rev)
	if err != nil {
		return false, err
	}
	// 先校验所有实际持有的命中权限均满足 SingleIn 契约，避免 ANY 短路掩盖错误配置。
	selectedRules := make(map[string]DataRule)
	for _, code := range permCodes {
		if !eval.has(code) {
			continue
		}
		inCount := 0
		for _, ruleCode := range rulesMeta.linksByPerm[code] {
			if rule, ok := rulesMeta.rules[ruleCode]; ok && rule.ExpressionType == In {
				inCount++
				selectedRules[code] = rule
			}
		}
		if inCount != 1 {
			return false, fmt.Errorf("%w: %s", ErrNotSingleInRule, code)
		}
	}
	if len(selectedRules) == 0 {
		return false, nil
	}
	if eval.super {
		return true, nil
	}

	ruleSubjects := make(map[string]setz.Set[string], len(selectedRules))
	allSubjects := make(setz.Set[string])
	for permCode, rule := range selectedRules {
		contributors := eval.contributors(permCode)
		if len(contributors) == 0 {
			continue
		}
		allowedSubs := ruleSubjects[rule.RuleCode]
		if allowedSubs == nil {
			allowedSubs = make(setz.Set[string], len(contributors))
			ruleSubjects[rule.RuleCode] = allowedSubs
		}
		allowedSubs.AddAll(contributors...)
		allSubjects.AddAll(contributors...)
	}
	if len(allSubjects) == 0 {
		return false, nil
	}

	rows, err := s.runtime.client.store.ListSubjectsDataGrantsForScopes(
		ctx, s.appCode, mapz.Keys(allSubjects), mapz.Keys(ruleSubjects), []string{scopeID},
	)
	if err != nil {
		return false, err
	}
	for _, row := range rows {
		if ruleSubjects[row.RuleCode].Has(row.Subject) {
			return true, nil
		}
	}
	return false, nil
}
