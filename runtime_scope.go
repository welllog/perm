package perm

import (
	"context"
	"fmt"
	"strings"

	"github.com/welllog/golib/slicez"
)

// PermissionScope 提供围绕单个功能权限编码的数据范围校验、获取与字段策略查询。
type PermissionScope struct {
	session  *Session
	permCode string
}

// Allowed 判断会话主体是否持有该功能权限。
func (p PermissionScope) Allowed(ctx context.Context) (bool, error) {
	return p.session.CheckPermission(ctx, p.permCode)
}

// DataScopes 按权限贡献主体过滤规则返回该功能权限关联的全部启用数据规则范围。
func (p PermissionScope) DataScopes(ctx context.Context) ([]DataScope, error) {
	return retrySession(ctx, p.session, func() ([]DataScope, error) {
		eval, err := p.session.evalState(ctx)
		if err != nil {
			return nil, err
		}
		if !eval.appEnabled() {
			return []DataScope{}, nil
		}
		return p.session.dataScopes(ctx, eval, []string{p.permCode})
	})
}

// CheckData 校验该功能权限关联的指定 IN 规则是否包含目标 scopeID。
func (p PermissionScope) CheckData(ctx context.Context, ruleCode, scopeID string) (bool, error) {
	if err := p.session.validate(); err != nil {
		return false, err
	}
	if err := validateScopeID(scopeID); err != nil {
		return false, err
	}
	return retrySession(ctx, p.session, func() (bool, error) {
		eval, err := p.session.evalState(ctx)
		if err != nil || !eval.appEnabled() {
			return false, err
		}
		return p.session.checkDataScope(ctx, eval, []string{p.permCode}, ruleCode, scopeID)
	})
}

// CheckDataBatch 批量校验该功能权限关联的指定 IN 规则是否包含各目标 scopeID（单次索引点查）。
func (p PermissionScope) CheckDataBatch(ctx context.Context, ruleCode string, scopeIDs []string) (map[string]bool, error) {
	if err := p.session.validate(); err != nil {
		return nil, err
	}
	uniqueScopeIDs, result, err := prepareScopeBatch(scopeIDs)
	if err != nil {
		return nil, err
	}
	return retrySession(ctx, p.session, func() (map[string]bool, error) {
		eval, err := p.session.evalState(ctx)
		if err != nil {
			return nil, err
		}
		if !eval.appEnabled() {
			return result, nil
		}
		return p.session.checkDataScopesBatch(ctx, eval, []string{p.permCode}, ruleCode, uniqueScopeIDs, result)
	})
}

// CheckSingleInData 校验目标权限恰有一条启用 IN 规则并判断是否包含 scopeID。
func (p PermissionScope) CheckSingleInData(ctx context.Context, scopeID string) (bool, error) {
	if err := p.session.validate(); err != nil {
		return false, err
	}
	if err := validateScopeID(scopeID); err != nil {
		return false, err
	}
	return retrySession(ctx, p.session, func() (bool, error) {
		eval, err := p.session.evalState(ctx)
		if err != nil || !eval.appEnabled() {
			return false, err
		}
		return p.session.checkSingleInData(ctx, eval, []string{p.permCode}, scopeID)
	})
}

// FieldAccess 计算主体在该功能权限下的最终字段权限（DENY 否决，其余 WRITE > READ > MASK）。
func (p PermissionScope) FieldAccess(ctx context.Context) (FieldAccess, error) {
	return retrySession(ctx, p.session, func() (FieldAccess, error) {
		eval, err := p.session.evalState(ctx)
		if err != nil {
			return nil, err
		}
		if !eval.appEnabled() {
			return FieldAccess{}, nil
		}
		return p.session.fieldAccess(ctx, eval, []string{p.permCode})
	})
}

// GlobalDataScope 提供全局/代码直控模式下的数据规则查询与点查入口。
// 该模式不校验功能权限绑定关系，也不受 SubjectType.Contributor 过滤，直接合并展开后的全部主体（超级角色视为全量）；
// 规则不存在或已禁用时返回 ErrNotFound。
type GlobalDataScope struct {
	session  *Session
	ruleCode string
}

// Scope 获取该全局数据规则合并后的有效范围；所有展开后的主体直接合并。
func (g GlobalDataScope) Scope(ctx context.Context) (DataScope, error) {
	return retrySession(ctx, g.session, func() (DataScope, error) {
		snap, err := g.session.expandedState(ctx)
		if err != nil {
			return DataScope{}, err
		}
		if !snap.appEnabled {
			return DataScope{IDs: []string{}}, nil
		}
		rule, err := g.resolveRule(ctx, snap.rev, false)
		if err != nil {
			return DataScope{}, err
		}
		if snap.super {
			return DataScope{Rule: rule, All: true, IDs: []string{}}, nil
		}
		return g.session.loadDataScope(ctx, rule, resolvedSubjectKeys(snap.expanded))
	})
}

// Check 校验全局 IN 类型规则中的指定单条数据 ID 权限。
func (g GlobalDataScope) Check(ctx context.Context, scopeID string) (bool, error) {
	if err := g.session.validate(); err != nil {
		return false, err
	}
	if err := validateScopeID(scopeID); err != nil {
		return false, err
	}
	return retrySession(ctx, g.session, func() (bool, error) {
		snap, err := g.session.expandedState(ctx)
		if err != nil {
			return false, err
		}
		if !snap.appEnabled {
			return false, nil
		}
		if _, err := g.resolveRule(ctx, snap.rev, true); err != nil {
			return false, err
		}
		if snap.super {
			return true, nil
		}
		if len(snap.expanded) == 0 {
			return false, nil
		}
		rows, err := g.session.runtime.client.store.ListSubjectsDataGrantsForScopes(
			ctx, g.session.appCode, resolvedSubjectKeys(snap.expanded), []string{g.ruleCode}, []string{scopeID},
		)
		if err != nil {
			return false, err
		}
		return len(rows) > 0, nil
	})
}

// CheckBatch 批量校验全局 IN 类型规则中的各指定数据 ID 权限（单次索引点查）。
func (g GlobalDataScope) CheckBatch(ctx context.Context, scopeIDs []string) (map[string]bool, error) {
	if err := g.session.validate(); err != nil {
		return nil, err
	}
	uniqueScopeIDs, result, err := prepareScopeBatch(scopeIDs)
	if err != nil {
		return nil, err
	}
	return retrySession(ctx, g.session, func() (map[string]bool, error) {
		snap, err := g.session.expandedState(ctx)
		if err != nil {
			return nil, err
		}
		if !snap.appEnabled {
			return result, nil
		}
		if _, err := g.resolveRule(ctx, snap.rev, true); err != nil {
			return nil, err
		}
		if len(uniqueScopeIDs) == 0 {
			return result, nil
		}
		if snap.super {
			markAllScopesTrue(result)
			return result, nil
		}
		if len(snap.expanded) == 0 {
			return result, nil
		}
		rows, err := g.session.runtime.client.store.ListSubjectsDataGrantsForScopes(
			ctx, g.session.appCode, resolvedSubjectKeys(snap.expanded), []string{g.ruleCode}, uniqueScopeIDs,
		)
		if err != nil {
			return nil, err
		}
		applyScopeBatchRows(result, rows)
		return result, nil
	})
}

func (g GlobalDataScope) resolveRule(ctx context.Context, rev uint64, requireIn bool) (DataRule, error) {
	rulesMeta, err := g.session.runtime.getDataRulesMeta(ctx, g.session.appCode, rev)
	if err != nil {
		return DataRule{}, err
	}
	// 设计取舍（Intentional Trade-off）：GlobalData 有意忽略 auth_permission_data_rule 权限绑定关系，
	// 且求值阶段不按 SubjectType.Contributor 过滤主体，直接合并展开后的全部有效主体。
	// 理由：让数据规则定义与求值模式正交解耦，业务可按需在代码直控（GlobalData*）与权限隔离（APIDecision/PermissionScope）间自由选择或并存，无需修改或复制规则。
	// 适用前提：需要按功能权限执行权限贡献主体隔离的场景，由调用方负责使用 APIDecision 或 Session.Permission 入口。
	rule, ok := rulesMeta.rules[g.ruleCode]
	if !ok {
		return DataRule{}, ErrNotFound
	}
	if requireIn && rule.ExpressionType != In {
		return DataRule{}, ErrCustomRule
	}
	return rule, nil
}

func (s *Session) globalDataScopes(ctx context.Context, ruleCodes []string) (map[string]DataScope, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	uniqueCodes := slicez.Unique(make([]string, 0, len(ruleCodes)), ruleCodes)
	return retrySession(ctx, s, func() (map[string]DataScope, error) {
		snap, err := s.expandedState(ctx)
		if err != nil {
			return nil, err
		}
		if len(uniqueCodes) == 0 {
			return map[string]DataScope{}, nil
		}
		if !snap.appEnabled {
			result := make(map[string]DataScope, len(uniqueCodes))
			for _, code := range uniqueCodes {
				result[code] = DataScope{IDs: []string{}}
			}
			return result, nil
		}
		rulesMeta, err := s.runtime.getDataRulesMeta(ctx, s.appCode, snap.rev)
		if err != nil {
			return nil, err
		}
		// 设计取舍（Intentional Trade-off）：与 GlobalDataScope.resolveRule 一致，批量全局直查有意忽略权限绑定与 SubjectType.Contributor 过滤，
		// 仅校验规则启用存在性并合并全部展开主体；需按功能权限做权限贡献主体隔离时，调用方应使用 APIDecision / Session.Permission。
		rules := make(map[string]DataRule, len(uniqueCodes))
		for _, code := range uniqueCodes {
			rule, ok := rulesMeta.rules[code]
			if !ok {
				return nil, fmt.Errorf("%w: %s", ErrNotFound, code)
			}
			rules[code] = rule
		}
		if snap.super {
			result := make(map[string]DataScope, len(uniqueCodes))
			for _, code := range uniqueCodes {
				result[code] = DataScope{Rule: rules[code], All: true, IDs: []string{}}
			}
			return result, nil
		}
		return s.loadDataScopes(ctx, rules, uniqueCodes, resolvedSubjectKeys(snap.expanded))
	})
}

// validateScopeID 校验单个数据范围 ID：须为具体值，且不得带首尾空白。
// 理由：MySQL 的 utf8mb4_bin 为 PAD SPACE，'x' 与 'x ' 在库内相等，而 Go 侧批量路径为精确匹配，不校验会导致单查与批查结果不一致。
func validateScopeID(scopeID string) error {
	if scopeID != strings.TrimSpace(scopeID) {
		return fmt.Errorf("%w: scope ID must not have leading or trailing spaces", ErrInvalid)
	}
	if scopeID == "" || scopeID == allDataScopeSentinel {
		return fmt.Errorf("%w: concrete scope ID required", ErrInvalid)
	}
	return nil
}
