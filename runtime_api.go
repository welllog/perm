package perm

import (
	"context"
	"fmt"
	"slices"
)

// APIDecision 封装单次 AuthorizeAPI 的路由匹配结果，并支持直接派生命中权限的数据范围与字段权限。
type APIDecision struct {
	session            *Session
	method             string
	path               string
	rev                uint64
	matched            bool
	allowed            bool
	matchedPermissions []string
	permissions        []string
}

// Matched 返回请求是否命中了已注册路由模板（含资源均被禁用的路由）；可用于区分 404（未纳管路由）与 403（已纳管但禁用或无权限）。
func (d *APIDecision) Matched() bool { return d != nil && d.matched }

// Allowed 返回主体是否允许访问目标接口。
func (d *APIDecision) Allowed() bool { return d != nil && d.allowed }

// Session 返回生成该裁决结果的请求级 Session，便于在调用 Runtime.AuthorizeAPI 后通过 WithSession 注入下游 context 复用。
func (d *APIDecision) Session() *Session {
	if d == nil {
		return nil
	}
	return d.session
}

// MatchedPermissions 返回命中路由模板上挂载的全部启用权限编码（按字典序排列）。
func (d *APIDecision) MatchedPermissions() []string {
	if d == nil || len(d.matchedPermissions) == 0 {
		return []string{}
	}
	return slices.Clone(d.matchedPermissions)
}

// Permissions 返回主体实际有效持有的命中权限编码（按字典序排列）。
func (d *APIDecision) Permissions() []string {
	if d == nil || len(d.permissions) == 0 {
		return []string{}
	}
	return slices.Clone(d.permissions)
}

// DataScopes 合并主体在命中路由上实际持有权限所关联的数据范围。
func (d *APIDecision) DataScopes(ctx context.Context) ([]DataScope, error) {
	if err := d.validSession(); err != nil {
		return nil, err
	}
	if !d.Allowed() {
		return []DataScope{}, nil
	}
	return retrySession(ctx, d.session, func() ([]DataScope, error) {
		eval, perms, err := d.evalPerms(ctx)
		if err != nil {
			return nil, err
		}
		if len(perms) == 0 {
			return []DataScope{}, nil
		}
		return d.session.dataScopes(ctx, eval, perms)
	})
}

// CheckData 校验命中路由的有效权限在指定 IN 规则下是否包含目标 scopeID（ANY 放行）。
func (d *APIDecision) CheckData(ctx context.Context, ruleCode, scopeID string) (bool, error) {
	if err := d.validSession(); err != nil {
		return false, err
	}
	if err := validateScopeID(scopeID); err != nil {
		return false, err
	}
	if !d.Allowed() {
		return false, nil
	}
	return retrySession(ctx, d.session, func() (bool, error) {
		eval, perms, err := d.evalPerms(ctx)
		if err != nil || len(perms) == 0 {
			return false, err
		}
		return d.session.checkDataScope(ctx, eval, perms, ruleCode, scopeID)
	})
}

// CheckDataBatch 批量校验命中路由的有效权限在指定 IN 规则下是否包含各目标 scopeID（单次索引点查）。
func (d *APIDecision) CheckDataBatch(ctx context.Context, ruleCode string, scopeIDs []string) (map[string]bool, error) {
	if err := d.validSession(); err != nil {
		return nil, err
	}
	uniqueScopeIDs, result, err := prepareScopeBatch(scopeIDs)
	if err != nil {
		return nil, err
	}
	if !d.Allowed() {
		return result, nil
	}
	return retrySession(ctx, d.session, func() (map[string]bool, error) {
		eval, perms, err := d.evalPerms(ctx)
		if err != nil {
			return nil, err
		}
		if len(perms) == 0 {
			return result, nil
		}
		return d.session.checkDataScopesBatch(ctx, eval, perms, ruleCode, uniqueScopeIDs, result)
	})
}

// CheckSingleInData 校验命中路由的所有实际持有权限均满足 SingleIn 契约后执行 ANY 判定。
func (d *APIDecision) CheckSingleInData(ctx context.Context, scopeID string) (bool, error) {
	if err := d.validSession(); err != nil {
		return false, err
	}
	if err := validateScopeID(scopeID); err != nil {
		return false, err
	}
	if !d.Allowed() {
		return false, nil
	}
	return retrySession(ctx, d.session, func() (bool, error) {
		eval, perms, err := d.evalPerms(ctx)
		if err != nil || len(perms) == 0 {
			return false, err
		}
		return d.session.checkSingleInData(ctx, eval, perms, scopeID)
	})
}

// FieldAccess 计算命中路由上主体实际持有权限的最终字段权限；
// 每个持有权限独立执行权限贡献主体过滤与字段级 DENY 否决，跨多个持有权限按 WRITE > READ > MASK 取最大能力合并。
func (d *APIDecision) FieldAccess(ctx context.Context) (FieldAccess, error) {
	if err := d.validSession(); err != nil {
		return nil, err
	}
	if !d.Allowed() {
		return FieldAccess{}, nil
	}
	return retrySession(ctx, d.session, func() (FieldAccess, error) {
		eval, perms, err := d.evalPerms(ctx)
		if err != nil {
			return nil, err
		}
		if len(perms) == 0 {
			return FieldAccess{}, nil
		}
		return d.session.fieldAccess(ctx, eval, perms)
	})
}

func (d *APIDecision) validSession() error {
	if d == nil || d.session == nil || d.session.runtime == nil {
		return fmt.Errorf("%w: session is nil", ErrInvalid)
	}
	return nil
}

func (d *APIDecision) evalPerms(ctx context.Context) (*evaluation, []string, error) {
	eval, err := d.session.evalState(ctx)
	if err != nil || !eval.appEnabled() {
		return eval, nil, err
	}
	if eval.rev == d.rev {
		return eval, d.permissions, nil
	}
	routesMeta, err := d.session.runtime.getRoutesMeta(ctx, d.session.appCode, eval.rev)
	if err != nil {
		return nil, nil, err
	}
	rawMatched, _, err := routesMeta.Match(d.method, d.path)
	if err != nil {
		return nil, nil, err
	}
	return eval, filterGrantedPerms(eval, filterEnabledPerms(eval.core.perms, rawMatched)), nil
}

func (s *Session) matchAPIRoute(ctx context.Context, rev uint64, core *coreRuntimeMeta, method, path string, prep preparedAPIRequest) (*APIDecision, error) {
	dec := &APIDecision{
		session:            s,
		method:             method,
		path:               path,
		rev:                rev,
		matchedPermissions: []string{},
		permissions:        []string{},
	}
	if core.app.status != Enabled {
		return dec, nil
	}
	routesMeta, err := s.runtime.getRoutesMeta(ctx, s.appCode, rev)
	if err != nil {
		return nil, err
	}
	rawMatched, routeHit := routesMeta.matchPrepared(prep)
	dec.matched = routeHit
	dec.matchedPermissions = filterEnabledPerms(core.perms, rawMatched)
	return dec, nil
}

func hasAnyEnabledPerm(perms *permRuntimeMeta, rawMatched []string) bool {
	if perms == nil {
		return false
	}
	for _, code := range rawMatched {
		if entry, ok := perms.byCode[code]; ok && entry.status == Enabled {
			return true
		}
	}
	return false
}

func hasAnyGrantedPerm(eval *evaluation, rawMatched []string) bool {
	for _, code := range rawMatched {
		if eval.has(code) {
			return true
		}
	}
	return false
}

func filterEnabledPerms(perms *permRuntimeMeta, rawMatched []string) []string {
	enabled := make([]string, 0, len(rawMatched))
	if perms == nil {
		return enabled
	}
	for _, code := range rawMatched {
		if entry, ok := perms.byCode[code]; ok && entry.status == Enabled {
			enabled = append(enabled, code)
		}
	}
	return enabled
}

func filterGrantedPerms(eval *evaluation, enabledMatched []string) []string {
	granted := make([]string, 0, len(enabledMatched))
	if !eval.appEnabled() || eval.core.perms == nil {
		return granted
	}
	for _, code := range enabledMatched {
		if eval.has(code) {
			granted = append(granted, code)
		}
	}
	return granted
}
