package perm

import (
	"context"
	"fmt"
)

// CreateDataRule 创建 IN 或 CUSTOM 类型数据权限规则；ScopeType 与 ExpressionType 创建后不可修改。
// 仅创建启用态规则时递增元数据版本；创建禁用态规则仅落库不递增版本。
func (a *Admin) CreateDataRule(ctx context.Context, appCode string, input CreateDataRuleInput) error {
	if err := validateCreateDataRuleInput(&input); err != nil {
		return err
	}
	return a.writeMetaIfChanged(ctx, appCode, func(tx storeTx, _ appRuntime) (bool, error) {
		if err := tx.CreateDataRule(ctx, appCode, input); err != nil {
			return false, err
		}
		// 设计取舍（Intentional Trade-off）：创建禁用态数据规则时不递增 auth_app.revision，
		// 与 UpdateDataRule / ImportConfig 保持一致；适用前提：运行时仅加载启用态规则（ListDataRules includeDisabled=false）。
		return input.Status == Enabled, nil
	})
}

// UpdateDataRule 更新数据权限规则定义；不允许修改 ScopeType 与 ExpressionType，Status 为空时保持原状态不变。
// 仅在 Status 变化或启用态下 Expression 变化时递增元数据版本；仅修改 RuleName/Description 或持续禁用态更新不递增版本。
func (a *Admin) UpdateDataRule(ctx context.Context, appCode string, input UpdateDataRuleInput) error {
	if err := validateUpdateDataRuleInput(&input); err != nil {
		return err
	}
	return a.writeMetaIfChanged(ctx, appCode, func(tx storeTx, _ appRuntime) (bool, error) {
		old, err := tx.GetDataRule(ctx, appCode, input.RuleCode)
		if err != nil {
			return false, err
		}
		if input.Status == "" {
			input.Status = old.Status
		}
		next := CreateDataRuleInput{
			RuleCode:       old.RuleCode,
			RuleName:       input.RuleName,
			ScopeType:      old.ScopeType,
			ExpressionType: old.ExpressionType,
			Expression:     input.Expression,
			Description:    input.Description,
			Status:         input.Status,
		}
		if !dataRuleChanged(old, next) {
			return false, nil
		}
		if err := tx.UpdateDataRule(ctx, appCode, input); err != nil {
			return false, err
		}
		// 设计取舍（Intentional Trade-off）：仅修改 RuleName/Description 或在持续禁用态下修改数据规则时，
		// 故意不递增 auth_app.revision，以避免无关展示文案变更触发全应用 6 类 L1 元数据（含路由树与位图字典）全量重建。
		// 适用前提：运行时仅加载启用态规则（ListDataRules includeDisabled=false）且鉴权逻辑仅依赖 Status 与 Expression；
		// 若业务侧从 DataScope.Rule 读取 RuleName/Description 做展示，允许其在本地缓存 TTL 内短暂滞后（或由运维调用 BumpRevision 立即刷新）。
		return dataRuleRuntimeChanged(old, next), nil
	})
}

// SetDataRuleStatus 启停数据权限规则。
func (a *Admin) SetDataRuleStatus(ctx context.Context, appCode, ruleCode string, status Status) error {
	if !validateCode(ruleCode) {
		return fmt.Errorf("%w: rule_code", ErrInvalid)
	}
	if status != Enabled && status != Disabled {
		return fmt.Errorf("%w: status", ErrInvalid)
	}
	return a.writeMetaIfChanged(ctx, appCode, func(tx storeTx, _ appRuntime) (bool, error) {
		old, err := tx.GetDataRule(ctx, appCode, ruleCode)
		if err != nil {
			return false, err
		}
		if old.Status == status {
			return false, nil
		}
		return true, tx.UpdateDataRuleStatus(ctx, appCode, ruleCode, status)
	})
}

// DeleteDataRule 删除数据规则并同步清理与权限的关联及主体数据授权。
func (a *Admin) DeleteDataRule(ctx context.Context, appCode, ruleCode string) error {
	if !validateCode(ruleCode) {
		return fmt.Errorf("%w: rule_code", ErrInvalid)
	}
	return a.writeMeta(ctx, appCode, func(tx storeTx, _ appRuntime) error {
		if _, err := tx.GetDataRule(ctx, appCode, ruleCode); err != nil {
			return err
		}
		return tx.DeleteDataRulesCascade(ctx, appCode, []string{ruleCode})
	})
}

// GetDataRule 读取单条数据权限规则定义。
func (a *Admin) GetDataRule(ctx context.Context, appCode, ruleCode string) (DataRule, error) {
	if !validateAppCode(appCode) {
		return DataRule{}, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if !validateCode(ruleCode) {
		return DataRule{}, fmt.Errorf("%w: rule_code", ErrInvalid)
	}
	return a.client.store.GetDataRule(ctx, appCode, ruleCode)
}

// ListDataRules 返回应用下数据规则定义；includeDisabled 为 false 时仅返回启用规则，为 true 时包含禁用规则。
func (a *Admin) ListDataRules(ctx context.Context, appCode string, includeDisabled bool) ([]DataRule, error) {
	if !validateAppCode(appCode) {
		return nil, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	return a.client.store.ListDataRules(ctx, appCode, includeDisabled)
}

// SetPermissionDataRules 全量覆盖功能权限与数据规则的关联，不修改主体数据范围授权；关联集合未变化时不递增元数据版本。
func (a *Admin) SetPermissionDataRules(ctx context.Context, appCode, permCode string, ruleCodes []string) error {
	if !validateCode(permCode) {
		return fmt.Errorf("%w: permission_code", ErrInvalid)
	}
	if err := validateCodeSlice(ruleCodes, "rule_code", validateCode); err != nil {
		return err
	}
	return a.writeMetaIfChanged(ctx, appCode, func(tx storeTx, _ appRuntime) (bool, error) {
		return replaceEntityLinks(
			ruleCodes,
			"data rule",
			func() error { _, err := tx.GetPermission(ctx, appCode, permCode); return err },
			func(codes []string) (map[string]bool, error) {
				return tx.ListExistingDataRuleCodes(ctx, appCode, codes)
			},
			func() ([]string, error) { return tx.ListPermissionDataRules(ctx, appCode, permCode) },
			func(codes []string) error {
				return tx.ReplacePermissionsDataRules(ctx, appCode, map[string][]string{permCode: codes})
			},
		)
	})
}

// GetPermissionDataRules 读取功能权限关联的数据规则 code 列表。
func (a *Admin) GetPermissionDataRules(ctx context.Context, appCode, permCode string) ([]string, error) {
	if !validateAppCode(appCode) {
		return nil, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if !validateCode(permCode) {
		return nil, fmt.Errorf("%w: permission_code", ErrInvalid)
	}
	return a.client.store.ListPermissionDataRules(ctx, appCode, permCode)
}

// ListPermissionDataRules 批量读取应用下全部功能权限与数据规则的关联（按 permission_code、rule_code 升序）。
func (a *Admin) ListPermissionDataRules(ctx context.Context, appCode string) ([]PermissionDataRule, error) {
	if !validateAppCode(appCode) {
		return nil, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	return a.client.store.ListAllPermissionDataRules(ctx, appCode)
}

func validateCreateDataRuleInput(input *CreateDataRuleInput) error {
	if !validateCode(input.RuleCode) {
		return fmt.Errorf("%w: rule_code", ErrInvalid)
	}
	if !normalizeName(&input.RuleName, 128) {
		return fmt.Errorf("%w: rule_name", ErrInvalid)
	}
	if !validateIdentifier(input.ScopeType, 32) {
		return fmt.Errorf("%w: scope_type", ErrInvalid)
	}
	if !validateText(input.Expression, MaxDataRuleExpressionBytes) {
		return fmt.Errorf("%w: expression", ErrInvalid)
	}
	if !validateText(input.Description, 512) {
		return fmt.Errorf("%w: description", ErrInvalid)
	}
	if input.ExpressionType == "" {
		input.ExpressionType = Custom
	}
	if input.ExpressionType != In && input.ExpressionType != Custom {
		return fmt.Errorf("%w: expression_type", ErrInvalid)
	}
	return defaultStatus(&input.Status)
}

func validateUpdateDataRuleInput(input *UpdateDataRuleInput) error {
	if !validateCode(input.RuleCode) {
		return fmt.Errorf("%w: rule_code", ErrInvalid)
	}
	if !normalizeName(&input.RuleName, 128) {
		return fmt.Errorf("%w: rule_name", ErrInvalid)
	}
	if !validateText(input.Expression, MaxDataRuleExpressionBytes) {
		return fmt.Errorf("%w: expression", ErrInvalid)
	}
	if !validateText(input.Description, 512) {
		return fmt.Errorf("%w: description", ErrInvalid)
	}
	return optionalStatus(input.Status)
}
