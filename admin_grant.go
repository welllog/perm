package perm

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/welllog/golib/mapz"
	"github.com/welllog/golib/setz"
)

const allDataScopeSentinel = "*"

// 设计取舍（Intentional Trade-off）：本文件中的高频动态授权与用户-角色绑定写操作（SetUserRoles、
// AddUserRoles、SetPermissionGrants、SetDataScopes、SetFieldGrants 等）仅做普通 SELECT 校验应用/角色存在性，
// 故意不对 auth_app 或 auth_role 加 FOR SHARE 共享行锁，以消除高并发授权写入与元数据变更在热点行上的锁争用。
// 适用前提与安全性依据：极端并发下与 DeleteApp(Force) / DeleteRole(Force) / DeleteDataRule / DeleteResource(Field) /
// SetSubjectType(Principal) 交错即使偶发残留孤儿授权行，在对应实体未重建前运行时会通过 auth_app 存在性与版本、
// L2 role: 状态校验（回源 auth_role 启用态过滤）、permsMeta.active（单调永不复用 perm_uid，且 ListPermissionGrants 同样按 perm_uid 关联过滤）及
// subjectTypes 层层拦截；前提是业务侧不复用已删除的 role_code/rule_code/field_code（或确认无在途授权写入后再同码重建）。

// SetUserRoles 全量覆盖用户绑定的角色（差集对比增删，集合未变化时不写库且不失效缓存）；
// 不递增应用元数据版本，有变更时提交后精准清理该用户的角色缓存键。
func (a *Admin) SetUserRoles(ctx context.Context, appCode, userID string, roleCodes []string) error {
	if !validateUserID(userID) {
		return fmt.Errorf("%w: user_id", ErrInvalid)
	}
	if err := validateCodeSlice(roleCodes, "role_code", validateRoleCode); err != nil {
		return err
	}
	uniqueCodes := uniqueSorted(roleCodes)
	return a.writeTx(ctx, appCode, func(tx storeTx) (uint64, []string, error) {
		if _, err := tx.GetApp(ctx, appCode); err != nil {
			return 0, nil, err
		}
		if err := ensureRolesExist(ctx, tx, appCode, uniqueCodes); err != nil {
			return 0, nil, err
		}
		changed, err := tx.ReplaceUserRoles(ctx, appCode, userID, uniqueCodes)
		if err != nil || !changed {
			return 0, nil, err
		}
		return 0, []string{cacheKeyUserRoles(appCode, userID)}, nil
	})
}

// AddUserRoles 为用户增量绑定角色；空列表为无操作，已绑定项幂等跳过；提交后精准清理该用户的角色缓存键。
func (a *Admin) AddUserRoles(ctx context.Context, appCode, userID string, roleCodes []string) error {
	return a.mutateUserRoles(ctx, appCode, userID, roleCodes, true, func(tx storeTx, codes []string) error {
		return tx.AddUserRoles(ctx, appCode, userID, codes)
	})
}

// RemoveUserRoles 为用户增量解绑指定角色；空列表或未绑定角色均为无操作；提交后精准清理该用户的角色缓存键。
func (a *Admin) RemoveUserRoles(ctx context.Context, appCode, userID string, roleCodes []string) error {
	return a.mutateUserRoles(ctx, appCode, userID, roleCodes, false, func(tx storeTx, codes []string) error {
		return tx.RemoveUserRoles(ctx, appCode, userID, codes)
	})
}

// GetUserRoles 返回用户直接绑定的角色 code 列表（含禁用角色）。
func (a *Admin) GetUserRoles(ctx context.Context, appCode, userID string) ([]string, error) {
	if !validateAppCode(appCode) {
		return nil, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if !validateUserID(userID) {
		return nil, fmt.Errorf("%w: user_id", ErrInvalid)
	}
	return a.client.store.ListUserRoleCodes(ctx, appCode, userID)
}

// ListUserRoles 按一批用户 ID 批量查询直接绑定的角色基础信息（含禁用角色），不分页。
func (a *Admin) ListUserRoles(ctx context.Context, appCode string, userIDs []string) (map[string][]RoleBrief, error) {
	if !validateAppCode(appCode) {
		return nil, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if err := validateCodeSlice(userIDs, "user_id", validateUserID); err != nil {
		return nil, err
	}
	result := make(map[string][]RoleBrief, len(userIDs))
	if len(userIDs) == 0 {
		return result, nil
	}
	uniqueUsers := uniqueSorted(userIDs)
	for _, userID := range uniqueUsers {
		result[userID] = []RoleBrief{}
	}

	userRoleCodes, err := a.client.store.ListUsersRoleCodes(ctx, appCode, uniqueUsers)
	if err != nil {
		return nil, err
	}
	allRoles := make(setz.Set[string])
	for _, codes := range userRoleCodes {
		allRoles.AddAll(codes...)
	}
	if len(allRoles) == 0 {
		return result, nil
	}

	briefs, err := a.client.store.ListRolesByCodes(ctx, appCode, mapz.Keys(allRoles))
	if err != nil {
		return nil, err
	}
	briefByCode := make(map[string]RoleBrief, len(briefs))
	for _, brief := range briefs {
		briefByCode[brief.RoleCode] = brief
	}

	for _, userID := range uniqueUsers {
		codes := uniqueSortedInPlace(userRoleCodes[userID])
		if len(codes) == 0 {
			continue
		}
		list := make([]RoleBrief, 0, len(codes))
		for _, code := range codes {
			if brief, ok := briefByCode[code]; ok {
				list = append(list, brief)
			}
		}
		result[userID] = list
	}
	return result, nil
}

// PageRoleUsers 按角色反查绑定用户 ID，按 user_id 升序稳定分页；禁用角色可查，角色不存在返回 ErrNotFound。
func (a *Admin) PageRoleUsers(ctx context.Context, appCode, roleCode string, opts PageOptions) (Page[string], error) {
	if !validateAppCode(appCode) {
		return Page[string]{}, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if !validateRoleCode(roleCode) {
		return Page[string]{}, fmt.Errorf("%w: role_code", ErrInvalid)
	}
	if _, err := a.client.store.GetRole(ctx, appCode, roleCode); err != nil {
		return Page[string]{}, err
	}
	opts = normalizePageOptions(opts)
	return a.client.store.PageRoleUsers(ctx, appCode, roleCode, opts.Offset, opts.Limit)
}

// ListRoleUserIDs 按角色全量反查绑定用户 ID（按 user_id 升序）；禁用角色可查，角色不存在返回 ErrNotFound。
func (a *Admin) ListRoleUserIDs(ctx context.Context, appCode, roleCode string) ([]string, error) {
	if !validateAppCode(appCode) {
		return nil, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if !validateRoleCode(roleCode) {
		return nil, fmt.Errorf("%w: role_code", ErrInvalid)
	}
	if _, err := a.client.store.GetRole(ctx, appCode, roleCode); err != nil {
		return nil, err
	}
	return a.client.store.ListRoleUserIDs(ctx, appCode, roleCode)
}

// AddRoleUsers 为指定角色批量增量绑定用户；空列表为无操作，已绑定项幂等跳过；角色不存在返回 ErrNotFound，提交后精准清理受影响用户的角色缓存键。
func (a *Admin) AddRoleUsers(ctx context.Context, appCode, roleCode string, userIDs []string) error {
	return a.mutateRoleUsers(ctx, appCode, roleCode, userIDs, func(tx storeTx, users []string) error {
		return tx.AddRoleUsers(ctx, appCode, roleCode, users)
	})
}

// RemoveRoleUsers 为指定角色批量增量解绑用户；空列表或未绑定用户均为无操作；角色不存在返回 ErrNotFound，提交后精准清理受影响用户的角色缓存键。
func (a *Admin) RemoveRoleUsers(ctx context.Context, appCode, roleCode string, userIDs []string) error {
	return a.mutateRoleUsers(ctx, appCode, roleCode, userIDs, func(tx storeTx, users []string) error {
		return tx.RemoveRoleUsers(ctx, appCode, roleCode, users)
	})
}

// SetPermissionGrants 全量覆盖主体功能授权（传空切片即清空），内部按差集对比增/改/删；
// 若授权集合与效果均未变化，则不执行写库且不删除缓存；有变更时提交后精准删除该主体的权限位图缓存键。
func (a *Admin) SetPermissionGrants(ctx context.Context, appCode string, subject Subject, grants []Grant) error {
	codes, err := validatePermissionGrantsInput(subject, grants)
	if err != nil {
		return err
	}
	return a.setPermissionGrants(ctx, appCode, subject, grants, codes)
}

// AddPermissionGrants 增量新增或更新主体的功能授权（仅修改传入权限键，不影响其他已有授权）；空切片为无操作。
func (a *Admin) AddPermissionGrants(ctx context.Context, appCode string, subject Subject, grants []Grant) error {
	if len(grants) == 0 {
		if !validateAppCode(appCode) {
			return fmt.Errorf("%w: app_code", ErrInvalid)
		}
		if !subject.Valid() {
			return fmt.Errorf("%w: subject", ErrInvalid)
		}
		return nil
	}
	codes, err := validatePermissionGrantsInput(subject, grants)
	if err != nil {
		return err
	}
	return a.addPermissionGrants(ctx, appCode, subject, grants, codes)
}

// RemovePermissionGrants 增量回收主体在指定权限编码上的功能授权；空切片或未授予项均安全忽略。
func (a *Admin) RemovePermissionGrants(ctx context.Context, appCode string, subject Subject, permCodes []string) error {
	if !validateAppCode(appCode) {
		return fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if !subject.Valid() {
		return fmt.Errorf("%w: subject", ErrInvalid)
	}
	if len(permCodes) == 0 {
		return nil
	}
	if err := validateCodeSlice(permCodes, "permission_code", validateCode); err != nil {
		return err
	}
	uniqueCodes := uniqueSorted(permCodes)
	return a.writeTx(ctx, appCode, func(tx storeTx) (uint64, []string, error) {
		if _, err := tx.GetApp(ctx, appCode); err != nil {
			return 0, nil, err
		}
		if err := checkSubjectForGrant(ctx, tx, appCode, subject, false); err != nil {
			return 0, nil, err
		}
		if err := tx.RemovePermissionGrants(ctx, appCode, subject.String(), uniqueCodes); err != nil {
			return 0, nil, err
		}
		return 0, []string{cacheKeySubjectGrants(appCode, subject)}, nil
	})
}

// GetPermissionGrants 读取主体直接绑定的功能授权（含 DENY）；
// includeDisabled 为 false 时仅返回对应权限当前处于启用状态的授权条目，为 true 时返回全部存量授权。
// 注意：管理端编辑授权回显并用于后续全量 [Admin.SetPermissionGrants] 保存时，请传入 includeDisabled=true，
// 避免过滤掉已禁用权限导致其历史授权在保存时被清空。
func (a *Admin) GetPermissionGrants(ctx context.Context, appCode string, subject Subject, includeDisabled bool) ([]Grant, error) {
	if !validateAppCode(appCode) {
		return nil, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if !subject.Valid() {
		return nil, fmt.Errorf("%w: subject", ErrInvalid)
	}
	return a.client.store.ListPermissionGrants(ctx, appCode, subject.String(), includeDisabled)
}

// SetAllowPermissions 纯 ALLOW 场景的简化全量授权接口（自动去重 permCodes，回收权限请复用 [Admin.RemovePermissionGrants]）；
// 注意：本操作会完整覆盖主体原有全部功能授权（包含历史 DENY 记录），仅适用于不使用 DENY 的主体。
func (a *Admin) SetAllowPermissions(ctx context.Context, appCode string, subject Subject, permCodes []string) error {
	if !subject.Valid() {
		return fmt.Errorf("%w: subject", ErrInvalid)
	}
	if err := validateCodeSlice(permCodes, "permission_code", validateCode); err != nil {
		return err
	}
	// 设计取舍（Intentional Trade-off）：纯 ALLOW 简化全量接口刻意作为 SetPermissionGrants 的薄包装，
	// 不检测也不拦截主体存量中的 DENY 记录，以避免引入额外写路径分支；重复 permCodes 自动去重以对齐同库 []string 授权接口。
	// 适用前提：仅用于纯 ALLOW 业务主体，或调用方明确接受以纯 ALLOW 全量覆盖；需保留混合 DENY 时请改用 SetPermissionGrants。
	uniqueCodes := uniqueSorted(permCodes)
	return a.setPermissionGrants(ctx, appCode, subject, AllowGrants(uniqueCodes...), uniqueCodes)
}

// AddAllowPermissions 纯 ALLOW 场景的简化增量授权接口（自动去重 permCodes，空切片为无操作）；
// 若目标权限原为 DENY，将被覆盖为 ALLOW。
func (a *Admin) AddAllowPermissions(ctx context.Context, appCode string, subject Subject, permCodes []string) error {
	if len(permCodes) == 0 {
		return a.AddPermissionGrants(ctx, appCode, subject, nil)
	}
	if !subject.Valid() {
		return fmt.Errorf("%w: subject", ErrInvalid)
	}
	if err := validateCodeSlice(permCodes, "permission_code", validateCode); err != nil {
		return err
	}
	// 设计取舍（Intentional Trade-off）：增量纯 ALLOW 接口刻意不拦截目标权限上已有的 DENY，直接覆盖为 ALLOW，
	// 与 SetAllowPermissions 保持一致的薄包装语义；需严格区分 ALLOW/DENY 时请使用 AddPermissionGrants。
	uniqueCodes := uniqueSorted(permCodes)
	return a.addPermissionGrants(ctx, appCode, subject, AllowGrants(uniqueCodes...), uniqueCodes)
}

// GetAllowPermissions 纯 ALLOW 场景的简化授权读取接口，仅返回主体直接绑定的 ALLOW 权限编码列表（过滤 DENY）；
// 回收权限请直接复用 [Admin.RemovePermissionGrants]。
// 注意：
//   - 管理端编辑授权回显并用于后续全量 [Admin.SetAllowPermissions] 保存时，请传入 includeDisabled=true，
//     避免过滤掉已禁用权限导致其历史授权在保存时被清空；
//   - 若主体混用了 DENY 规则，请使用 [Admin.GetPermissionGrants] 回显并保存，避免回写时静默丢失 DENY 记录。
func (a *Admin) GetAllowPermissions(ctx context.Context, appCode string, subject Subject, includeDisabled bool) ([]string, error) {
	grants, err := a.GetPermissionGrants(ctx, appCode, subject, includeDisabled)
	if err != nil {
		return nil, err
	}
	// 设计取舍（Intentional Trade-off）：仅过滤输出 Effect == Allow 的编码，不因存量存在 DENY 而报错，
	// 保持读取接口无副作用且语义单一；混合模式主体须使用 GetPermissionGrants。
	codes := make([]string, 0, len(grants))
	for _, g := range grants {
		if g.Effect == Allow {
			codes = append(codes, g.PermissionCode)
		}
	}
	return codes, nil
}

// SetDataScopes 全量覆盖某主体在某数据规则下的数据范围配置；All 为 true 时自动清理已有离散 scope_id 并以内部通配标识落库，禁止在 IDs 中传入 "*"。
func (a *Admin) SetDataScopes(ctx context.Context, appCode string, subject Subject, ruleCode string, scope DataScopeGrant) error {
	if !subject.Valid() {
		return fmt.Errorf("%w: subject", ErrInvalid)
	}
	if !validateCode(ruleCode) {
		return fmt.Errorf("%w: rule_code", ErrInvalid)
	}
	if scope.All && len(scope.IDs) > 0 {
		return fmt.Errorf("%w: scope_ids must be empty when all is true", ErrInvalid)
	}
	var targetIDs []string
	if scope.All {
		targetIDs = []string{allDataScopeSentinel}
	} else {
		if err := validateCodeSlice(scope.IDs, "scope_id", func(id string) bool {
			return id != allDataScopeSentinel && validateIdentifier(id, 128)
		}); err != nil {
			return err
		}
		targetIDs = uniqueSorted(scope.IDs)
	}
	return a.writeTx(ctx, appCode, func(tx storeTx) (uint64, []string, error) {
		if _, err := tx.GetApp(ctx, appCode); err != nil {
			return 0, nil, err
		}
		if err := checkSubjectForGrant(ctx, tx, appCode, subject, false); err != nil {
			return 0, nil, err
		}
		if _, err := tx.GetDataRule(ctx, appCode, ruleCode); err != nil {
			return 0, nil, err
		}
		_, err := tx.ReplaceDataGrants(ctx, appCode, subject.String(), ruleCode, targetIDs)
		return 0, nil, err
	})
}

// GetDataScopes 读取主体在某数据规则下直接配置的数据范围；若包含内部通配标识则归一化为 All=true 且 IDs 为空。
func (a *Admin) GetDataScopes(ctx context.Context, appCode string, subject Subject, ruleCode string) (DataScopeGrant, error) {
	if !validateAppCode(appCode) {
		return DataScopeGrant{}, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if !subject.Valid() {
		return DataScopeGrant{}, fmt.Errorf("%w: subject", ErrInvalid)
	}
	if !validateCode(ruleCode) {
		return DataScopeGrant{}, fmt.Errorf("%w: rule_code", ErrInvalid)
	}
	rows, err := a.client.store.ListDataGrants(ctx, appCode, subject.String(), ruleCode)
	if err != nil {
		return DataScopeGrant{}, err
	}
	return normalizeDataScopeGrant(rows), nil
}

// ListDataScopes 批量读取主体在应用下全部已配置的数据范围，返回 rule_code 到 DataScopeGrant 的映射。
func (a *Admin) ListDataScopes(ctx context.Context, appCode string, subject Subject) (map[string]DataScopeGrant, error) {
	if !validateAppCode(appCode) {
		return nil, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if !subject.Valid() {
		return nil, fmt.Errorf("%w: subject", ErrInvalid)
	}
	rows, err := a.client.store.ListSubjectDataGrants(ctx, appCode, subject.String())
	if err != nil {
		return nil, err
	}
	byRule := make(map[string][]string)
	for _, row := range rows {
		byRule[row.RuleCode] = append(byRule[row.RuleCode], row.ScopeID)
	}
	result := make(map[string]DataScopeGrant, len(byRule))
	for ruleCode, scopeIDs := range byRule {
		result[ruleCode] = normalizeDataScopeGrant(scopeIDs)
	}
	return result, nil
}

// SetFieldGrants 全量覆盖主体在某功能权限下的字段授权，PRINCIPAL 主体也可配置。
func (a *Admin) SetFieldGrants(ctx context.Context, appCode string, subject Subject, permCode string, grants FieldAccess) error {
	if !subject.Valid() {
		return fmt.Errorf("%w: subject", ErrInvalid)
	}
	if !validateCode(permCode) {
		return fmt.Errorf("%w: permission_code", ErrInvalid)
	}
	for field, effect := range grants {
		if !validateIdentifier(field, 64) {
			return fmt.Errorf("%w: field_code", ErrInvalid)
		}
		if effect != Write && effect != Read && effect != Mask && effect != FieldDeny {
			return fmt.Errorf("%w: field effect for %s", ErrInvalid, field)
		}
	}
	return a.writeTx(ctx, appCode, func(tx storeTx) (uint64, []string, error) {
		if _, err := tx.GetApp(ctx, appCode); err != nil {
			return 0, nil, err
		}
		if err := checkSubjectForGrant(ctx, tx, appCode, subject, false); err != nil {
			return 0, nil, err
		}
		if _, err := tx.GetPermission(ctx, appCode, permCode); err != nil {
			return 0, nil, err
		}
		if len(grants) > 0 {
			fieldResources, err := tx.ListResources(ctx, appCode, ResourceFilter{
				PermissionCode: permCode,
				ResourceType:   Field,
			})
			if err != nil {
				return 0, nil, err
			}
			definedFields := make(setz.Set[string], len(fieldResources))
			for _, res := range fieldResources {
				definedFields.Add(res.ResourceKey)
			}
			for field := range grants {
				if !definedFields.Has(field) {
					return 0, nil, fmt.Errorf("%w: field %s", ErrNotFound, field)
				}
			}
		}
		_, err := tx.ReplaceFieldGrants(ctx, appCode, subject.String(), permCode, grants)
		return 0, nil, err
	})
}

// GetFieldGrants 读取主体在某功能权限下直接配置的字段授权（包含 DENY）。
func (a *Admin) GetFieldGrants(ctx context.Context, appCode string, subject Subject, permCode string) (FieldAccess, error) {
	if !validateAppCode(appCode) {
		return nil, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if !subject.Valid() {
		return nil, fmt.Errorf("%w: subject", ErrInvalid)
	}
	if !validateCode(permCode) {
		return nil, fmt.Errorf("%w: permission_code", ErrInvalid)
	}
	rows, err := a.client.store.ListFieldGrants(ctx, appCode, subject.String(), permCode)
	if err != nil {
		return nil, err
	}
	result := make(FieldAccess, len(rows))
	for _, row := range rows {
		result[row.FieldCode] = row.Effect
	}
	return result, nil
}

// ListFieldGrants 批量读取主体在应用下全部已配置的字段授权（包含 DENY），返回 permission_code 到 FieldAccess 的映射。
func (a *Admin) ListFieldGrants(ctx context.Context, appCode string, subject Subject) (map[string]FieldAccess, error) {
	if !validateAppCode(appCode) {
		return nil, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if !subject.Valid() {
		return nil, fmt.Errorf("%w: subject", ErrInvalid)
	}
	rows, err := a.client.store.ListSubjectFieldGrants(ctx, appCode, subject.String())
	if err != nil {
		return nil, err
	}
	result := make(map[string]FieldAccess)
	for _, row := range rows {
		access := result[row.PermissionCode]
		if access == nil {
			access = make(FieldAccess)
			result[row.PermissionCode] = access
		}
		access[row.FieldCode] = row.Effect
	}
	return result, nil
}

// PurgeSubject 原子清理指定非角色主体（如离职员工 USER 或撤销的自定义主体）在应用内的全部角色绑定、功能授权、数据范围与字段授权，
// 并在事务提交后精准清理该主体在分布式缓存中的相关键。角色主体请使用 DeleteRole。
func (a *Admin) PurgeSubject(ctx context.Context, appCode string, subject Subject) error {
	if !subject.Valid() {
		return fmt.Errorf("%w: subject", ErrInvalid)
	}
	if subject.Type() == "ROLE" {
		return fmt.Errorf("%w: use DeleteRole for ROLE subjects", ErrInvalid)
	}
	return a.writeTx(ctx, appCode, func(tx storeTx) (uint64, []string, error) {
		if _, err := tx.GetApp(ctx, appCode); err != nil {
			return 0, nil, err
		}
		// 设计取舍（Intentional Trade-off）：撤权事务不持应用级 LockApp，因此与 DeleteApp / DeleteRole / ImportConfig / SetSubjectType 并发时，
		// 数据库可能判定死锁并回滚其中一方（返回错误，调用方重试即可），不会损坏数据；加 LockApp 会使撤权排队于元数据写入与整包导入之后。
		// 适用前提：撤权与应用级清理不并发执行，或调用方接受重试。
		if err := tx.PurgeSubject(ctx, appCode, subject); err != nil {
			return 0, nil, err
		}
		deleteKeys := []string{cacheKeySubjectGrants(appCode, subject)}
		if subject.Type() == "USER" {
			deleteKeys = append(deleteKeys, cacheKeyUserRoles(appCode, subject.Key()))
		}
		return 0, deleteKeys, nil
	})
}

func (a *Admin) mutateUserRoles(
	ctx context.Context,
	appCode, userID string,
	roleCodes []string,
	checkRolesExist bool,
	apply func(storeTx, []string) error,
) error {
	if !validateAppCode(appCode) {
		return fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if !validateUserID(userID) {
		return fmt.Errorf("%w: user_id", ErrInvalid)
	}
	if len(roleCodes) == 0 {
		return nil
	}
	if err := validateCodeSlice(roleCodes, "role_code", validateRoleCode); err != nil {
		return err
	}
	uniqueCodes := uniqueSorted(roleCodes)
	return a.writeTx(ctx, appCode, func(tx storeTx) (uint64, []string, error) {
		if _, err := tx.GetApp(ctx, appCode); err != nil {
			return 0, nil, err
		}
		if checkRolesExist {
			if err := ensureRolesExist(ctx, tx, appCode, uniqueCodes); err != nil {
				return 0, nil, err
			}
		}
		if err := apply(tx, uniqueCodes); err != nil {
			return 0, nil, err
		}
		return 0, []string{cacheKeyUserRoles(appCode, userID)}, nil
	})
}

func (a *Admin) mutateRoleUsers(
	ctx context.Context,
	appCode, roleCode string,
	userIDs []string,
	apply func(storeTx, []string) error,
) error {
	if !validateAppCode(appCode) {
		return fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if !validateRoleCode(roleCode) {
		return fmt.Errorf("%w: role_code", ErrInvalid)
	}
	if len(userIDs) == 0 {
		return nil
	}
	if err := validateCodeSlice(userIDs, "user_id", validateUserID); err != nil {
		return err
	}
	uniqueUsers := uniqueSorted(userIDs)
	return a.writeTx(ctx, appCode, func(tx storeTx) (uint64, []string, error) {
		if _, err := tx.GetApp(ctx, appCode); err != nil {
			return 0, nil, err
		}
		if _, err := tx.GetRole(ctx, appCode, roleCode); err != nil {
			return 0, nil, err
		}
		if err := apply(tx, uniqueUsers); err != nil {
			return 0, nil, err
		}
		if a.client.cache == nil {
			return 0, nil, nil
		}
		return 0, cacheKeysUserRoles(appCode, uniqueUsers), nil
	})
}

func (a *Admin) setPermissionGrants(ctx context.Context, appCode string, subject Subject, grants []Grant, codes []string) error {
	return a.writeTx(ctx, appCode, func(tx storeTx) (uint64, []string, error) {
		writes, err := validatePermissionGrantsTx(ctx, tx, appCode, subject, grants, codes)
		if err != nil {
			return 0, nil, err
		}
		changed, err := tx.ReplacePermissionGrants(ctx, appCode, subject.String(), writes)
		if err != nil || !changed {
			return 0, nil, err
		}
		return 0, []string{cacheKeySubjectGrants(appCode, subject)}, nil
	})
}

func (a *Admin) addPermissionGrants(ctx context.Context, appCode string, subject Subject, grants []Grant, codes []string) error {
	return a.writeTx(ctx, appCode, func(tx storeTx) (uint64, []string, error) {
		writes, err := validatePermissionGrantsTx(ctx, tx, appCode, subject, grants, codes)
		if err != nil {
			return 0, nil, err
		}
		if err := tx.UpsertPermissionGrants(ctx, appCode, subject.String(), writes); err != nil {
			return 0, nil, err
		}
		return 0, []string{cacheKeySubjectGrants(appCode, subject)}, nil
	})
}

func validatePermissionGrantsInput(subject Subject, grants []Grant) ([]string, error) {
	if !subject.Valid() {
		return nil, fmt.Errorf("%w: subject", ErrInvalid)
	}
	seen := make(setz.Set[string], len(grants))
	codes := make([]string, 0, len(grants))
	for i, grant := range grants {
		if !validateCode(grant.PermissionCode) {
			return nil, fmt.Errorf("%w: permission_code at index %d", ErrInvalid, i)
		}
		if seen.Has(grant.PermissionCode) {
			return nil, fmt.Errorf("%w: duplicate permission_code %s at index %d", ErrInvalid, grant.PermissionCode, i)
		}
		if grant.Effect != Allow && grant.Effect != Deny {
			return nil, fmt.Errorf("%w: grant effect for %s at index %d", ErrInvalid, grant.PermissionCode, i)
		}
		seen.Add(grant.PermissionCode)
		codes = append(codes, grant.PermissionCode)
	}
	return codes, nil
}

func validatePermissionGrantsTx(ctx context.Context, tx storeTx, appCode string, subject Subject, grants []Grant, codes []string) ([]grantWrite, error) {
	if _, err := tx.GetApp(ctx, appCode); err != nil {
		return nil, err
	}
	if err := checkSubjectForGrant(ctx, tx, appCode, subject, len(codes) > 0); err != nil {
		return nil, err
	}
	if len(codes) == 0 {
		return nil, nil
	}
	permUIDs, err := tx.ListPermissionUIDsByCodes(ctx, appCode, codes)
	if err != nil {
		return nil, err
	}
	writes := make([]grantWrite, len(grants))
	for i, grant := range grants {
		uid, ok := permUIDs[grant.PermissionCode]
		if !ok {
			return nil, fmt.Errorf("%w: permission %s", ErrNotFound, grant.PermissionCode)
		}
		writes[i] = grantWrite{
			PermissionCode: grant.PermissionCode,
			PermUID:        uid,
			Effect:         grant.Effect,
		}
	}
	// 按 permission_code 字典序稳定排序，固定批量 Upsert 行锁申请顺序，避免并发乱序调用触发 AB-BA 死锁。
	slices.SortFunc(writes, func(a, b grantWrite) int {
		return cmp.Compare(a.PermissionCode, b.PermissionCode)
	})
	return writes, nil
}

func normalizeDataScopeGrant(rows []string) DataScopeGrant {
	ids := make([]string, 0, len(rows))
	for _, scopeID := range rows {
		if scopeID == allDataScopeSentinel {
			return DataScopeGrant{All: true, IDs: []string{}}
		}
		ids = append(ids, scopeID)
	}
	return DataScopeGrant{All: false, IDs: ids}
}

func checkSubjectForGrant(ctx context.Context, tx storeTx, appCode string, subject Subject, functional bool) error {
	if subject.Type() == "ROLE" {
		found, err := tx.ListRolesByCodes(ctx, appCode, []string{subject.Key()})
		if err != nil {
			return err
		}
		if len(found) == 0 {
			return ErrNotFound
		}
		if found[0].IsSuper {
			return fmt.Errorf("%w: super role grants cannot be edited", ErrProtected)
		}
	}
	if functional {
		subjectType, err := tx.GetSubjectType(ctx, appCode, subject.Type())
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		if err == nil && subjectType.Contributor == Principal {
			return fmt.Errorf("%w: PRINCIPAL cannot receive functional grants", ErrInvalid)
		}
	}
	return nil
}

func ensureRolesExist(ctx context.Context, tx storeTx, appCode string, roleCodes []string) error {
	if len(roleCodes) == 0 {
		return nil
	}
	found, err := tx.ListRolesByCodes(ctx, appCode, roleCodes)
	if err != nil {
		return err
	}
	if len(found) != len(roleCodes) {
		foundSet := make(setz.Set[string], len(found))
		for _, r := range found {
			foundSet.Add(r.RoleCode)
		}
		for _, code := range roleCodes {
			if !foundSet.Has(code) {
				return fmt.Errorf("%w: role %s", ErrNotFound, code)
			}
		}
		return ErrNotFound
	}
	return nil
}
