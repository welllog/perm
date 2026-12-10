package perm

import (
	"context"
	"fmt"
	"unicode/utf8"

	"github.com/welllog/golib/slicez"
)

// CreateRole 创建内置角色；不递增应用 revision，提交后统一精准删除对应 role: 缓存键
// （既清除可能残留的不存在负缓存，也在前序删角色缓存失效遗漏时提供自愈）。
func (a *Admin) CreateRole(ctx context.Context, appCode string, input CreateRoleInput) error {
	if err := validateRoleFields(input.RoleCode, &input.RoleName, input.Description, &input.Status, true); err != nil {
		return err
	}
	return a.writeTx(ctx, appCode, func(tx storeTx) (uint64, []string, error) {
		// 设计取舍（Intentional Trade-off）：CreateRole 仅用普通 GetApp 校验应用存在而不持应用级 LockApp，
		// 避免角色创建之间以及与静态元数据变更/ImportConfig 在热点 auth_app 行上串行争用（与 admin_grant.go 取舍一致）。
		// 适用前提与安全性依据：极端并发下与 DeleteApp 交错即使偶发残留孤儿 auth_role 行，在应用未同码重建前
		// 运行时会由 auth_app 存在性拦截绝无越权风险；前提是确认无在途写操作后再同码重建已删 appCode。
		if _, err := tx.GetApp(ctx, appCode); err != nil {
			return 0, nil, err
		}
		if err := tx.CreateRole(ctx, appCode, input); err != nil {
			return 0, nil, err
		}
		if a.client.cache != nil {
			return 0, []string{cacheKeyRole(appCode, input.RoleCode)}, nil
		}
		return 0, nil, nil
	})
}

// UpdateRole 更新角色名称、描述和状态，不可修改 IsSuper；Status 为空时保持原状态不变，
// 仅 Status 实际变化时提交后精准删除对应 role: 缓存键（不递增应用 revision）。
func (a *Admin) UpdateRole(ctx context.Context, appCode string, input UpdateRoleInput) error {
	if err := validateRoleFields(input.RoleCode, &input.RoleName, input.Description, &input.Status, false); err != nil {
		return err
	}
	if input.Status == "" {
		return a.writeTx(ctx, appCode, func(tx storeTx) (uint64, []string, error) {
			return 0, nil, tx.UpdateRole(ctx, appCode, input)
		})
	}
	return a.writeTx(ctx, appCode, func(tx storeTx) (uint64, []string, error) {
		old, err := tx.LockRoleForUpdate(ctx, appCode, input.RoleCode)
		if err != nil {
			return 0, nil, err
		}
		if err := tx.UpdateRole(ctx, appCode, input); err != nil {
			return 0, nil, err
		}
		if old.Status != input.Status && a.client.cache != nil {
			return 0, []string{cacheKeyRole(appCode, input.RoleCode)}, nil
		}
		return 0, nil, nil
	})
}

// SetRoleStatus 启停角色；仅状态实际发生变化时提交后精准删除对应 role: 缓存键（不递增应用 revision）。
func (a *Admin) SetRoleStatus(ctx context.Context, appCode, roleCode string, status Status) error {
	if !validateRoleCode(roleCode) {
		return fmt.Errorf("%w: role_code", ErrInvalid)
	}
	if status != Enabled && status != Disabled {
		return fmt.Errorf("%w: status", ErrInvalid)
	}
	return a.writeTx(ctx, appCode, func(tx storeTx) (uint64, []string, error) {
		old, err := tx.LockRoleForUpdate(ctx, appCode, roleCode)
		if err != nil {
			return 0, nil, err
		}
		if old.Status == status {
			return 0, nil, nil
		}
		if err := tx.UpdateRoleStatus(ctx, appCode, roleCode, status); err != nil {
			return 0, nil, err
		}
		if a.client.cache != nil {
			return 0, []string{cacheKeyRole(appCode, roleCode)}, nil
		}
		return 0, nil, nil
	})
}

// DeleteRole 删除角色；存在绑定用户时默认返回 ErrProtected，Force 为 true 时同步清理绑定与角色授权，
// 并在提交后精准删除角色状态缓存、角色权限缓存与受影响用户的角色缓存（不递增应用 revision）。
// 注意：Force 删除在单事务内完成，面向中小规模绑定场景；若单角色绑定数万以上用户，
// 建议先调用 SetRoleStatus(Disabled) 立即阻断运行时权限，再通过 PageRoleUsers + RemoveRoleUsers 分批解绑后删除。
func (a *Admin) DeleteRole(ctx context.Context, appCode, roleCode string, opts DeleteOptions) error {
	if !validateRoleCode(roleCode) {
		return fmt.Errorf("%w: role_code", ErrInvalid)
	}
	return a.writeTx(ctx, appCode, func(tx storeTx) (uint64, []string, error) {
		// 设计取舍（Intentional Trade-off）：DeleteRole 仅持目标角色的 LockRoleForUpdate 行锁而不持应用级 LockApp，
		// 既保证单角色并发删/改严格串行，又避免阻塞同应用其他角色或元数据变更（与 PurgeSubject 一致，且级联删子表已按全局拓扑序对齐）。
		// 适用前提：与 DeleteApp(Force) 极端并发时因 LockRoleForUpdate 先锁 auth_role 行而 DeleteApp 先删授权子表后删 auth_role 行，
		// 数据库仍可能判死锁并回滚其中一方（返回错误重试即可，不会损坏数据）。
		if _, err := tx.LockRoleForUpdate(ctx, appCode, roleCode); err != nil {
			return 0, nil, err
		}
		var boundUsers []string
		if !opts.Force {
			hasUsers, err := tx.HasRoleUsers(ctx, appCode, roleCode)
			if err != nil {
				return 0, nil, err
			}
			if hasUsers {
				return 0, nil, ErrProtected
			}
		} else if a.client.cache != nil {
			var err error
			boundUsers, err = tx.ListRoleUserIDs(ctx, appCode, roleCode)
			if err != nil {
				return 0, nil, err
			}
		}

		if err := tx.DeleteRoleCascade(ctx, appCode, roleCode); err != nil {
			return 0, nil, err
		}
		if a.client.cache == nil {
			return 0, nil, nil
		}

		// 优先删除 role: 键，确保即使后续批量清理大批 ur: 键中途超时，也能第一时间阻断该角色权限生效。
		deleteKeys := make([]string, 0, 2+len(boundUsers))
		deleteKeys = append(deleteKeys, cacheKeyRole(appCode, roleCode))
		deleteKeys = append(deleteKeys, cacheKeySubjectGrants(appCode, Role(roleCode)))
		deleteKeys = append(deleteKeys, cacheKeysUserRoles(appCode, boundUsers)...)
		return 0, deleteKeys, nil
	})
}

// GetRole 读取单个角色定义，并填充直接绑定用户数 BoundUserCount。
func (a *Admin) GetRole(ctx context.Context, appCode, roleCode string) (RoleInfo, error) {
	if !validateAppCode(appCode) {
		return RoleInfo{}, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if !validateRoleCode(roleCode) {
		return RoleInfo{}, fmt.Errorf("%w: role_code", ErrInvalid)
	}
	role, err := a.client.store.GetRole(ctx, appCode, roleCode)
	if err != nil {
		return RoleInfo{}, err
	}
	counts, err := a.client.store.CountRoleUsers(ctx, appCode, []string{roleCode})
	if err != nil {
		return RoleInfo{}, err
	}
	role.BoundUserCount = counts[roleCode]
	return role, nil
}

// ListRoles 按条件分页查询角色，并填充直接绑定用户数 BoundUserCount。
// opts.Keyword 去除首尾空白后非空时，直接以 "%keyword%" 对 role_code 与 role_name 执行底层数据库 SQL LIKE 匹配（不做库内大小写折叠或通配符转义）。
func (a *Admin) ListRoles(ctx context.Context, appCode string, opts RoleListOptions) (Page[RoleInfo], error) {
	if !validateAppCode(appCode) {
		return Page[RoleInfo]{}, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if err := optionalStatus(opts.Status); err != nil {
		return Page[RoleInfo]{}, err
	}
	if opts.Keyword != "" && (!utf8.ValidString(opts.Keyword) || hasControlChar(opts.Keyword)) {
		return Page[RoleInfo]{}, fmt.Errorf("%w: keyword", ErrInvalid)
	}
	opts = normalizeRoleListOptions(opts)
	page, err := a.client.store.ListRoles(ctx, appCode, opts)
	if err != nil || len(page.Items) == 0 {
		return page, err
	}
	codes := slicez.Map(func(item RoleInfo) string { return item.RoleCode }, page.Items)
	counts, err := a.client.store.CountRoleUsers(ctx, appCode, codes)
	if err != nil {
		return Page[RoleInfo]{}, err
	}
	for i := range page.Items {
		page.Items[i].BoundUserCount = counts[page.Items[i].RoleCode]
	}
	return page, nil
}

// ListRoleBriefs 查询角色简要信息列表，默认仅返回启用角色。
func (a *Admin) ListRoleBriefs(ctx context.Context, appCode string, includeDisabled bool) ([]RoleBrief, error) {
	if !validateAppCode(appCode) {
		return nil, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	return a.client.store.ListRoleBriefs(ctx, appCode, includeDisabled)
}

func validateRoleFields(code string, name *string, desc string, status *Status, defaultSt bool) error {
	if !validateRoleCode(code) {
		return fmt.Errorf("%w: role_code", ErrInvalid)
	}
	if !normalizeName(name, 128) {
		return fmt.Errorf("%w: role_name", ErrInvalid)
	}
	if !validateText(desc, 512) {
		return fmt.Errorf("%w: description", ErrInvalid)
	}
	if defaultSt {
		return defaultStatus(status)
	}
	return optionalStatus(*status)
}
