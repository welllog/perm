package perm

import (
	"context"
	"fmt"
)

// CreatePermission 创建单个功能权限并分配永不复用的紧凑 UID。
func (a *Admin) CreatePermission(ctx context.Context, appCode string, input CreatePermissionInput) error {
	return a.CreatePermissions(ctx, appCode, []CreatePermissionInput{input})
}

// CreatePermissions 在单个事务中段式预分配连续 UID 并批量插入，不要求父子声明顺序。
func (a *Admin) CreatePermissions(ctx context.Context, appCode string, inputs []CreatePermissionInput) error {
	if !validateAppCode(appCode) {
		return fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if len(inputs) == 0 {
		return nil
	}
	validated := make([]CreatePermissionInput, len(inputs))
	batchParents := make(map[string]string, len(inputs))
	for idx, input := range inputs {
		if err := validatePermissionFields(input.PermissionCode, &input.PermissionName, input.Description, input.SortOrder, &input.Status, true); err != nil {
			return err
		}
		if input.ParentCode != "" && !validateCode(input.ParentCode) {
			return fmt.Errorf("%w: parent_code", ErrInvalid)
		}
		if _, dup := batchParents[input.PermissionCode]; dup {
			return fmt.Errorf("%w: duplicate permission_code %s", ErrAlreadyExists, input.PermissionCode)
		}
		batchParents[input.PermissionCode] = input.ParentCode
		validated[idx] = input
	}
	return a.writeMeta(ctx, appCode, func(tx storeTx, _ appRuntime) error {
		if err := validateBatchPermissionParents(ctx, tx, appCode, validated, batchParents); err != nil {
			return err
		}
		startUID, err := tx.ReservePermUIDs(ctx, appCode, uint64(len(validated)))
		if err != nil {
			return err
		}
		rows := make([]newPermission, len(validated))
		for idx, input := range validated {
			rows[idx] = newPermission{
				AppCode:        appCode,
				PermissionCode: input.PermissionCode,
				PermissionName: input.PermissionName,
				Description:    input.Description,
				ParentCode:     input.ParentCode,
				SortOrder:      input.SortOrder,
				Status:         input.Status,
				PermUID:        startUID + uint64(idx),
			}
		}
		return tx.CreatePermissions(ctx, rows)
	})
}

// UpdatePermission 更新权限定义并验证树无环；Status 为空时保持原状态不变，仅在 Status 实际变化时递增元数据版本。
func (a *Admin) UpdatePermission(ctx context.Context, appCode string, input UpdatePermissionInput) error {
	if err := validatePermissionFields(input.PermissionCode, &input.PermissionName, input.Description, input.SortOrder, &input.Status, false); err != nil {
		return err
	}
	if input.ParentCode != "" && !validateCode(input.ParentCode) {
		return fmt.Errorf("%w: parent_code", ErrInvalid)
	}
	return a.writeMetaIfChanged(ctx, appCode, func(tx storeTx, _ appRuntime) (bool, error) {
		old, err := tx.GetPermission(ctx, appCode, input.PermissionCode)
		if err != nil {
			return false, err
		}
		if input.Status == "" {
			input.Status = old.Status
		}
		if !permissionChanged(old, input) {
			return false, nil
		}
		if old.ParentCode != input.ParentCode {
			if err := validatePermissionParent(ctx, tx, appCode, input.PermissionCode, input.ParentCode); err != nil {
				return false, err
			}
		}
		if err := tx.UpdatePermission(ctx, appCode, input); err != nil {
			return false, err
		}
		return old.Status != input.Status, nil
	})
}

// MovePermission 调整权限的管理端分组父级与排序；不影响运行时鉴权，不递增元数据版本。
func (a *Admin) MovePermission(ctx context.Context, appCode, permCode, parentCode string, sortOrder int) error {
	if !validateCode(permCode) {
		return fmt.Errorf("%w: permission_code", ErrInvalid)
	}
	if parentCode != "" && !validateCode(parentCode) {
		return fmt.Errorf("%w: parent_code", ErrInvalid)
	}
	if !validateSortOrder(sortOrder) {
		return fmt.Errorf("%w: sort_order", ErrInvalid)
	}
	return a.writeMetaIfChanged(ctx, appCode, func(tx storeTx, _ appRuntime) (bool, error) {
		old, err := tx.GetPermission(ctx, appCode, permCode)
		if err != nil {
			return false, err
		}
		if old.ParentCode == parentCode && old.SortOrder == sortOrder {
			return false, nil
		}
		if old.ParentCode != parentCode {
			if err := validatePermissionParent(ctx, tx, appCode, permCode, parentCode); err != nil {
				return false, err
			}
		}
		return false, tx.MovePermission(ctx, appCode, permCode, parentCode, sortOrder)
	})
}

// SetPermissionStatus 启停单个权限，不级联子权限。
func (a *Admin) SetPermissionStatus(ctx context.Context, appCode, permCode string, status Status) error {
	if !validateCode(permCode) {
		return fmt.Errorf("%w: permission_code", ErrInvalid)
	}
	if status != Enabled && status != Disabled {
		return fmt.Errorf("%w: status", ErrInvalid)
	}
	return a.writeMetaIfChanged(ctx, appCode, func(tx storeTx, _ appRuntime) (bool, error) {
		old, err := tx.GetPermission(ctx, appCode, permCode)
		if err != nil {
			return false, err
		}
		if old.Status == status {
			return false, nil
		}
		return true, tx.UpdatePermissionStatus(ctx, appCode, permCode, status)
	})
}

// DeletePermission 删除权限；存在子权限时默认返回 ErrProtected，Force 为 true 时级联清理后代、资源、授权及关联。
func (a *Admin) DeletePermission(ctx context.Context, appCode, permCode string, opts DeleteOptions) error {
	if !validateCode(permCode) {
		return fmt.Errorf("%w: permission_code", ErrInvalid)
	}
	// 设计取舍（Intentional Trade-off）：删除权限故意不扫描 auth_grant 并逐键清理 L2 主体位图缓存（gr:），
	// 以避免在大规模主体场景下引发全表扫描与海量 Redis DEL 风暴。
	// 适用前提与安全性依据：每个权限的 perm_uid 由 auth_app.perm_uid_seq 单调递增分配且永不复用；
	// 本操作递增应用 revision 后，新版 permsMeta.active 不再包含已删 perm_uid，运行时读取存量 gr: 位图时
	// 通过 Mask(permsMeta.active) 原地自动清零该位，即便同名权限后续重建也会获得全新 perm_uid，绝无残余权限泄漏。
	return a.writeMeta(ctx, appCode, func(tx storeTx, _ appRuntime) error {
		return deleteTreeNode(
			permCode,
			opts.Force,
			func() error { _, err := tx.GetPermission(ctx, appCode, permCode); return err },
			func() (bool, error) { return tx.HasChildPermissions(ctx, appCode, permCode) },
			func() (map[string]string, error) { return tx.ListPermissionParents(ctx, appCode) },
			func(codes []string) error { return tx.DeletePermissionsCascade(ctx, appCode, codes) },
		)
	})
}

// GetPermission 读取单个功能权限定义。
func (a *Admin) GetPermission(ctx context.Context, appCode, permCode string) (Permission, error) {
	if !validateAppCode(appCode) {
		return Permission{}, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if !validateCode(permCode) {
		return Permission{}, fmt.Errorf("%w: permission_code", ErrInvalid)
	}
	return a.client.store.GetPermission(ctx, appCode, permCode)
}

// ListPermissions 返回应用下权限定义，按 sort_order、permission_code 稳定排序；
// includeDisabled 为 false 时仅返回启用权限，为 true 时包含禁用权限。
func (a *Admin) ListPermissions(ctx context.Context, appCode string, includeDisabled bool) ([]Permission, error) {
	if !validateAppCode(appCode) {
		return nil, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	return a.client.store.ListPermissions(ctx, appCode, includeDisabled)
}

// GetPermissionTree 返回管理端启用权限树；禁用父节点下的启用子权限提升至最近启用祖先。
func (a *Admin) GetPermissionTree(ctx context.Context, appCode string) ([]*PermissionNode, error) {
	all, err := a.ListPermissions(ctx, appCode, true)
	if err != nil {
		return nil, err
	}
	byCode := make(map[string]Permission, len(all))
	nodes := make(map[string]*PermissionNode, len(all))
	for _, p := range all {
		byCode[p.PermissionCode] = p
		if p.Status == Enabled {
			nodes[p.PermissionCode] = &PermissionNode{Permission: p}
		}
	}
	roots := make([]*PermissionNode, 0)
	for _, p := range all {
		node := nodes[p.PermissionCode]
		if node == nil {
			continue
		}
		parent := p.ParentCode
		seen := map[string]bool{p.PermissionCode: true}
		for parent != "" && nodes[parent] == nil && !seen[parent] {
			seen[parent] = true
			ancestor, ok := byCode[parent]
			if !ok {
				parent = ""
				break
			}
			parent = ancestor.ParentCode
		}
		if parentNode := nodes[parent]; parentNode != nil && !seen[parent] {
			parentNode.Children = append(parentNode.Children, node)
		} else {
			roots = append(roots, node)
		}
	}
	return roots, nil
}

func validatePermissionFields(code string, name *string, desc string, sortOrder int, status *Status, defaultSt bool) error {
	if !validateCode(code) {
		return fmt.Errorf("%w: permission_code", ErrInvalid)
	}
	if !normalizeName(name, 128) {
		return fmt.Errorf("%w: permission_name", ErrInvalid)
	}
	if !validateText(desc, 512) {
		return fmt.Errorf("%w: description", ErrInvalid)
	}
	if !validateSortOrder(sortOrder) {
		return fmt.Errorf("%w: sort_order", ErrInvalid)
	}
	if defaultSt {
		return defaultStatus(status)
	}
	return optionalStatus(*status)
}

func validatePermissionParent(ctx context.Context, tx storeReader, appCode, permCode, parentCode string) error {
	return validateTreeParent(permCode, parentCode, func() (map[string]string, error) {
		return tx.ListPermissionParents(ctx, appCode)
	})
}

func validateBatchPermissionParents(
	ctx context.Context,
	tx storeReader,
	appCode string,
	inputs []CreatePermissionInput,
	batchParents map[string]string,
) error {
	verified := make(map[string]bool, len(batchParents))
	var (
		dbParents map[string]string
		dbLoaded  bool
	)
	for _, input := range inputs {
		code := input.PermissionCode
		if verified[code] {
			continue
		}
		visiting := make(map[string]bool)
		cur := code
		for cur != "" {
			if verified[cur] {
				break
			}
			if visiting[cur] {
				return fmt.Errorf("%w: tree cycle", ErrInvalid)
			}
			visiting[cur] = true
			parent, ok := batchParents[cur]
			if !ok {
				if !dbLoaded {
					var err error
					dbParents, err = tx.ListPermissionParents(ctx, appCode)
					if err != nil {
						return err
					}
					dbLoaded = true
				}
				parent, ok = dbParents[cur]
				if !ok {
					return fmt.Errorf("%w: parent %s", ErrNotFound, cur)
				}
			}
			cur = parent
		}
		for node := range visiting {
			verified[node] = true
		}
	}
	return nil
}
