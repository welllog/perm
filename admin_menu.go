package perm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"unicode/utf8"
)

// CreateMenu 创建菜单节点。
func (a *Admin) CreateMenu(ctx context.Context, appCode string, input CreateMenuInput) error {
	return a.putMenu(ctx, appCode, UpdateMenuInput(input), true)
}

// UpdateMenu 更新菜单节点配置；Status 为空时保持原状态不变。
func (a *Admin) UpdateMenu(ctx context.Context, appCode string, input UpdateMenuInput) error {
	return a.putMenu(ctx, appCode, input, false)
}

// MoveMenu 调整菜单父级与排序；父级与排序均未变化时不递增元数据版本。
func (a *Admin) MoveMenu(ctx context.Context, appCode, menuCode, parentCode string, sortOrder int) error {
	if !validateCode(menuCode) {
		return fmt.Errorf("%w: menu_code", ErrInvalid)
	}
	if parentCode != "" && !validateCode(parentCode) {
		return fmt.Errorf("%w: parent_code", ErrInvalid)
	}
	if !validateSortOrder(sortOrder) {
		return fmt.Errorf("%w: sort_order", ErrInvalid)
	}
	return a.writeMetaIfChanged(ctx, appCode, func(tx storeTx, _ appRuntime) (bool, error) {
		old, err := tx.GetMenu(ctx, appCode, menuCode)
		if err != nil {
			return false, err
		}
		if old.ParentCode == parentCode && old.SortOrder == sortOrder {
			return false, nil
		}
		if old.ParentCode != parentCode {
			if err := validateMenuParent(ctx, tx, appCode, menuCode, parentCode); err != nil {
				return false, err
			}
		}
		return true, tx.MoveMenu(ctx, appCode, menuCode, parentCode, sortOrder)
	})
}

// SetMenuStatus 启停菜单，运行时将级联裁剪禁用菜单的整个分支。
func (a *Admin) SetMenuStatus(ctx context.Context, appCode, menuCode string, status Status) error {
	if !validateCode(menuCode) {
		return fmt.Errorf("%w: menu_code", ErrInvalid)
	}
	if status != Enabled && status != Disabled {
		return fmt.Errorf("%w: status", ErrInvalid)
	}
	return a.writeMetaIfChanged(ctx, appCode, func(tx storeTx, _ appRuntime) (bool, error) {
		old, err := tx.GetMenu(ctx, appCode, menuCode)
		if err != nil {
			return false, err
		}
		if old.Status == status {
			return false, nil
		}
		return true, tx.UpdateMenuStatus(ctx, appCode, menuCode, status)
	})
}

// DeleteMenu 删除菜单；存在子菜单时默认返回 ErrProtected，Force 为 true 时级联删除。
func (a *Admin) DeleteMenu(ctx context.Context, appCode, menuCode string, opts DeleteOptions) error {
	if !validateCode(menuCode) {
		return fmt.Errorf("%w: menu_code", ErrInvalid)
	}
	return a.writeMeta(ctx, appCode, func(tx storeTx, _ appRuntime) error {
		return deleteTreeNode(
			menuCode,
			opts.Force,
			func() error { _, err := tx.GetMenu(ctx, appCode, menuCode); return err },
			func() (bool, error) { return tx.HasChildMenus(ctx, appCode, menuCode) },
			func() (map[string]string, error) { return tx.ListMenuParents(ctx, appCode) },
			func(codes []string) error { return tx.DeleteMenusCascade(ctx, appCode, codes) },
		)
	})
}

// GetMenu 读取单个菜单节点定义。
func (a *Admin) GetMenu(ctx context.Context, appCode, menuCode string) (Menu, error) {
	if !validateAppCode(appCode) {
		return Menu{}, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if !validateCode(menuCode) {
		return Menu{}, fmt.Errorf("%w: menu_code", ErrInvalid)
	}
	return a.client.store.GetMenu(ctx, appCode, menuCode)
}

// ListMenus 返回应用下菜单定义，includeDisabled 为 false 时仅返回启用菜单，为 true 时包含禁用菜单。
func (a *Admin) ListMenus(ctx context.Context, appCode string, includeDisabled bool) ([]Menu, error) {
	if !validateAppCode(appCode) {
		return nil, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	return a.client.store.ListMenus(ctx, appCode, includeDisabled)
}

// GetMenuTree 返回管理端启用的菜单树，禁用祖先的分支被裁剪。
func (a *Admin) GetMenuTree(ctx context.Context, appCode string) ([]*MenuNode, error) {
	all, err := a.ListMenus(ctx, appCode, true)
	if err != nil {
		return nil, err
	}
	menus := make(map[string]Menu, len(all))
	selected := make(map[string]bool, len(all))
	for _, m := range all {
		menus[m.MenuCode] = m
		selected[m.MenuCode] = m.Status == Enabled
	}
	return buildMenuTreeNodes(menus, selected), nil
}

// SetMenuPermissions 全量覆盖指定菜单与功能权限的关联；关联集合未变化时不递增元数据版本。
func (a *Admin) SetMenuPermissions(ctx context.Context, appCode, menuCode string, permCodes []string) error {
	if !validateCode(menuCode) {
		return fmt.Errorf("%w: menu_code", ErrInvalid)
	}
	if err := validateCodeSlice(permCodes, "permission_code", validateCode); err != nil {
		return err
	}
	return a.writeMetaIfChanged(ctx, appCode, func(tx storeTx, _ appRuntime) (bool, error) {
		return replaceEntityLinks(
			permCodes,
			"permission",
			func() error { _, err := tx.GetMenu(ctx, appCode, menuCode); return err },
			func(codes []string) (map[string]bool, error) {
				return tx.ListExistingPermissionCodes(ctx, appCode, codes)
			},
			func() ([]string, error) { return tx.ListMenuPermissions(ctx, appCode, menuCode) },
			func(codes []string) error {
				return tx.ReplaceMenusPermissions(ctx, appCode, map[string][]string{menuCode: codes})
			},
		)
	})
}

// GetMenuPermissions 读取指定菜单关联的功能权限 code 列表。
func (a *Admin) GetMenuPermissions(ctx context.Context, appCode, menuCode string) ([]string, error) {
	if !validateAppCode(appCode) {
		return nil, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if !validateCode(menuCode) {
		return nil, fmt.Errorf("%w: menu_code", ErrInvalid)
	}
	return a.client.store.ListMenuPermissions(ctx, appCode, menuCode)
}

// ListMenuPermissions 批量读取应用下全部菜单与功能权限的关联（按 menu_code、permission_code 升序）。
func (a *Admin) ListMenuPermissions(ctx context.Context, appCode string) ([]MenuPermission, error) {
	if !validateAppCode(appCode) {
		return nil, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	return a.client.store.ListAllMenuPermissions(ctx, appCode)
}

func validateMenuInput(input *UpdateMenuInput, defaultSt bool) error {
	trimmed := bytes.TrimSpace(input.Meta)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		input.Meta = nil
	} else {
		if len(trimmed) > MaxMenuMetaBytes {
			return fmt.Errorf("%w: menu meta exceeds %d bytes", ErrInvalid, MaxMenuMetaBytes)
		}
		if trimmed[0] != '{' || !utf8.Valid(trimmed) || !json.Valid(trimmed) {
			return fmt.Errorf("%w: menu meta must be a JSON object", ErrInvalid)
		}
		input.Meta = MenuMetaJSON(trimmed)
	}
	if !validateCode(input.MenuCode) {
		return fmt.Errorf("%w: menu_code", ErrInvalid)
	}
	if input.ParentCode != "" && !validateCode(input.ParentCode) {
		return fmt.Errorf("%w: parent_code", ErrInvalid)
	}
	if !normalizeName(&input.MenuName, 128) {
		return fmt.Errorf("%w: menu_name", ErrInvalid)
	}
	if !validateSortOrder(input.SortOrder) {
		return fmt.Errorf("%w: sort_order", ErrInvalid)
	}
	if defaultSt {
		return defaultStatus(&input.Status)
	}
	return optionalStatus(input.Status)
}

func validateMenuParent(ctx context.Context, tx storeReader, appCode, menuCode, parentCode string) error {
	return validateTreeParent(menuCode, parentCode, func() (map[string]string, error) {
		return tx.ListMenuParents(ctx, appCode)
	})
}

func (a *Admin) putMenu(ctx context.Context, appCode string, input UpdateMenuInput, create bool) error {
	if err := validateMenuInput(&input, create); err != nil {
		return err
	}
	return a.writeMetaIfChanged(ctx, appCode, func(tx storeTx, _ appRuntime) (bool, error) {
		if create {
			if err := validateMenuParent(ctx, tx, appCode, input.MenuCode, input.ParentCode); err != nil {
				return false, err
			}
			return true, tx.CreateMenu(ctx, appCode, CreateMenuInput(input))
		}
		old, err := tx.GetMenu(ctx, appCode, input.MenuCode)
		if err != nil {
			return false, err
		}
		if input.Status == "" {
			input.Status = old.Status
		}
		if !menuChanged(old, input) {
			return false, nil
		}
		if old.ParentCode != input.ParentCode {
			if err := validateMenuParent(ctx, tx, appCode, input.MenuCode, input.ParentCode); err != nil {
				return false, err
			}
		}
		return true, tx.UpdateMenu(ctx, appCode, input)
	})
}
