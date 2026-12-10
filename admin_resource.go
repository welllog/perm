package perm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"unicode/utf8"
)

// CreateResource 为功能权限挂载附属资源，并对 API 资源校验路由合法性与冲突。
func (a *Admin) CreateResource(ctx context.Context, appCode string, input CreateResourceInput) error {
	return a.putResource(ctx, appCode, UpdateResourceInput(input), true)
}

// UpdateResource 更新附属资源元数据与状态；资源业务键不可变，Status 为空时保持原状态不变。
func (a *Admin) UpdateResource(ctx context.Context, appCode string, input UpdateResourceInput) error {
	return a.putResource(ctx, appCode, input, false)
}

// DeleteResource 移除附属资源；若为字段资源则同步清理字段授权记录；资源不存在时返回 ErrNotFound。
func (a *Admin) DeleteResource(ctx context.Context, appCode string, key ResourceKey) error {
	if err := validateResourceKey(key); err != nil {
		return err
	}
	return a.writeMeta(ctx, appCode, func(tx storeTx, _ appRuntime) error {
		if _, err := tx.GetResource(ctx, appCode, key); err != nil {
			return err
		}
		if err := tx.DeleteResource(ctx, appCode, key); err != nil {
			return err
		}
		if key.ResourceType == Field {
			return tx.DeleteFieldResourceGrants(ctx, appCode, key.PermissionCode, key.ResourceKey)
		}
		return nil
	})
}

// SetResourceStatus 启停指定附属资源；仅状态实际发生变化时递增元数据版本。
func (a *Admin) SetResourceStatus(ctx context.Context, appCode string, key ResourceKey, status Status) error {
	if err := validateResourceKey(key); err != nil {
		return err
	}
	if status != Enabled && status != Disabled {
		return fmt.Errorf("%w: status", ErrInvalid)
	}
	return a.writeMetaIfChanged(ctx, appCode, func(tx storeTx, _ appRuntime) (bool, error) {
		old, err := tx.GetResource(ctx, appCode, key)
		if err != nil {
			return false, err
		}
		if old.Status == status {
			return false, nil
		}
		return true, tx.UpdateResourceStatus(ctx, appCode, key, status)
	})
}

// GetResource 读取指定权限下的单个附属资源定义。
func (a *Admin) GetResource(ctx context.Context, appCode string, key ResourceKey) (Resource, error) {
	if !validateAppCode(appCode) {
		return Resource{}, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if err := validateResourceKey(key); err != nil {
		return Resource{}, err
	}
	return a.client.store.GetResource(ctx, appCode, key)
}

// ListResources 查询指定权限下的全部附属资源（含禁用项）。
func (a *Admin) ListResources(ctx context.Context, appCode, permCode string) ([]Resource, error) {
	if !validateAppCode(appCode) {
		return nil, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if !validateCode(permCode) {
		return nil, fmt.Errorf("%w: permission_code", ErrInvalid)
	}
	return a.client.store.ListResources(ctx, appCode, ResourceFilter{PermissionCode: permCode})
}

// ListAppResources 按条件批量查询应用下的附属资源（按 permission_code、resource_type、resource_key 升序）。
func (a *Admin) ListAppResources(ctx context.Context, appCode string, filter ResourceFilter) ([]Resource, error) {
	if !validateAppCode(appCode) {
		return nil, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if filter.PermissionCode != "" && !validateCode(filter.PermissionCode) {
		return nil, fmt.Errorf("%w: permission_code", ErrInvalid)
	}
	if filter.ResourceType != "" && filter.ResourceType != API && filter.ResourceType != Button && filter.ResourceType != Field {
		return nil, fmt.Errorf("%w: resource_type", ErrInvalid)
	}
	return a.client.store.ListResources(ctx, appCode, filter)
}

func (a *Admin) putResource(ctx context.Context, appCode string, input UpdateResourceInput, create bool) error {
	if err := validateResourceInput(&input, create); err != nil {
		return err
	}
	return a.writeMetaIfChanged(ctx, appCode, func(tx storeTx, _ appRuntime) (bool, error) {
		if _, err := tx.GetPermission(ctx, appCode, input.PermissionCode); err != nil {
			return false, err
		}
		if !create {
			key := ResourceKey{
				PermissionCode: input.PermissionCode,
				ResourceType:   input.ResourceType,
				ResourceKey:    input.ResourceKey,
			}
			old, err := tx.GetResource(ctx, appCode, key)
			if err != nil {
				return false, err
			}
			if input.Status == "" {
				input.Status = old.Status
			}
			if !resourceChanged(old, input) {
				return false, nil
			}
			return true, tx.UpdateResource(ctx, appCode, input)
		}

		if input.ResourceType == API {
			if err := validateNewAPIRoute(ctx, tx, appCode, input); err != nil {
				return false, err
			}
		}
		return true, tx.CreateResource(ctx, appCode, CreateResourceInput(input))
	})
}

func validateNewAPIRoute(ctx context.Context, tx storeReader, appCode string, input UpdateResourceInput) error {
	existingRoutes, err := tx.ListAPIRoutesRuntime(ctx, appCode)
	if err != nil {
		return err
	}
	newEntry := routeEntry{
		PermissionCode: input.PermissionCode,
		Key:            input.ResourceKey,
		Status:         input.Status,
	}
	if slices.ContainsFunc(existingRoutes, func(rt apiRouteRuntime) bool { return rt.ResourceKey == input.ResourceKey }) {
		// 相同路由模板已存在（可能挂载在其他权限），只需验证自身语法合法性，免全量重建 mux；
		// 若同一权限重复创建，后续 CreateResource 会触发 ErrAlreadyExists。
		_, err = buildRouteEntries([]routeEntry{newEntry})
		return err
	}
	entries := make([]routeEntry, 0, len(existingRoutes)+1)
	for _, rt := range existingRoutes {
		entries = append(entries, routeEntry{
			PermissionCode: rt.PermissionCode,
			Key:            rt.ResourceKey,
			Status:         rt.Status,
		})
	}
	entries = append(entries, newEntry)
	_, err = buildRouteEntries(entries)
	return err
}

func validateResourceKey(key ResourceKey) error {
	if !validateCode(key.PermissionCode) {
		return fmt.Errorf("%w: permission_code", ErrInvalid)
	}
	switch key.ResourceType {
	case API:
		// 与 Button/Field 分支一致：拒绝首尾空白（MySQL PAD SPACE 下 'x' 与 'x ' 视为相同，会误改/误删他人资源键）。
		if !validateIdentifier(key.ResourceKey, 255) {
			return fmt.Errorf("%w: resource_key", ErrInvalid)
		}
	case Button:
		if !validateIdentifier(key.ResourceKey, 255) {
			return fmt.Errorf("%w: resource_key", ErrInvalid)
		}
	case Field:
		if !validateIdentifier(key.ResourceKey, 64) {
			return fmt.Errorf("%w: field_code", ErrInvalid)
		}
	default:
		return fmt.Errorf("%w: resource_type", ErrInvalid)
	}
	return nil
}

func validateResourceInput(input *UpdateResourceInput, defaultSt bool) error {
	trimmed := bytes.TrimSpace(input.MetaInfo)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		input.MetaInfo = nil
	} else {
		if len(trimmed) > MaxResourceMetaBytes {
			return fmt.Errorf("%w: resource metadata exceeds %d bytes", ErrInvalid, MaxResourceMetaBytes)
		}
		if !utf8.Valid(trimmed) || !json.Valid(trimmed) {
			return fmt.Errorf("%w: resource metadata JSON", ErrInvalid)
		}
		input.MetaInfo = ResourceMetaJSON(trimmed)
	}
	if err := validateResourceKey(ResourceKey{
		PermissionCode: input.PermissionCode,
		ResourceType:   input.ResourceType,
		ResourceKey:    input.ResourceKey,
	}); err != nil {
		return err
	}
	if !validateText(input.Description, 512) {
		return fmt.Errorf("%w: description", ErrInvalid)
	}
	if defaultSt {
		return defaultStatus(&input.Status)
	}
	return optionalStatus(input.Status)
}
