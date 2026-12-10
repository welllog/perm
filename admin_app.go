package perm

import (
	"context"
	"errors"
	"fmt"
)

// CreateApp 创建应用，初始化序号与元数据版本。
func (a *Admin) CreateApp(ctx context.Context, input CreateAppInput) error {
	if err := validateCreateApp(&input); err != nil {
		return err
	}
	err := a.client.store.Transaction(ctx, func(tx storeTx) error {
		return tx.CreateApp(ctx, input)
	})
	if err != nil {
		return err
	}
	return a.syncAfterCommit(ctx, input.AppCode, 1, nil)
}

// UpdateApp 更新应用名称和状态；Status 为空时保持原状态不变，仅在 Status 实际变化时才递增元数据版本。
func (a *Admin) UpdateApp(ctx context.Context, appCode string, input UpdateAppInput) error {
	if err := validateUpdateApp(appCode, &input); err != nil {
		return err
	}
	return a.writeTx(ctx, appCode, func(tx storeTx) (uint64, []string, error) {
		if input.Status == "" {
			return 0, nil, tx.UpdateApp(ctx, appCode, input, false)
		}
		appMeta, err := tx.LockApp(ctx, appCode)
		if err != nil {
			return 0, nil, err
		}
		statusChanged := appMeta.Status != input.Status
		if !statusChanged && appMeta.AppName == input.AppName {
			return 0, nil, nil
		}
		if err := tx.UpdateApp(ctx, appCode, input, statusChanged); err != nil {
			return 0, nil, err
		}
		if statusChanged {
			return appMeta.Revision + 1, nil, nil
		}
		return 0, nil, nil
	})
}

// SetAppStatus 启停应用；仅状态实际发生变化时递增元数据版本。
func (a *Admin) SetAppStatus(ctx context.Context, appCode string, status Status) error {
	if status != Enabled && status != Disabled {
		return fmt.Errorf("%w: status", ErrInvalid)
	}
	return a.writeTx(ctx, appCode, func(tx storeTx) (uint64, []string, error) {
		appMeta, err := tx.LockApp(ctx, appCode)
		if err != nil {
			return 0, nil, err
		}
		if appMeta.Status == status {
			return 0, nil, nil
		}
		if err := tx.UpdateAppStatus(ctx, appCode, status); err != nil {
			return 0, nil, err
		}
		return appMeta.Revision + 1, nil, nil
	})
}

// DeleteApp 删除应用；默认存在任一角色、权限、菜单、数据规则、主体配置或授权时返回 ErrProtected；
// Force 为 true 时原子级联清理全部关联表数据，并失效本机 L1 与分布式 L2 缓存。
// 注意：Force 删除面向中小规模应用；若存在大规模在线流量，建议先 SetAppStatus(Disabled) 立即阻断访问；
// 若后续计划复用同一 appCode 重建应用，请先确保完成 *CacheSyncError 补偿且等待超过 LocalCacheTTL。
func (a *Admin) DeleteApp(ctx context.Context, appCode string, opts DeleteOptions) error {
	if !validateAppCode(appCode) {
		return fmt.Errorf("%w: app_code", ErrInvalid)
	}
	var deleteKeys []string
	err := a.client.store.Transaction(ctx, func(tx storeTx) error {
		if _, err := tx.LockApp(ctx, appCode); err != nil {
			return err
		}
		if !opts.Force {
			hasDefs, err := tx.HasAppDefinitions(ctx, appCode)
			if err != nil {
				return err
			}
			if hasDefs {
				return ErrProtected
			}
		}
		var userIDs, grantSubjects, roleCodes []string
		if opts.Force && a.client.cache != nil {
			var err error
			userIDs, grantSubjects, roleCodes, err = tx.ListAppCacheSubjects(ctx, appCode)
			if err != nil {
				return err
			}
		}
		if err := tx.DeleteAppCascade(ctx, appCode); err != nil {
			return err
		}
		if a.client.cache != nil {
			otherKeys := make([]string, 0, len(userIDs)+len(grantSubjects)+len(roleCodes))
			otherKeys = append(otherKeys, cacheKeysRoles(appCode, roleCodes)...)
			otherKeys = append(otherKeys, cacheKeysUserRoles(appCode, userIDs)...)
			otherKeys = append(otherKeys, cacheKeysSubjectGrants(appCode, grantSubjects)...)
			otherKeys = uniqueSortedInPlace(otherKeys)
			// 务必将 ver:{appCode} 置于首位优先删除，避免大批量删键超时导致版本键滞留、他节点继续命中 L1。
			deleteKeys = make([]string, 0, 1+len(otherKeys))
			deleteKeys = append(deleteKeys, cacheKeyVersion(appCode))
			deleteKeys = append(deleteKeys, otherKeys...)
		}
		return nil
	})
	if err != nil {
		return err
	}
	a.client.runtime.evictLocalCache(appCode)
	return a.syncAfterCommit(ctx, appCode, 0, deleteKeys)
}

// ListApps 分页查询应用列表。
func (a *Admin) ListApps(ctx context.Context, opts PageOptions) (Page[App], error) {
	opts = normalizePageOptions(opts)
	return a.client.store.ListApps(ctx, opts.Offset, opts.Limit, opts.IncludeDisabled)
}

// GetApp 读取应用定义。
func (a *Admin) GetApp(ctx context.Context, appCode string) (App, error) {
	if !validateAppCode(appCode) {
		return App{}, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	return a.client.store.GetApp(ctx, appCode)
}

// BumpRevision 显式递增应用元数据版本并发布到分布式缓存，用于强制全集群节点刷新该应用的 L1 元数据缓存。
// 该操作不会清理 L2 用户角色（ur:）、角色状态（role:）与主体授权位图（gr:）缓存；若数据库已提交但缓存发布失败，返回新版本号与 *CacheSyncError。
func (a *Admin) BumpRevision(ctx context.Context, appCode string) (uint64, error) {
	var rev uint64
	err := a.writeTx(ctx, appCode, func(tx storeTx) (uint64, []string, error) {
		appMeta, err := tx.LockApp(ctx, appCode)
		if err != nil {
			return 0, nil, err
		}
		if err := tx.IncrementAppRevision(ctx, appCode); err != nil {
			return 0, nil, err
		}
		rev = appMeta.Revision + 1
		return rev, nil, nil
	})
	return rev, err
}

// SetSubjectType 设置主体类型的授权贡献类别；未配置类型默认为 QUALIFIED；值未变化时不递增元数据版本。
// 当切换为 PRINCIPAL 时，在同事务内自动清理该主体类型下的存量功能授权记录并在提交后失效受影响主体的 gr: 缓存。
func (a *Admin) SetSubjectType(ctx context.Context, appCode string, input SubjectTypeInput) error {
	if !validateSubjectType(input.SubjectType) {
		return fmt.Errorf("%w: subject_type", ErrInvalid)
	}
	if input.Contributor != Qualified && input.Contributor != Principal {
		return fmt.Errorf("%w: contributor", ErrInvalid)
	}
	return a.writeTx(ctx, appCode, func(tx storeTx) (uint64, []string, error) {
		appMeta, err := tx.LockApp(ctx, appCode)
		if err != nil {
			return 0, nil, err
		}
		old, err := tx.GetSubjectType(ctx, appCode, input.SubjectType)
		if err == nil && old.Contributor == input.Contributor {
			return 0, nil, nil
		}
		if err != nil && !errors.Is(err, ErrNotFound) {
			return 0, nil, err
		}
		if err := tx.UpsertSubjectTypes(ctx, appCode, []SubjectTypeInput{input}); err != nil {
			return 0, nil, err
		}
		var deleteKeys []string
		if input.Contributor == Principal {
			purged, err := tx.PurgeSubjectTypesFunctionalGrants(ctx, appCode, []string{input.SubjectType}, a.client.cache != nil)
			if err != nil {
				return 0, nil, err
			}
			deleteKeys = uniqueSortedInPlace(cacheKeysSubjectGrants(appCode, purged))
		}
		if err := tx.IncrementAppRevision(ctx, appCode); err != nil {
			return 0, nil, err
		}
		return appMeta.Revision + 1, deleteKeys, nil
	})
}

// DeleteSubjectType 删除显式主体类别配置，恢复为默认 QUALIFIED；记录不存在时幂等返回且不递增元数据版本。
func (a *Admin) DeleteSubjectType(ctx context.Context, appCode, subjectType string) error {
	if !validateSubjectType(subjectType) {
		return fmt.Errorf("%w: subject_type", ErrInvalid)
	}
	return a.writeMetaIfChanged(ctx, appCode, func(tx storeTx, _ appRuntime) (bool, error) {
		if _, err := tx.GetSubjectType(ctx, appCode, subjectType); err != nil {
			if errors.Is(err, ErrNotFound) {
				return false, nil
			}
			return false, err
		}
		return true, tx.DeleteSubjectTypes(ctx, appCode, []string{subjectType})
	})
}

// ListSubjectTypes 查询显式配置的主体类型列表。
func (a *Admin) ListSubjectTypes(ctx context.Context, appCode string) ([]SubjectType, error) {
	if !validateAppCode(appCode) {
		return nil, fmt.Errorf("%w: app_code", ErrInvalid)
	}
	return a.client.store.ListSubjectTypes(ctx, appCode)
}

func validateCreateApp(input *CreateAppInput) error {
	if !validateAppCode(input.AppCode) {
		return fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if !normalizeName(&input.AppName, 128) {
		return fmt.Errorf("%w: app_name", ErrInvalid)
	}
	return defaultStatus(&input.Status)
}

func validateUpdateApp(appCode string, input *UpdateAppInput) error {
	if !validateAppCode(appCode) {
		return fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if !normalizeName(&input.AppName, 128) {
		return fmt.Errorf("%w: app_name", ErrInvalid)
	}
	return optionalStatus(input.Status)
}
