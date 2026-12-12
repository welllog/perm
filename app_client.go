package perm

import (
	"context"
	"errors"
	"fmt"
	"io"
)

// AppClient 是绑定了固定 appCode 的单应用视图，避免多处业务代码重复传递 appCode。
type AppClient struct {
	client  *Client
	appCode string
}

// AppCode 返回当前视图绑定的应用编码。
func (a *AppClient) AppCode() string { return a.appCode }

// Admin 返回绑定了当前应用的控制平面视图。
func (a *AppClient) Admin() *AppAdmin {
	return &AppAdmin{admin: a.client.Admin(), appCode: a.appCode}
}

// Runtime 返回绑定了当前应用的运行时平面视图。
func (a *AppClient) Runtime() *AppRuntime {
	return &AppRuntime{runtime: a.client.Runtime(), appCode: a.appCode}
}

// SyncCache 将数据库中的应用最新版本补发（或失效）到分布式缓存。
func (a *AppClient) SyncCache(ctx context.Context) error {
	return a.client.SyncCache(ctx, a.appCode)
}

// RecoverCacheSync 对当前应用的 *CacheSyncError 执行标准补偿恢复；跨应用错误返回 ErrInvalid。
func (a *AppClient) RecoverCacheSync(ctx context.Context, err error) error {
	if a == nil || a.client == nil {
		return fmt.Errorf("%w: app client is nil", ErrInvalid)
	}
	if err == nil {
		return nil
	}
	var syncErr *CacheSyncError
	if !errors.As(err, &syncErr) || syncErr == nil {
		return err
	}
	if !validateAppCode(a.appCode) {
		return fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if syncErr.AppCode != a.appCode {
		return fmt.Errorf("%w: cache sync error belongs to app %q, not %q", ErrInvalid, syncErr.AppCode, a.appCode)
	}
	return a.client.RecoverCacheSync(ctx, err)
}

// InvalidateUserRolesCache 主动清理当前应用下若干用户的角色列表分布式缓存。
func (a *AppClient) InvalidateUserRolesCache(ctx context.Context, userIDs ...string) error {
	return a.client.InvalidateUserRolesCache(ctx, a.appCode, userIDs...)
}

// InvalidateSubjectGrantsCache 主动清理当前应用下若干主体的功能授权位图分布式缓存。
func (a *AppClient) InvalidateSubjectGrantsCache(ctx context.Context, subjects ...Subject) error {
	return a.client.InvalidateSubjectGrantsCache(ctx, a.appCode, subjects...)
}

// InvalidateRolesCache 主动清理当前应用下若干角色的状态定义分布式缓存。
func (a *AppClient) InvalidateRolesCache(ctx context.Context, roleCodes ...string) error {
	return a.client.InvalidateRolesCache(ctx, a.appCode, roleCodes...)
}

// AppAdmin 是绑定固定 appCode 的控制平面视图。
type AppAdmin struct {
	admin   *Admin
	appCode string
}

// AppCode 返回当前控制平面视图绑定的应用编码。
func (a *AppAdmin) AppCode() string { return a.appCode }

// Get 读取当前应用定义。
func (a *AppAdmin) Get(ctx context.Context) (App, error) {
	return a.admin.GetApp(ctx, a.appCode)
}

// Update 更新当前应用名称和状态。
func (a *AppAdmin) Update(ctx context.Context, input UpdateAppInput) error {
	return a.admin.UpdateApp(ctx, a.appCode, input)
}

// SetStatus 启停当前应用。
func (a *AppAdmin) SetStatus(ctx context.Context, status Status) error {
	return a.admin.SetAppStatus(ctx, a.appCode, status)
}

// Delete 删除当前应用。
func (a *AppAdmin) Delete(ctx context.Context, opts DeleteOptions) error {
	return a.admin.DeleteApp(ctx, a.appCode, opts)
}

// BumpRevision 显式递增当前应用元数据版本并同步到分布式缓存。
func (a *AppAdmin) BumpRevision(ctx context.Context) (uint64, error) {
	return a.admin.BumpRevision(ctx, a.appCode)
}

// SetSubjectType 设置主体类型的授权贡献类别。
func (a *AppAdmin) SetSubjectType(ctx context.Context, input SubjectTypeInput) error {
	return a.admin.SetSubjectType(ctx, a.appCode, input)
}

// DeleteSubjectType 删除显式主体类别配置，恢复为默认 QUALIFIED。
func (a *AppAdmin) DeleteSubjectType(ctx context.Context, subjectType string) error {
	return a.admin.DeleteSubjectType(ctx, a.appCode, subjectType)
}

// ListSubjectTypes 查询显式配置的主体类型列表。
func (a *AppAdmin) ListSubjectTypes(ctx context.Context) ([]SubjectType, error) {
	return a.admin.ListSubjectTypes(ctx, a.appCode)
}

// CreateRole 创建内置角色。
func (a *AppAdmin) CreateRole(ctx context.Context, input CreateRoleInput) error {
	return a.admin.CreateRole(ctx, a.appCode, input)
}

// UpdateRole 更新角色名称、描述和状态。
func (a *AppAdmin) UpdateRole(ctx context.Context, input UpdateRoleInput) error {
	return a.admin.UpdateRole(ctx, a.appCode, input)
}

// SetRoleStatus 启停角色。
func (a *AppAdmin) SetRoleStatus(ctx context.Context, roleCode string, status Status) error {
	return a.admin.SetRoleStatus(ctx, a.appCode, roleCode, status)
}

// DeleteRole 删除角色。
func (a *AppAdmin) DeleteRole(ctx context.Context, roleCode string, opts DeleteOptions) error {
	return a.admin.DeleteRole(ctx, a.appCode, roleCode, opts)
}

// GetRole 读取单个角色定义。
func (a *AppAdmin) GetRole(ctx context.Context, roleCode string) (RoleInfo, error) {
	return a.admin.GetRole(ctx, a.appCode, roleCode)
}

// ListRoles 按条件分页查询角色。
func (a *AppAdmin) ListRoles(ctx context.Context, opts RoleListOptions) (Page[RoleInfo], error) {
	return a.admin.ListRoles(ctx, a.appCode, opts)
}

// ListRoleBriefs 查询角色简要信息列表。
func (a *AppAdmin) ListRoleBriefs(ctx context.Context, includeDisabled bool) ([]RoleBrief, error) {
	return a.admin.ListRoleBriefs(ctx, a.appCode, includeDisabled)
}

// CreatePermissionGroup 创建功能权限分组。
func (a *AppAdmin) CreatePermissionGroup(ctx context.Context, input CreatePermissionGroupInput) error {
	return a.admin.CreatePermissionGroup(ctx, a.appCode, input)
}

// UpdatePermissionGroup 更新功能权限分组。
func (a *AppAdmin) UpdatePermissionGroup(ctx context.Context, input UpdatePermissionGroupInput) error {
	return a.admin.UpdatePermissionGroup(ctx, a.appCode, input)
}

// DeletePermissionGroup 删除功能权限分组并将关联权限的 group_code 置空。
func (a *AppAdmin) DeletePermissionGroup(ctx context.Context, groupCode string) error {
	return a.admin.DeletePermissionGroup(ctx, a.appCode, groupCode)
}

// GetPermissionGroup 读取单个权限分组定义。
func (a *AppAdmin) GetPermissionGroup(ctx context.Context, groupCode string) (PermissionGroup, error) {
	return a.admin.GetPermissionGroup(ctx, a.appCode, groupCode)
}

// ListPermissionGroups 返回应用下全部权限分组定义。
func (a *AppAdmin) ListPermissionGroups(ctx context.Context) ([]PermissionGroup, error) {
	return a.admin.ListPermissionGroups(ctx, a.appCode)
}

// CreatePermission 创建单个功能权限。
func (a *AppAdmin) CreatePermission(ctx context.Context, input CreatePermissionInput) error {
	return a.admin.CreatePermission(ctx, a.appCode, input)
}

// CreatePermissions 批量创建功能权限。
func (a *AppAdmin) CreatePermissions(ctx context.Context, inputs []CreatePermissionInput) error {
	return a.admin.CreatePermissions(ctx, a.appCode, inputs)
}

// UpdatePermission 更新权限定义。
func (a *AppAdmin) UpdatePermission(ctx context.Context, input UpdatePermissionInput) error {
	return a.admin.UpdatePermission(ctx, a.appCode, input)
}

// SetPermissionStatus 启停单个权限。
func (a *AppAdmin) SetPermissionStatus(ctx context.Context, permCode string, status Status) error {
	return a.admin.SetPermissionStatus(ctx, a.appCode, permCode, status)
}

// DeletePermission 删除权限。
func (a *AppAdmin) DeletePermission(ctx context.Context, permCode string) error {
	return a.admin.DeletePermission(ctx, a.appCode, permCode)
}

// GetPermission 读取单个权限定义。
func (a *AppAdmin) GetPermission(ctx context.Context, permCode string) (Permission, error) {
	return a.admin.GetPermission(ctx, a.appCode, permCode)
}

// ListPermissions 返回应用下权限定义；includeDisabled 为 false 时仅返回启用项，为 true 时包含禁用项。
func (a *AppAdmin) ListPermissions(ctx context.Context, includeDisabled bool) ([]Permission, error) {
	return a.admin.ListPermissions(ctx, a.appCode, includeDisabled)
}

// GetPermissionGroupView 返回管理端两级权限分组视图。
func (a *AppAdmin) GetPermissionGroupView(ctx context.Context) ([]PermissionGroupView, error) {
	return a.admin.GetPermissionGroupView(ctx, a.appCode)
}

// GetMenuPermissionTree 返回管理端多级菜单权限树视图。
func (a *AppAdmin) GetMenuPermissionTree(ctx context.Context) ([]*MenuPermissionNode, error) {
	return a.admin.GetMenuPermissionTree(ctx, a.appCode)
}

// CreateResource 为功能权限挂载附属资源。
func (a *AppAdmin) CreateResource(ctx context.Context, input CreateResourceInput) error {
	return a.admin.CreateResource(ctx, a.appCode, input)
}

// UpdateResource 更新附属资源元数据与状态。
func (a *AppAdmin) UpdateResource(ctx context.Context, input UpdateResourceInput) error {
	return a.admin.UpdateResource(ctx, a.appCode, input)
}

// DeleteResource 移除附属资源。
func (a *AppAdmin) DeleteResource(ctx context.Context, key ResourceKey) error {
	return a.admin.DeleteResource(ctx, a.appCode, key)
}

// SetResourceStatus 启停指定附属资源。
func (a *AppAdmin) SetResourceStatus(ctx context.Context, key ResourceKey, status Status) error {
	return a.admin.SetResourceStatus(ctx, a.appCode, key, status)
}

// GetResource 读取指定权限下的单个附属资源定义。
func (a *AppAdmin) GetResource(ctx context.Context, key ResourceKey) (Resource, error) {
	return a.admin.GetResource(ctx, a.appCode, key)
}

// ListResources 查询指定权限下的全部附属资源。
func (a *AppAdmin) ListResources(ctx context.Context, permCode string) ([]Resource, error) {
	return a.admin.ListResources(ctx, a.appCode, permCode)
}

// ListAppResources 按条件批量查询当前应用下的附属资源。
func (a *AppAdmin) ListAppResources(ctx context.Context, filter ResourceFilter) ([]Resource, error) {
	return a.admin.ListAppResources(ctx, a.appCode, filter)
}

// CreateMenu 创建菜单节点。
func (a *AppAdmin) CreateMenu(ctx context.Context, input CreateMenuInput) error {
	return a.admin.CreateMenu(ctx, a.appCode, input)
}

// UpdateMenu 更新菜单节点配置。
func (a *AppAdmin) UpdateMenu(ctx context.Context, input UpdateMenuInput) error {
	return a.admin.UpdateMenu(ctx, a.appCode, input)
}

// MoveMenu 调整菜单父级与排序。
func (a *AppAdmin) MoveMenu(ctx context.Context, menuCode, parentCode string, sortOrder int) error {
	return a.admin.MoveMenu(ctx, a.appCode, menuCode, parentCode, sortOrder)
}

// SetMenuStatus 启停菜单。
func (a *AppAdmin) SetMenuStatus(ctx context.Context, menuCode string, status Status) error {
	return a.admin.SetMenuStatus(ctx, a.appCode, menuCode, status)
}

// DeleteMenu 删除菜单。
func (a *AppAdmin) DeleteMenu(ctx context.Context, menuCode string, opts DeleteOptions) error {
	return a.admin.DeleteMenu(ctx, a.appCode, menuCode, opts)
}

// GetMenu 读取单个菜单节点定义。
func (a *AppAdmin) GetMenu(ctx context.Context, menuCode string) (Menu, error) {
	return a.admin.GetMenu(ctx, a.appCode, menuCode)
}

// ListMenus 返回应用下菜单定义；includeDisabled 为 false 时仅返回启用项，为 true 时包含禁用项。
func (a *AppAdmin) ListMenus(ctx context.Context, includeDisabled bool) ([]Menu, error) {
	return a.admin.ListMenus(ctx, a.appCode, includeDisabled)
}

// GetMenuTree 返回管理端启用的菜单树。
func (a *AppAdmin) GetMenuTree(ctx context.Context) ([]*MenuNode, error) {
	return a.admin.GetMenuTree(ctx, a.appCode)
}

// SetMenuPermissions 全量覆盖指定菜单与功能权限的关联。
func (a *AppAdmin) SetMenuPermissions(ctx context.Context, menuCode string, permCodes []string) error {
	return a.admin.SetMenuPermissions(ctx, a.appCode, menuCode, permCodes)
}

// GetMenuPermissions 读取指定菜单关联的功能权限 code 列表。
func (a *AppAdmin) GetMenuPermissions(ctx context.Context, menuCode string) ([]string, error) {
	return a.admin.GetMenuPermissions(ctx, a.appCode, menuCode)
}

// ListMenuPermissions 批量读取应用下全部菜单与功能权限的关联。
func (a *AppAdmin) ListMenuPermissions(ctx context.Context) ([]MenuPermission, error) {
	return a.admin.ListMenuPermissions(ctx, a.appCode)
}

// CreateDataRule 创建数据权限规则。
func (a *AppAdmin) CreateDataRule(ctx context.Context, input CreateDataRuleInput) error {
	return a.admin.CreateDataRule(ctx, a.appCode, input)
}

// UpdateDataRule 更新数据权限规则定义。
func (a *AppAdmin) UpdateDataRule(ctx context.Context, input UpdateDataRuleInput) error {
	return a.admin.UpdateDataRule(ctx, a.appCode, input)
}

// SetDataRuleStatus 启停数据权限规则。
func (a *AppAdmin) SetDataRuleStatus(ctx context.Context, ruleCode string, status Status) error {
	return a.admin.SetDataRuleStatus(ctx, a.appCode, ruleCode, status)
}

// DeleteDataRule 删除数据规则。
func (a *AppAdmin) DeleteDataRule(ctx context.Context, ruleCode string) error {
	return a.admin.DeleteDataRule(ctx, a.appCode, ruleCode)
}

// GetDataRule 读取单条数据权限规则定义。
func (a *AppAdmin) GetDataRule(ctx context.Context, ruleCode string) (DataRule, error) {
	return a.admin.GetDataRule(ctx, a.appCode, ruleCode)
}

// ListDataRules 返回应用下数据规则定义；includeDisabled 为 false 时仅返回启用项，为 true 时包含禁用项。
func (a *AppAdmin) ListDataRules(ctx context.Context, includeDisabled bool) ([]DataRule, error) {
	return a.admin.ListDataRules(ctx, a.appCode, includeDisabled)
}

// SetPermissionDataRules 全量覆盖功能权限与数据规则的关联。
func (a *AppAdmin) SetPermissionDataRules(ctx context.Context, permCode string, ruleCodes []string) error {
	return a.admin.SetPermissionDataRules(ctx, a.appCode, permCode, ruleCodes)
}

// GetPermissionDataRules 读取功能权限关联的数据规则 code 列表。
func (a *AppAdmin) GetPermissionDataRules(ctx context.Context, permCode string) ([]string, error) {
	return a.admin.GetPermissionDataRules(ctx, a.appCode, permCode)
}

// ListPermissionDataRules 批量读取应用下全部功能权限与数据规则的关联。
func (a *AppAdmin) ListPermissionDataRules(ctx context.Context) ([]PermissionDataRule, error) {
	return a.admin.ListPermissionDataRules(ctx, a.appCode)
}

// SetUserRoles 全量覆盖用户绑定的角色。
func (a *AppAdmin) SetUserRoles(ctx context.Context, userID string, roleCodes []string) error {
	return a.admin.SetUserRoles(ctx, a.appCode, userID, roleCodes)
}

// AddUserRoles 为用户增量绑定角色。
func (a *AppAdmin) AddUserRoles(ctx context.Context, userID string, roleCodes []string) error {
	return a.admin.AddUserRoles(ctx, a.appCode, userID, roleCodes)
}

// RemoveUserRoles 为用户增量解绑指定角色。
func (a *AppAdmin) RemoveUserRoles(ctx context.Context, userID string, roleCodes []string) error {
	return a.admin.RemoveUserRoles(ctx, a.appCode, userID, roleCodes)
}

// GetUserRoles 返回用户直接绑定的角色 code 列表。
func (a *AppAdmin) GetUserRoles(ctx context.Context, userID string) ([]string, error) {
	return a.admin.GetUserRoles(ctx, a.appCode, userID)
}

// ListUserRoles 按一批用户 ID 批量查询直接绑定的角色基础信息。
func (a *AppAdmin) ListUserRoles(ctx context.Context, userIDs []string) (map[string][]RoleBrief, error) {
	return a.admin.ListUserRoles(ctx, a.appCode, userIDs)
}

// PageRoleUsers 按角色反查绑定用户 ID。
func (a *AppAdmin) PageRoleUsers(ctx context.Context, roleCode string, opts PageOptions) (Page[string], error) {
	return a.admin.PageRoleUsers(ctx, a.appCode, roleCode, opts)
}

// ListRoleUserIDs 按角色全量反查绑定用户 ID。
func (a *AppAdmin) ListRoleUserIDs(ctx context.Context, roleCode string) ([]string, error) {
	return a.admin.ListRoleUserIDs(ctx, a.appCode, roleCode)
}

// AddRoleUsers 为指定角色批量增量绑定用户。
func (a *AppAdmin) AddRoleUsers(ctx context.Context, roleCode string, userIDs []string) error {
	return a.admin.AddRoleUsers(ctx, a.appCode, roleCode, userIDs)
}

// RemoveRoleUsers 为指定角色批量增量解绑用户。
func (a *AppAdmin) RemoveRoleUsers(ctx context.Context, roleCode string, userIDs []string) error {
	return a.admin.RemoveRoleUsers(ctx, a.appCode, roleCode, userIDs)
}

// SetPermissionGrants 全量覆盖主体功能授权。
func (a *AppAdmin) SetPermissionGrants(ctx context.Context, subject Subject, grants []Grant) error {
	return a.admin.SetPermissionGrants(ctx, a.appCode, subject, grants)
}

// AddPermissionGrants 增量新增或更新主体的功能授权。
func (a *AppAdmin) AddPermissionGrants(ctx context.Context, subject Subject, grants []Grant) error {
	return a.admin.AddPermissionGrants(ctx, a.appCode, subject, grants)
}

// RemovePermissionGrants 增量回收主体在指定权限上的功能授权。
func (a *AppAdmin) RemovePermissionGrants(ctx context.Context, subject Subject, permCodes []string) error {
	return a.admin.RemovePermissionGrants(ctx, a.appCode, subject, permCodes)
}

// GetPermissionGrants 读取主体直接绑定的功能授权；includeDisabled 为 false 时过滤已禁用权限的授权条目。
func (a *AppAdmin) GetPermissionGrants(ctx context.Context, subject Subject, includeDisabled bool) ([]Grant, error) {
	return a.admin.GetPermissionGrants(ctx, a.appCode, subject, includeDisabled)
}

// SetAllowPermissions 纯 ALLOW 场景的简化全量授权接口。
func (a *AppAdmin) SetAllowPermissions(ctx context.Context, subject Subject, permCodes []string) error {
	return a.admin.SetAllowPermissions(ctx, a.appCode, subject, permCodes)
}

// AddAllowPermissions 纯 ALLOW 场景的简化增量授权接口。
func (a *AppAdmin) AddAllowPermissions(ctx context.Context, subject Subject, permCodes []string) error {
	return a.admin.AddAllowPermissions(ctx, a.appCode, subject, permCodes)
}

// GetAllowPermissions 纯 ALLOW 场景的简化授权读取接口。
func (a *AppAdmin) GetAllowPermissions(ctx context.Context, subject Subject, includeDisabled bool) ([]string, error) {
	return a.admin.GetAllowPermissions(ctx, a.appCode, subject, includeDisabled)
}

// SetDataScopes 全量覆盖某主体在某数据规则下的数据范围配置。
func (a *AppAdmin) SetDataScopes(ctx context.Context, subject Subject, ruleCode string, scope DataScopeGrant) error {
	return a.admin.SetDataScopes(ctx, a.appCode, subject, ruleCode, scope)
}

// GetDataScopes 读取主体在某数据规则下直接配置的数据范围。
func (a *AppAdmin) GetDataScopes(ctx context.Context, subject Subject, ruleCode string) (DataScopeGrant, error) {
	return a.admin.GetDataScopes(ctx, a.appCode, subject, ruleCode)
}

// ListDataScopes 批量读取主体在当前应用下全部已配置的数据范围。
func (a *AppAdmin) ListDataScopes(ctx context.Context, subject Subject) (map[string]DataScopeGrant, error) {
	return a.admin.ListDataScopes(ctx, a.appCode, subject)
}

// SetFieldGrants 全量覆盖主体在某功能权限下的字段授权。
func (a *AppAdmin) SetFieldGrants(ctx context.Context, subject Subject, permCode string, grants FieldAccess) error {
	return a.admin.SetFieldGrants(ctx, a.appCode, subject, permCode, grants)
}

// GetFieldGrants 读取主体在某功能权限下直接配置的字段授权。
func (a *AppAdmin) GetFieldGrants(ctx context.Context, subject Subject, permCode string) (FieldAccess, error) {
	return a.admin.GetFieldGrants(ctx, a.appCode, subject, permCode)
}

// ListFieldGrants 批量读取主体在当前应用下全部已配置的字段授权。
func (a *AppAdmin) ListFieldGrants(ctx context.Context, subject Subject) (map[string]FieldAccess, error) {
	return a.admin.ListFieldGrants(ctx, a.appCode, subject)
}

// PurgeSubject 原子清理指定非角色主体在当前应用内的全部绑定与授权。
func (a *AppAdmin) PurgeSubject(ctx context.Context, subject Subject) error {
	return a.admin.PurgeSubject(ctx, a.appCode, subject)
}

// ImportConfig 导入当前应用的静态声明式配置结构体；若 cfg.App.AppCode 与当前应用编码不一致则返回 ErrInvalid。
func (a *AppAdmin) ImportConfig(ctx context.Context, cfg AppConfig, opts ImportOptions) error {
	if a == nil || a.admin == nil {
		return fmt.Errorf("%w: app admin is nil", ErrInvalid)
	}
	if !validateAppCode(a.appCode) {
		return fmt.Errorf("%w: app_code", ErrInvalid)
	}
	if cfg.App.AppCode != a.appCode {
		return fmt.Errorf("%w: import app_code %q does not match app %q", ErrInvalid, cfg.App.AppCode, a.appCode)
	}
	return a.admin.ImportConfig(ctx, cfg, opts)
}

// ImportYAML 从严格校验的单个 YAML 文档导入当前应用的静态声明式配置；若配置中的 app_code 与当前应用编码不一致则返回 ErrInvalid。
func (a *AppAdmin) ImportYAML(ctx context.Context, reader io.Reader, opts ImportOptions) error {
	if a == nil || a.admin == nil {
		return fmt.Errorf("%w: app admin is nil", ErrInvalid)
	}
	if !validateAppCode(a.appCode) {
		return fmt.Errorf("%w: app_code", ErrInvalid)
	}
	cfg, err := decodeAppConfigYAML(reader)
	if err != nil {
		return err
	}
	return a.ImportConfig(ctx, cfg, opts)
}

// ImportJSON 从严格校验的单个 JSON 文档导入当前应用的静态声明式配置；若配置中的 app_code 与当前应用编码不一致则返回 ErrInvalid。
func (a *AppAdmin) ImportJSON(ctx context.Context, reader io.Reader, opts ImportOptions) error {
	if a == nil || a.admin == nil {
		return fmt.Errorf("%w: app admin is nil", ErrInvalid)
	}
	if !validateAppCode(a.appCode) {
		return fmt.Errorf("%w: app_code", ErrInvalid)
	}
	cfg, err := decodeAppConfigJSON(reader)
	if err != nil {
		return err
	}
	return a.ImportConfig(ctx, cfg, opts)
}

// ExportConfig 导出当前应用的静态声明式配置结构体。
func (a *AppAdmin) ExportConfig(ctx context.Context) (AppConfig, error) {
	return a.admin.ExportConfig(ctx, a.appCode)
}

// ExportYAML 导出当前应用的静态声明式 YAML 配置。
func (a *AppAdmin) ExportYAML(ctx context.Context, writer io.Writer) error {
	return a.admin.ExportYAML(ctx, a.appCode, writer)
}

// ExportJSON 导出当前应用的静态声明式 JSON 配置。
func (a *AppAdmin) ExportJSON(ctx context.Context, writer io.Writer) error {
	return a.admin.ExportJSON(ctx, a.appCode, writer)
}

// AppRuntime 是绑定固定 appCode 的运行时平面视图。
type AppRuntime struct {
	runtime *Runtime
	appCode string
}

// AppCode 返回当前运行时视图绑定的应用编码。
func (r *AppRuntime) AppCode() string { return r.appCode }

// NewSession 创建绑定当前应用与指定主体集合的单请求鉴权会话。
func (r *AppRuntime) NewSession(subjects ...Subject) *Session {
	return r.runtime.NewSession(r.appCode, subjects...)
}

// CheckPermission 判断主体集合是否拥有指定功能权限。
func (r *AppRuntime) CheckPermission(ctx context.Context, permCode string, subjects ...Subject) (bool, error) {
	return r.runtime.CheckPermission(ctx, r.appCode, permCode, subjects...)
}

// CheckPermissions 批量判断主体集合是否拥有指定的多个功能权限。
func (r *AppRuntime) CheckPermissions(ctx context.Context, permCodes []string, subjects ...Subject) (map[string]bool, error) {
	return r.runtime.CheckPermissions(ctx, r.appCode, permCodes, subjects...)
}

// GetPermissions 返回主体集合拥有的全部有效功能权限 code。
func (r *AppRuntime) GetPermissions(ctx context.Context, subjects ...Subject) ([]string, error) {
	return r.runtime.GetPermissions(ctx, r.appCode, subjects...)
}

// GetResources 返回主体集合有权访问的附属资源列表。
func (r *AppRuntime) GetResources(ctx context.Context, types []ResourceType, subjects ...Subject) ([]Resource, error) {
	return r.runtime.GetResources(ctx, r.appCode, types, subjects...)
}

// CheckAPI 唯一匹配最具体的路由模板并执行 ANY 放行判定。
func (r *AppRuntime) CheckAPI(ctx context.Context, method, path string, subjects ...Subject) (bool, error) {
	return r.runtime.CheckAPI(ctx, r.appCode, method, path, subjects...)
}

// AuthorizeAPI 匹配最具体的路由模板并返回结构化裁决结果 APIDecision。
func (r *AppRuntime) AuthorizeAPI(ctx context.Context, method, path string, subjects ...Subject) (*APIDecision, error) {
	return r.runtime.AuthorizeAPI(ctx, r.appCode, method, path, subjects...)
}

// GetMenuTree 按公共菜单标记及主体拥有的有效权限推导可见菜单树。
func (r *AppRuntime) GetMenuTree(ctx context.Context, subjects ...Subject) ([]*MenuNode, error) {
	return r.runtime.GetMenuTree(ctx, r.appCode, subjects...)
}

// GetGlobalDataScope 获取指定启用数据规则在全局/代码直控模式下的合并范围。
func (r *AppRuntime) GetGlobalDataScope(ctx context.Context, ruleCode string, subjects ...Subject) (DataScope, error) {
	return r.runtime.GetGlobalDataScope(ctx, r.appCode, ruleCode, subjects...)
}

// GetGlobalDataScopes 批量获取多条指定启用数据规则在全局/代码直控模式下的合并范围（单次 SQL 批查）。
func (r *AppRuntime) GetGlobalDataScopes(ctx context.Context, ruleCodes []string, subjects ...Subject) (map[string]DataScope, error) {
	return r.runtime.GetGlobalDataScopes(ctx, r.appCode, ruleCodes, subjects...)
}

// CheckGlobalData 校验指定启用 IN 类型数据规则在全局/代码直控模式下是否包含目标 scopeID。
func (r *AppRuntime) CheckGlobalData(ctx context.Context, ruleCode, scopeID string, subjects ...Subject) (bool, error) {
	return r.runtime.CheckGlobalData(ctx, r.appCode, ruleCode, scopeID, subjects...)
}

// CheckGlobalDataBatch 批量校验指定启用 IN 类型数据规则在全局/代码直控模式下是否包含各目标 scopeID（单次索引点查）。
func (r *AppRuntime) CheckGlobalDataBatch(ctx context.Context, ruleCode string, scopeIDs []string, subjects ...Subject) (map[string]bool, error) {
	return r.runtime.CheckGlobalDataBatch(ctx, r.appCode, ruleCode, scopeIDs, subjects...)
}
