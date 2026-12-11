package perm

import "context"

type appRuntime struct {
	AppName    string
	Status     Status
	PermUIDSeq uint64
	Revision   uint64
}

type permissionRuntime struct {
	PermissionCode string
	Status         Status
	PermUID        uint64
}

type apiRouteRuntime struct {
	PermissionCode string
	ResourceKey    string
	Status         Status
}

type fieldResourceRuntime struct {
	PermissionCode string
	FieldCode      string
}

type newPermission struct {
	AppCode        string
	PermissionCode string
	PermissionName string
	Description    string
	GroupCode      string
	DependsOn      []string
	SortOrder      int
	Status         Status
	PermUID        uint64
}

type grantUID struct {
	Subject string
	PermUID uint64
	Effect  Effect
}

type grantWrite struct {
	PermissionCode string
	PermUID        uint64
	Effect         Effect
}

type dataGrant struct {
	Subject  string
	RuleCode string
	ScopeID  string
}

type permissionFieldGrant struct {
	PermissionCode string
	FieldCode      string
	Effect         FieldEffect
}

type subjectFieldGrant struct {
	Subject        string
	PermissionCode string
	FieldCode      string
	Effect         FieldEffect
}

type storeReader interface {
	GetApp(ctx context.Context, appCode string) (App, error)
	GetAppRuntime(ctx context.Context, appCode string) (appRuntime, error)
	GetAppRevision(ctx context.Context, appCode string) (uint64, error)
	ListApps(ctx context.Context, offset, limit int, includeDisabled bool) (Page[App], error)

	GetSubjectType(ctx context.Context, appCode, subjectType string) (SubjectType, error)
	ListSubjectTypes(ctx context.Context, appCode string) ([]SubjectType, error)

	GetRole(ctx context.Context, appCode, roleCode string) (RoleInfo, error)
	ListRoles(ctx context.Context, appCode string, opts RoleListOptions) (Page[RoleInfo], error)
	ListRoleBriefs(ctx context.Context, appCode string, includeDisabled bool) ([]RoleBrief, error)
	ListRolesByCodes(ctx context.Context, appCode string, roleCodes []string) ([]RoleBrief, error)
	HasRoleUsers(ctx context.Context, appCode, roleCode string) (bool, error)
	CountRoleUsers(ctx context.Context, appCode string, roleCodes []string) (map[string]int64, error)

	GetPermissionGroup(ctx context.Context, appCode, groupCode string) (PermissionGroup, error)
	ListPermissionGroups(ctx context.Context, appCode string) ([]PermissionGroup, error)
	ListExistingPermissionGroupCodes(ctx context.Context, appCode string, groupCodes []string) (map[string]bool, error)

	GetPermission(ctx context.Context, appCode, permCode string) (Permission, error)
	ListPermissions(ctx context.Context, appCode string, includeDisabled bool) ([]Permission, error)
	ListPermissionsRuntime(ctx context.Context, appCode string) ([]permissionRuntime, error)
	ListExistingPermissionCodes(ctx context.Context, appCode string, permCodes []string) (map[string]bool, error)
	ListPermissionUIDsByCodes(ctx context.Context, appCode string, permCodes []string) (map[string]uint64, error)

	GetResource(ctx context.Context, appCode string, key ResourceKey) (Resource, error)
	ListResources(ctx context.Context, appCode string, filter ResourceFilter) ([]Resource, error)
	ListAPIRoutesRuntime(ctx context.Context, appCode string) ([]apiRouteRuntime, error)
	ListEnabledFieldsRuntime(ctx context.Context, appCode string) ([]fieldResourceRuntime, error)

	GetMenu(ctx context.Context, appCode, menuCode string) (Menu, error)
	ListMenus(ctx context.Context, appCode string, includeDisabled bool) ([]Menu, error)
	ListMenuPermissions(ctx context.Context, appCode, menuCode string) ([]string, error)
	ListAllMenuPermissions(ctx context.Context, appCode string) ([]MenuPermission, error)
	HasChildMenus(ctx context.Context, appCode, menuCode string) (bool, error)
	ListMenuParents(ctx context.Context, appCode string) (map[string]string, error)

	GetDataRule(ctx context.Context, appCode, ruleCode string) (DataRule, error)
	ListDataRules(ctx context.Context, appCode string, includeDisabled bool) ([]DataRule, error)
	ListExistingDataRuleCodes(ctx context.Context, appCode string, ruleCodes []string) (map[string]bool, error)
	ListPermissionDataRules(ctx context.Context, appCode, permCode string) ([]string, error)
	ListAllPermissionDataRules(ctx context.Context, appCode string) ([]PermissionDataRule, error)

	ListUserRoleCodes(ctx context.Context, appCode, userID string) ([]string, error)
	ListUsersRoleCodes(ctx context.Context, appCode string, userIDs []string) (map[string][]string, error)
	PageRoleUsers(ctx context.Context, appCode, roleCode string, offset, limit int) (Page[string], error)
	ListRoleUserIDs(ctx context.Context, appCode, roleCode string) ([]string, error)

	ListPermissionGrants(ctx context.Context, appCode, subject string, includeDisabled bool) ([]Grant, error)
	ListSubjectsGrantUIDs(ctx context.Context, appCode string, subjects []string) ([]grantUID, error)
	ListDataGrants(ctx context.Context, appCode, subject, ruleCode string) ([]string, error)
	ListSubjectDataGrants(ctx context.Context, appCode, subject string) ([]dataGrant, error)
	ListSubjectsDataGrants(ctx context.Context, appCode string, subjects, ruleCodes []string) ([]dataGrant, error)
	ListSubjectsDataGrantsForScopes(ctx context.Context, appCode string, subjects, ruleCodes, scopeIDs []string) ([]dataGrant, error)
	ListFieldGrants(ctx context.Context, appCode, subject, permCode string) ([]FieldGrant, error)
	ListSubjectFieldGrants(ctx context.Context, appCode, subject string) ([]permissionFieldGrant, error)
	ListSubjectsFieldGrants(ctx context.Context, appCode string, subjects, permCodes []string) ([]subjectFieldGrant, error)
}

type storeTx interface {
	storeReader
	LockApp(ctx context.Context, appCode string) (appRuntime, error)
	IncrementAppRevision(ctx context.Context, appCode string) error
	ReservePermUIDs(ctx context.Context, appCode string, count uint64) (uint64, error)
	LockRoleForUpdate(ctx context.Context, appCode, roleCode string) (RoleInfo, error)

	CreateApp(ctx context.Context, input CreateAppInput) error
	UpdateApp(ctx context.Context, appCode string, input UpdateAppInput, bumpRev bool) error
	UpdateAppStatus(ctx context.Context, appCode string, status Status) error
	HasAppDefinitions(ctx context.Context, appCode string) (bool, error)
	ListAppCacheSubjects(ctx context.Context, appCode string) (userIDs []string, grantSubjects []string, roleCodes []string, err error)
	DeleteAppCascade(ctx context.Context, appCode string) error

	UpsertSubjectTypes(ctx context.Context, appCode string, inputs []SubjectTypeInput) error
	DeleteSubjectTypes(ctx context.Context, appCode string, subjectTypes []string) error
	PurgeSubjectTypesFunctionalGrants(ctx context.Context, appCode string, subjectTypes []string, collectSubjects bool) ([]string, error)

	CreateRole(ctx context.Context, appCode string, input CreateRoleInput) error
	UpdateRole(ctx context.Context, appCode string, input UpdateRoleInput) error
	UpdateRoleStatus(ctx context.Context, appCode, roleCode string, status Status) error
	DeleteRoleCascade(ctx context.Context, appCode, roleCode string) error

	CreatePermissionGroup(ctx context.Context, appCode string, input CreatePermissionGroupInput) error
	UpdatePermissionGroup(ctx context.Context, appCode string, input UpdatePermissionGroupInput) error
	UpsertPermissionGroups(ctx context.Context, appCode string, inputs []CreatePermissionGroupInput) error
	DeletePermissionGroups(ctx context.Context, appCode string, groupCodes []string) error

	CreatePermissions(ctx context.Context, perms []newPermission) error
	UpdatePermission(ctx context.Context, appCode string, input UpdatePermissionInput) error
	UpdatePermissions(ctx context.Context, appCode string, inputs []UpdatePermissionInput) error
	UpdatePermissionStatus(ctx context.Context, appCode, permCode string, status Status) error
	DeletePermissionsCascade(ctx context.Context, appCode string, permCodes []string) error

	CreateResource(ctx context.Context, appCode string, input CreateResourceInput) error
	UpdateResource(ctx context.Context, appCode string, input UpdateResourceInput) error
	UpsertResources(ctx context.Context, appCode string, inputs []UpdateResourceInput) error
	UpdateResourceStatus(ctx context.Context, appCode string, key ResourceKey, status Status) error
	DeleteResource(ctx context.Context, appCode string, key ResourceKey) error
	DeleteFieldResourceGrants(ctx context.Context, appCode, permCode, fieldCode string) error
	DeleteResourcesCascade(ctx context.Context, appCode string, keys []ResourceKey) error

	CreateMenu(ctx context.Context, appCode string, input CreateMenuInput) error
	UpdateMenu(ctx context.Context, appCode string, input UpdateMenuInput) error
	UpsertMenus(ctx context.Context, appCode string, inputs []UpdateMenuInput) error
	MoveMenu(ctx context.Context, appCode, menuCode, parentCode string, sortOrder int) error
	UpdateMenuStatus(ctx context.Context, appCode, menuCode string, status Status) error
	DeleteMenusCascade(ctx context.Context, appCode string, menuCodes []string) error
	ReplaceMenusPermissions(ctx context.Context, appCode string, permsByMenu map[string][]string) error

	CreateDataRule(ctx context.Context, appCode string, input CreateDataRuleInput) error
	UpdateDataRule(ctx context.Context, appCode string, input UpdateDataRuleInput) error
	UpsertDataRules(ctx context.Context, appCode string, inputs []CreateDataRuleInput) error
	UpdateDataRuleStatus(ctx context.Context, appCode, ruleCode string, status Status) error
	DeleteDataRulesCascade(ctx context.Context, appCode string, ruleCodes []string) error
	ReplacePermissionsDataRules(ctx context.Context, appCode string, rulesByPerm map[string][]string) error

	ReplaceUserRoles(ctx context.Context, appCode, userID string, roleCodes []string) (bool, error)
	AddUserRoles(ctx context.Context, appCode, userID string, roleCodes []string) error
	RemoveUserRoles(ctx context.Context, appCode, userID string, roleCodes []string) error
	AddRoleUsers(ctx context.Context, appCode, roleCode string, userIDs []string) error
	RemoveRoleUsers(ctx context.Context, appCode, roleCode string, userIDs []string) error

	ReplacePermissionGrants(ctx context.Context, appCode, subject string, grants []grantWrite) (bool, error)
	UpsertPermissionGrants(ctx context.Context, appCode, subject string, grants []grantWrite) error
	RemovePermissionGrants(ctx context.Context, appCode, subject string, permCodes []string) error
	ReplaceDataGrants(ctx context.Context, appCode, subject, ruleCode string, scopeIDs []string) (bool, error)
	ReplaceFieldGrants(ctx context.Context, appCode, subject, permCode string, access FieldAccess) (bool, error)
	PurgeSubject(ctx context.Context, appCode string, subject Subject) error
}

type storeBackend interface {
	storeReader
	ReadTransaction(ctx context.Context, fn func(storeReader) error) error
	Transaction(ctx context.Context, fn func(storeTx) error) error
}
