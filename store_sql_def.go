package perm

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"

	"github.com/welllog/golib/mapz"
	"github.com/welllog/golib/slicez"
)

const (
	permGroupSelectCols = "app_code, group_code, group_name, description, sort_order, created_at, updated_at"
	permSelectCols      = "app_code, permission_code, permission_name, description, group_code, depends_on, sort_order, status, created_at, updated_at"
	resourceSelectCols  = "app_code, permission_code, resource_type, resource_key, description, meta_info, status, created_at, updated_at"
	menuSelectCols      = "app_code, parent_code, menu_code, menu_name, sort_order, is_public, meta, status, created_at, updated_at"
	dataRuleSelectCols  = "app_code, rule_code, rule_name, scope_type, expression_type, expression, description, status, created_at, updated_at"
)

func (r *sqlRepo) scanPermissionGroup(s rowScanner) (PermissionGroup, error) {
	var item PermissionGroup
	createdAt, updated := r.newSQLTime(), r.newSQLTime()
	if err := s.Scan(&item.AppCode, &item.GroupCode, &item.GroupName, &item.Description, &item.SortOrder, &createdAt, &updated); err != nil {
		return PermissionGroup{}, err
	}
	item.CreatedAt = createdAt.Time
	item.UpdatedAt = updated.Time
	return item, nil
}

func encodeDependsOn(deps []string) any {
	if len(deps) == 0 {
		return nil
	}
	raw, err := json.Marshal(deps)
	if err != nil {
		return nil
	}
	return string(raw)
}

func decodeDependsOn(raw sql.NullString) ([]string, error) {
	if !raw.Valid || raw.String == "" {
		return nil, nil
	}
	var deps []string
	if err := json.Unmarshal([]byte(raw.String), &deps); err != nil {
		return nil, err
	}
	if len(deps) == 0 {
		return nil, nil
	}
	return deps, nil
}

func (r *sqlRepo) scanPermission(s rowScanner) (Permission, error) {
	var (
		item       Permission
		dependsStr sql.NullString
	)
	createdAt, updated := r.newSQLTime(), r.newSQLTime()
	if err := s.Scan(&item.AppCode, &item.PermissionCode, &item.PermissionName, &item.Description, &item.GroupCode, &dependsStr, &item.SortOrder, &item.Status, &createdAt, &updated); err != nil {
		return Permission{}, err
	}
	deps, err := decodeDependsOn(dependsStr)
	if err != nil {
		return Permission{}, err
	}
	item.DependsOn = deps
	item.CreatedAt = createdAt.Time
	item.UpdatedAt = updated.Time
	return item, nil
}

func (r *sqlRepo) scanResource(s rowScanner) (Resource, error) {
	var (
		item    Resource
		metaStr sql.NullString
	)
	createdAt, updated := r.newSQLTime(), r.newSQLTime()
	if err := s.Scan(&item.AppCode, &item.PermissionCode, &item.ResourceType, &item.ResourceKey, &item.Description, &metaStr, &item.Status, &createdAt, &updated); err != nil {
		return Resource{}, err
	}
	if metaStr.Valid && metaStr.String != "" {
		item.MetaInfo = ResourceMetaJSON(metaStr.String)
	}
	item.CreatedAt = createdAt.Time
	item.UpdatedAt = updated.Time
	return item, nil
}

func (r *sqlRepo) scanMenu(s rowScanner) (Menu, error) {
	var (
		item    Menu
		metaStr sql.NullString
	)
	createdAt, updated := r.newSQLTime(), r.newSQLTime()
	if err := s.Scan(&item.AppCode, &item.ParentCode, &item.MenuCode, &item.MenuName, &item.SortOrder, &item.IsPublic, &metaStr, &item.Status, &createdAt, &updated); err != nil {
		return Menu{}, err
	}
	if metaStr.Valid && metaStr.String != "" {
		item.Meta = MenuMetaJSON(metaStr.String)
	}
	item.CreatedAt = createdAt.Time
	item.UpdatedAt = updated.Time
	return item, nil
}

func (r *sqlRepo) scanDataRule(s rowScanner) (DataRule, error) {
	var (
		item    DataRule
		exprStr sql.NullString
	)
	createdAt, updated := r.newSQLTime(), r.newSQLTime()
	if err := s.Scan(&item.AppCode, &item.RuleCode, &item.RuleName, &item.ScopeType, &item.ExpressionType, &exprStr, &item.Description, &item.Status, &createdAt, &updated); err != nil {
		return DataRule{}, err
	}
	item.Expression = exprStr.String
	item.CreatedAt = createdAt.Time
	item.UpdatedAt = updated.Time
	return item, nil
}

func (r *sqlRepo) GetPermission(ctx context.Context, appCode, permCode string) (Permission, error) {
	item, err := r.scanPermission(r.queryRow(ctx,
		"SELECT "+permSelectCols+" FROM auth_permission WHERE app_code = ? AND permission_code = ?",
		appCode, permCode,
	))
	if err != nil {
		return Permission{}, translateReadErr(err)
	}
	return item, nil
}

func (r *sqlRepo) ListPermissions(ctx context.Context, appCode string, includeDisabled bool) ([]Permission, error) {
	wb := newWhereBuilder(2)
	wb.eq("app_code", appCode)
	if !includeDisabled {
		wb.eq("status", Enabled)
	}
	return querySlice(ctx, r,
		"SELECT "+permSelectCols+" FROM auth_permission"+wb.clause()+" ORDER BY sort_order ASC, permission_code ASC",
		wb.args,
		r.scanPermission,
	)
}

func (r *sqlRepo) ListPermissionsRuntime(ctx context.Context, appCode string) ([]permissionRuntime, error) {
	return querySlice(ctx, r,
		"SELECT permission_code, status, perm_uid FROM auth_permission WHERE app_code = ? ORDER BY permission_code ASC",
		[]any{appCode},
		func(s rowScanner) (permissionRuntime, error) {
			var item permissionRuntime
			return item, s.Scan(&item.PermissionCode, &item.Status, &item.PermUID)
		},
	)
}

func (r *sqlRepo) ListExistingPermissionCodes(ctx context.Context, appCode string, permCodes []string) (map[string]bool, error) {
	return r.listExistingCodes(ctx, "auth_permission", "permission_code", appCode, permCodes)
}

func (r *sqlRepo) ListPermissionUIDsByCodes(ctx context.Context, appCode string, permCodes []string) (map[string]uint64, error) {
	uniqueCodes := slicez.Unique(nil, permCodes)
	result := make(map[string]uint64, len(uniqueCodes))
	err := slicez.ChunkProcess(uniqueCodes, queryBatchSize, func(batch []string) error {
		wb := newWhereBuilder(1 + len(batch))
		wb.eq("app_code", appCode).inStrings("permission_code", batch)
		return r.eachRow(ctx, "SELECT permission_code, perm_uid FROM auth_permission"+wb.clause(), wb.args, func(rows *sql.Rows) error {
			var (
				code string
				uid  uint64
			)
			if err := rows.Scan(&code, &uid); err != nil {
				return err
			}
			result[code] = uid
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (r *sqlRepo) GetPermissionGroup(ctx context.Context, appCode, groupCode string) (PermissionGroup, error) {
	item, err := r.scanPermissionGroup(r.queryRow(ctx,
		"SELECT "+permGroupSelectCols+" FROM auth_permission_group WHERE app_code = ? AND group_code = ?",
		appCode, groupCode,
	))
	if err != nil {
		return PermissionGroup{}, translateReadErr(err)
	}
	return item, nil
}

func (r *sqlRepo) ListPermissionGroups(ctx context.Context, appCode string) ([]PermissionGroup, error) {
	return querySlice(ctx, r,
		"SELECT "+permGroupSelectCols+" FROM auth_permission_group WHERE app_code = ? ORDER BY sort_order ASC, group_code ASC",
		[]any{appCode},
		r.scanPermissionGroup,
	)
}

func (r *sqlRepo) ListExistingPermissionGroupCodes(ctx context.Context, appCode string, groupCodes []string) (map[string]bool, error) {
	return r.listExistingCodes(ctx, "auth_permission_group", "group_code", appCode, groupCodes)
}

func (t *sqlTxStore) CreatePermissionGroup(ctx context.Context, appCode string, input CreatePermissionGroupInput) error {
	now := t.now()
	_, err := t.exec(ctx,
		"INSERT INTO auth_permission_group (app_code, group_code, group_name, description, sort_order, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
		appCode, input.GroupCode, input.GroupName, input.Description, input.SortOrder, now, now,
	)
	return translateWriteErr(err)
}

func (t *sqlTxStore) UpdatePermissionGroup(ctx context.Context, appCode string, input UpdatePermissionGroupInput) error {
	_, err := t.exec(ctx,
		"UPDATE auth_permission_group SET group_name = ?, description = ?, sort_order = ?, updated_at = ? WHERE app_code = ? AND group_code = ?",
		input.GroupName, input.Description, input.SortOrder, t.now(), appCode, input.GroupCode,
	)
	return translateWriteErr(err)
}

func (t *sqlTxStore) UpsertPermissionGroups(ctx context.Context, appCode string, inputs []CreatePermissionGroupInput) error {
	dedup := dedupLastBy(inputs, func(in CreatePermissionGroupInput) string { return in.GroupCode })
	cols := []string{"app_code", "group_code", "group_name", "description", "sort_order", "created_at", "updated_at"}
	conflictCols := []string{"app_code", "group_code"}
	updateCols := []string{"group_name", "description", "sort_order", "updated_at"}
	now := t.now()
	return batchWriteRows(ctx, t, dedup, len(cols),
		func(n int) string {
			return t.dialect.buildUpsertSQL("auth_permission_group", cols, conflictCols, updateCols, n)
		},
		func(args []any, item CreatePermissionGroupInput) []any {
			return append(args, appCode, item.GroupCode, item.GroupName, item.Description, item.SortOrder, now, now)
		},
	)
}

func (t *sqlTxStore) DeletePermissionGroups(ctx context.Context, appCode string, groupCodes []string) error {
	uniqueCodes := slicez.Unique(nil, groupCodes)
	now := t.now()
	if err := slicez.ChunkProcess(uniqueCodes, queryBatchSize, func(batch []string) error {
		wb := newWhereBuilder(1 + len(batch))
		wb.eq("app_code", appCode).inStrings("group_code", batch)
		args := append([]any{now}, wb.args...)
		_, err := t.exec(ctx, "UPDATE auth_permission SET group_code = '', updated_at = ?"+wb.clause(), args...)
		return err
	}); err != nil {
		return err
	}
	return t.deleteByAppAndCodes(ctx, []string{"auth_permission_group"}, appCode, "group_code", uniqueCodes)
}

func (t *sqlTxStore) CreatePermissions(ctx context.Context, perms []newPermission) error {
	cols := []string{"app_code", "permission_code", "permission_name", "description", "group_code", "depends_on", "sort_order", "status", "perm_uid", "created_at", "updated_at"}
	now := t.now()
	return batchWriteRows(ctx, t, perms, len(cols),
		func(n int) string { return buildInsertSQL("auth_permission", cols, n) },
		func(args []any, item newPermission) []any {
			return append(args, item.AppCode, item.PermissionCode, item.PermissionName, item.Description, item.GroupCode, encodeDependsOn(item.DependsOn), item.SortOrder, item.Status, item.PermUID, now, now)
		},
	)
}

func (t *sqlTxStore) UpdatePermission(ctx context.Context, appCode string, input UpdatePermissionInput) error {
	sets := []string{"permission_name = ?", "description = ?", "group_code = ?", "depends_on = ?", "sort_order = ?"}
	args := []any{input.PermissionName, input.Description, input.GroupCode, encodeDependsOn(input.DependsOn), input.SortOrder}
	if input.Status != "" {
		sets = append(sets, "status = ?")
		args = append(args, input.Status)
	}
	sets = append(sets, "updated_at = ?")
	args = append(args, t.now(), appCode, input.PermissionCode)
	_, err := t.exec(ctx, "UPDATE auth_permission SET "+strings.Join(sets, ", ")+" WHERE app_code = ? AND permission_code = ?", args...)
	return translateWriteErr(err)
}

func (t *sqlTxStore) UpdatePermissions(ctx context.Context, appCode string, inputs []UpdatePermissionInput) error {
	dedup := dedupLastBy(inputs, func(in UpdatePermissionInput) string { return in.PermissionCode })
	if len(dedup) == 1 {
		return t.UpdatePermission(ctx, appCode, dedup[0])
	}

	castIntExpr := t.dialect.castIntExpr()
	colNames := []string{"permission_name", "description", "group_code", "depends_on", "sort_order", "status"}
	now := t.now()
	return slicez.ChunkProcess(dedup, updateCaseBatchSize, func(batch []UpdatePermissionInput) error {
		cb := newCaseUpdateBuilder("auth_permission", "permission_code", colNames, len(batch))
		for _, item := range batch {
			code := item.PermissionCode
			cb.addKey(code)
			cb.whenVal(0, code, item.PermissionName)
			cb.whenVal(1, code, item.Description)
			cb.whenVal(2, code, item.GroupCode)
			if encoded := encodeDependsOn(item.DependsOn); encoded == nil {
				cb.whenExpr(3, code, "NULL")
			} else {
				cb.whenVal(3, code, encoded)
			}
			cb.whenExpr(4, code, castIntExpr, item.SortOrder)
			if item.Status == "" {
				cb.whenExpr(5, code, "status")
			} else {
				cb.whenVal(5, code, item.Status)
			}
		}
		wb := newWhereBuilder(1 + len(batch))
		wb.eq("app_code", appCode)
		query, args := cb.build("updated_at = ?", []any{now}, wb)
		_, err := t.exec(ctx, query, args...)
		return translateWriteErr(err)
	})
}

func (t *sqlTxStore) UpdatePermissionStatus(ctx context.Context, appCode, permCode string, status Status) error {
	_, err := t.exec(ctx,
		"UPDATE auth_permission SET status = ?, updated_at = ? WHERE app_code = ? AND permission_code = ?",
		status, t.now(), appCode, permCode,
	)
	return err
}

func (t *sqlTxStore) DeletePermissionsCascade(ctx context.Context, appCode string, permCodes []string) error {
	tables := []string{
		"auth_menu_permission",
		"auth_permission_data_rule",
		"auth_permission_resource",
		"auth_grant",
		"auth_grant_field_rule",
		"auth_permission",
	}
	return t.deleteByAppAndCodes(ctx, tables, appCode, "permission_code", permCodes)
}

func (r *sqlRepo) GetResource(ctx context.Context, appCode string, key ResourceKey) (Resource, error) {
	item, err := r.scanResource(r.queryRow(ctx,
		"SELECT "+resourceSelectCols+" FROM auth_permission_resource WHERE app_code = ? AND permission_code = ? AND resource_type = ? AND resource_key = ?",
		appCode, key.PermissionCode, key.ResourceType, key.ResourceKey,
	))
	if err != nil {
		return Resource{}, translateReadErr(err)
	}
	return item, nil
}

func (r *sqlRepo) ListResources(ctx context.Context, appCode string, filter ResourceFilter) ([]Resource, error) {
	wb := newWhereBuilder(4)
	wb.eq("app_code", appCode)
	if filter.PermissionCode != "" {
		wb.eq("permission_code", filter.PermissionCode)
	}
	if filter.ResourceType != "" {
		wb.eq("resource_type", filter.ResourceType)
	}
	if filter.EnabledOnly {
		wb.eq("status", Enabled)
	}
	return querySlice(ctx, r,
		"SELECT "+resourceSelectCols+" FROM auth_permission_resource"+wb.clause()+" ORDER BY permission_code ASC, resource_type ASC, resource_key ASC",
		wb.args,
		r.scanResource,
	)
}

func (r *sqlRepo) ListAPIRoutesRuntime(ctx context.Context, appCode string) ([]apiRouteRuntime, error) {
	return querySlice(ctx, r,
		"SELECT permission_code, resource_key, status FROM auth_permission_resource WHERE app_code = ? AND resource_type = ?",
		[]any{appCode, API},
		func(s rowScanner) (apiRouteRuntime, error) {
			var item apiRouteRuntime
			return item, s.Scan(&item.PermissionCode, &item.ResourceKey, &item.Status)
		},
	)
}

func (r *sqlRepo) ListEnabledFieldsRuntime(ctx context.Context, appCode string) ([]fieldResourceRuntime, error) {
	return querySlice(ctx, r,
		"SELECT permission_code, resource_key FROM auth_permission_resource WHERE app_code = ? AND resource_type = ? AND status = ?",
		[]any{appCode, Field, Enabled},
		func(s rowScanner) (fieldResourceRuntime, error) {
			var item fieldResourceRuntime
			return item, s.Scan(&item.PermissionCode, &item.FieldCode)
		},
	)
}

func (t *sqlTxStore) CreateResource(ctx context.Context, appCode string, input CreateResourceInput) error {
	now := t.now()
	_, err := t.exec(ctx,
		"INSERT INTO auth_permission_resource (app_code, permission_code, resource_type, resource_key, description, meta_info, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
		appCode, input.PermissionCode, input.ResourceType, input.ResourceKey, input.Description, nullableJSONText(input.MetaInfo), input.Status, now, now,
	)
	return translateWriteErr(err)
}

func (t *sqlTxStore) UpdateResource(ctx context.Context, appCode string, input UpdateResourceInput) error {
	sets := []string{"description = ?", "meta_info = ?"}
	args := []any{input.Description, nullableJSONText(input.MetaInfo)}
	if input.Status != "" {
		sets = append(sets, "status = ?")
		args = append(args, input.Status)
	}
	sets = append(sets, "updated_at = ?")
	args = append(args, t.now(), appCode, input.PermissionCode, input.ResourceType, input.ResourceKey)
	_, err := t.exec(ctx, "UPDATE auth_permission_resource SET "+strings.Join(sets, ", ")+" WHERE app_code = ? AND permission_code = ? AND resource_type = ? AND resource_key = ?", args...)
	return translateWriteErr(err)
}

func (t *sqlTxStore) UpsertResources(ctx context.Context, appCode string, inputs []UpdateResourceInput) error {
	dedup := dedupLastBy(inputs, func(in UpdateResourceInput) ResourceKey {
		return ResourceKey{
			PermissionCode: in.PermissionCode,
			ResourceType:   in.ResourceType,
			ResourceKey:    in.ResourceKey,
		}
	})
	cols := []string{"app_code", "permission_code", "resource_type", "resource_key", "description", "meta_info", "status", "created_at", "updated_at"}
	conflictCols := []string{"app_code", "permission_code", "resource_type", "resource_key"}
	updateCols := []string{"description", "meta_info", "status", "updated_at"}
	now := t.now()
	return batchWriteRows(ctx, t, dedup, len(cols),
		func(n int) string {
			return t.dialect.buildUpsertSQL("auth_permission_resource", cols, conflictCols, updateCols, n)
		},
		func(args []any, item UpdateResourceInput) []any {
			return append(args, appCode, item.PermissionCode, item.ResourceType, item.ResourceKey, item.Description, nullableJSONText(item.MetaInfo), item.Status, now, now)
		},
	)
}

func (t *sqlTxStore) UpdateResourceStatus(ctx context.Context, appCode string, key ResourceKey, status Status) error {
	_, err := t.exec(ctx,
		"UPDATE auth_permission_resource SET status = ?, updated_at = ? WHERE app_code = ? AND permission_code = ? AND resource_type = ? AND resource_key = ?",
		status, t.now(), appCode, key.PermissionCode, key.ResourceType, key.ResourceKey,
	)
	return err
}

func (t *sqlTxStore) DeleteResource(ctx context.Context, appCode string, key ResourceKey) error {
	_, err := t.exec(ctx,
		"DELETE FROM auth_permission_resource WHERE app_code = ? AND permission_code = ? AND resource_type = ? AND resource_key = ?",
		appCode, key.PermissionCode, key.ResourceType, key.ResourceKey,
	)
	return err
}

func (t *sqlTxStore) DeleteFieldResourceGrants(ctx context.Context, appCode, permCode, fieldCode string) error {
	_, err := t.exec(ctx,
		"DELETE FROM auth_grant_field_rule WHERE app_code = ? AND permission_code = ? AND field_code = ?",
		appCode, permCode, fieldCode,
	)
	return err
}

func (t *sqlTxStore) DeleteResourcesCascade(ctx context.Context, appCode string, keys []ResourceKey) error {
	uniqueKeys := slicez.Unique(nil, keys)
	resCols := []string{"permission_code", "resource_type", "resource_key"}
	if err := slicez.ChunkProcess(uniqueKeys, deleteTupleBatchSize, func(batch []ResourceKey) error {
		wb := newWhereBuilder(1 + len(batch)*3)
		wb.eq("app_code", appCode).and(buildTupleOrClause(resCols, len(batch)))
		for _, k := range batch {
			wb.args = append(wb.args, k.PermissionCode, k.ResourceType, k.ResourceKey)
		}
		_, err := t.exec(ctx, "DELETE FROM auth_permission_resource"+wb.clause(), wb.args...)
		return err
	}); err != nil {
		return err
	}

	fieldKeys := slicez.Filter(nil, uniqueKeys, func(k ResourceKey) bool { return k.ResourceType == Field })
	fieldCols := []string{"permission_code", "field_code"}
	return slicez.ChunkProcess(fieldKeys, deleteTupleBatchSize, func(batch []ResourceKey) error {
		wb := newWhereBuilder(1 + len(batch)*2)
		wb.eq("app_code", appCode).and(buildTupleOrClause(fieldCols, len(batch)))
		for _, k := range batch {
			wb.args = append(wb.args, k.PermissionCode, k.ResourceKey)
		}
		_, err := t.exec(ctx, "DELETE FROM auth_grant_field_rule"+wb.clause(), wb.args...)
		return err
	})
}

func (r *sqlRepo) GetMenu(ctx context.Context, appCode, menuCode string) (Menu, error) {
	item, err := r.scanMenu(r.queryRow(ctx,
		"SELECT "+menuSelectCols+" FROM auth_menu WHERE app_code = ? AND menu_code = ?",
		appCode, menuCode,
	))
	if err != nil {
		return Menu{}, translateReadErr(err)
	}
	return item, nil
}

func (r *sqlRepo) ListMenus(ctx context.Context, appCode string, includeDisabled bool) ([]Menu, error) {
	wb := newWhereBuilder(2)
	wb.eq("app_code", appCode)
	if !includeDisabled {
		wb.eq("status", Enabled)
	}
	return querySlice(ctx, r,
		"SELECT "+menuSelectCols+" FROM auth_menu"+wb.clause()+" ORDER BY sort_order ASC, menu_code ASC",
		wb.args,
		r.scanMenu,
	)
}

func (r *sqlRepo) ListMenuPermissions(ctx context.Context, appCode, menuCode string) ([]string, error) {
	return r.queryStrings(ctx,
		"SELECT permission_code FROM auth_menu_permission WHERE app_code = ? AND menu_code = ? ORDER BY permission_code ASC",
		appCode, menuCode,
	)
}

func (r *sqlRepo) ListAllMenuPermissions(ctx context.Context, appCode string) ([]MenuPermission, error) {
	return querySlice(ctx, r,
		"SELECT menu_code, permission_code FROM auth_menu_permission WHERE app_code = ? ORDER BY menu_code ASC, permission_code ASC",
		[]any{appCode},
		func(s rowScanner) (MenuPermission, error) {
			var item MenuPermission
			return item, s.Scan(&item.MenuCode, &item.PermissionCode)
		},
	)
}

func (r *sqlRepo) HasChildMenus(ctx context.Context, appCode, menuCode string) (bool, error) {
	return r.exists(ctx,
		"SELECT 1 FROM auth_menu WHERE app_code = ? AND parent_code = ? AND menu_code <> ? LIMIT 1",
		appCode, menuCode, menuCode,
	)
}

func (r *sqlRepo) ListMenuParents(ctx context.Context, appCode string) (map[string]string, error) {
	return r.queryStringMap(ctx,
		"SELECT menu_code, parent_code FROM auth_menu WHERE app_code = ?",
		appCode,
	)
}

func (t *sqlTxStore) CreateMenu(ctx context.Context, appCode string, input CreateMenuInput) error {
	now := t.now()
	_, err := t.exec(ctx,
		"INSERT INTO auth_menu (app_code, parent_code, menu_code, menu_name, sort_order, is_public, meta, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		appCode, input.ParentCode, input.MenuCode, input.MenuName, input.SortOrder, input.IsPublic, nullableJSONText(input.Meta), input.Status, now, now,
	)
	return translateWriteErr(err)
}

func (t *sqlTxStore) UpdateMenu(ctx context.Context, appCode string, input UpdateMenuInput) error {
	sets := []string{"parent_code = ?", "menu_name = ?", "sort_order = ?", "is_public = ?", "meta = ?"}
	args := []any{input.ParentCode, input.MenuName, input.SortOrder, input.IsPublic, nullableJSONText(input.Meta)}
	if input.Status != "" {
		sets = append(sets, "status = ?")
		args = append(args, input.Status)
	}
	sets = append(sets, "updated_at = ?")
	args = append(args, t.now(), appCode, input.MenuCode)
	_, err := t.exec(ctx, "UPDATE auth_menu SET "+strings.Join(sets, ", ")+" WHERE app_code = ? AND menu_code = ?", args...)
	return translateWriteErr(err)
}

func (t *sqlTxStore) UpsertMenus(ctx context.Context, appCode string, inputs []UpdateMenuInput) error {
	dedup := dedupLastBy(inputs, func(in UpdateMenuInput) string { return in.MenuCode })
	cols := []string{"app_code", "parent_code", "menu_code", "menu_name", "sort_order", "is_public", "meta", "status", "created_at", "updated_at"}
	conflictCols := []string{"app_code", "menu_code"}
	updateCols := []string{"parent_code", "menu_name", "sort_order", "is_public", "meta", "status", "updated_at"}
	now := t.now()
	return batchWriteRows(ctx, t, dedup, len(cols),
		func(n int) string {
			return t.dialect.buildUpsertSQL("auth_menu", cols, conflictCols, updateCols, n)
		},
		func(args []any, item UpdateMenuInput) []any {
			return append(args, appCode, item.ParentCode, item.MenuCode, item.MenuName, item.SortOrder, item.IsPublic, nullableJSONText(item.Meta), item.Status, now, now)
		},
	)
}

func (t *sqlTxStore) MoveMenu(ctx context.Context, appCode, menuCode, parentCode string, sortOrder int) error {
	_, err := t.exec(ctx,
		"UPDATE auth_menu SET parent_code = ?, sort_order = ?, updated_at = ? WHERE app_code = ? AND menu_code = ?",
		parentCode, sortOrder, t.now(), appCode, menuCode,
	)
	return err
}

func (t *sqlTxStore) UpdateMenuStatus(ctx context.Context, appCode, menuCode string, status Status) error {
	_, err := t.exec(ctx,
		"UPDATE auth_menu SET status = ?, updated_at = ? WHERE app_code = ? AND menu_code = ?",
		status, t.now(), appCode, menuCode,
	)
	return err
}

func (t *sqlTxStore) DeleteMenusCascade(ctx context.Context, appCode string, menuCodes []string) error {
	return t.deleteByAppAndCodes(ctx, []string{"auth_menu_permission", "auth_menu"}, appCode, "menu_code", menuCodes)
}

func (t *sqlTxStore) ReplaceMenusPermissions(ctx context.Context, appCode string, permsByMenu map[string][]string) error {
	return t.replaceLinkTable(ctx, "auth_menu_permission", "menu_code", "permission_code", appCode, permsByMenu)
}

func (r *sqlRepo) GetDataRule(ctx context.Context, appCode, ruleCode string) (DataRule, error) {
	item, err := r.scanDataRule(r.queryRow(ctx,
		"SELECT "+dataRuleSelectCols+" FROM auth_data_rule WHERE app_code = ? AND rule_code = ?",
		appCode, ruleCode,
	))
	if err != nil {
		return DataRule{}, translateReadErr(err)
	}
	return item, nil
}

func (r *sqlRepo) ListDataRules(ctx context.Context, appCode string, includeDisabled bool) ([]DataRule, error) {
	wb := newWhereBuilder(2)
	wb.eq("app_code", appCode)
	if !includeDisabled {
		wb.eq("status", Enabled)
	}
	return querySlice(ctx, r,
		"SELECT "+dataRuleSelectCols+" FROM auth_data_rule"+wb.clause()+" ORDER BY rule_code ASC",
		wb.args,
		r.scanDataRule,
	)
}

func (r *sqlRepo) ListExistingDataRuleCodes(ctx context.Context, appCode string, ruleCodes []string) (map[string]bool, error) {
	return r.listExistingCodes(ctx, "auth_data_rule", "rule_code", appCode, ruleCodes)
}

func (r *sqlRepo) ListPermissionDataRules(ctx context.Context, appCode, permCode string) ([]string, error) {
	return r.queryStrings(ctx,
		"SELECT rule_code FROM auth_permission_data_rule WHERE app_code = ? AND permission_code = ? ORDER BY rule_code ASC",
		appCode, permCode,
	)
}

func (r *sqlRepo) ListAllPermissionDataRules(ctx context.Context, appCode string) ([]PermissionDataRule, error) {
	return querySlice(ctx, r,
		"SELECT permission_code, rule_code FROM auth_permission_data_rule WHERE app_code = ? ORDER BY permission_code ASC, rule_code ASC",
		[]any{appCode},
		func(s rowScanner) (PermissionDataRule, error) {
			var item PermissionDataRule
			return item, s.Scan(&item.PermissionCode, &item.RuleCode)
		},
	)
}

func (t *sqlTxStore) CreateDataRule(ctx context.Context, appCode string, input CreateDataRuleInput) error {
	now := t.now()
	_, err := t.exec(ctx,
		"INSERT INTO auth_data_rule (app_code, rule_code, rule_name, scope_type, expression_type, expression, description, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		appCode, input.RuleCode, input.RuleName, input.ScopeType, input.ExpressionType, input.Expression, input.Description, input.Status, now, now,
	)
	return translateWriteErr(err)
}

func (t *sqlTxStore) UpdateDataRule(ctx context.Context, appCode string, input UpdateDataRuleInput) error {
	sets := []string{"rule_name = ?", "expression = ?", "description = ?"}
	args := []any{input.RuleName, input.Expression, input.Description}
	if input.Status != "" {
		sets = append(sets, "status = ?")
		args = append(args, input.Status)
	}
	sets = append(sets, "updated_at = ?")
	args = append(args, t.now(), appCode, input.RuleCode)
	_, err := t.exec(ctx, "UPDATE auth_data_rule SET "+strings.Join(sets, ", ")+" WHERE app_code = ? AND rule_code = ?", args...)
	return translateWriteErr(err)
}

func (t *sqlTxStore) UpsertDataRules(ctx context.Context, appCode string, inputs []CreateDataRuleInput) error {
	dedup := dedupLastBy(inputs, func(in CreateDataRuleInput) string { return in.RuleCode })
	cols := []string{"app_code", "rule_code", "rule_name", "scope_type", "expression_type", "expression", "description", "status", "created_at", "updated_at"}
	conflictCols := []string{"app_code", "rule_code"}
	updateCols := []string{"rule_name", "expression", "description", "status", "updated_at"}
	now := t.now()
	return batchWriteRows(ctx, t, dedup, len(cols),
		func(n int) string {
			return t.dialect.buildUpsertSQL("auth_data_rule", cols, conflictCols, updateCols, n)
		},
		func(args []any, item CreateDataRuleInput) []any {
			return append(args, appCode, item.RuleCode, item.RuleName, item.ScopeType, item.ExpressionType, item.Expression, item.Description, item.Status, now, now)
		},
	)
}

func (t *sqlTxStore) UpdateDataRuleStatus(ctx context.Context, appCode, ruleCode string, status Status) error {
	_, err := t.exec(ctx,
		"UPDATE auth_data_rule SET status = ?, updated_at = ? WHERE app_code = ? AND rule_code = ?",
		status, t.now(), appCode, ruleCode,
	)
	return err
}

func (t *sqlTxStore) DeleteDataRulesCascade(ctx context.Context, appCode string, ruleCodes []string) error {
	return t.deleteByAppAndCodes(ctx, []string{"auth_permission_data_rule", "auth_grant_data_scope", "auth_data_rule"}, appCode, "rule_code", ruleCodes)
}

func (t *sqlTxStore) ReplacePermissionsDataRules(ctx context.Context, appCode string, rulesByPerm map[string][]string) error {
	return t.replaceLinkTable(ctx, "auth_permission_data_rule", "permission_code", "rule_code", appCode, rulesByPerm)
}

func (t *sqlTxStore) replaceLinkTable(ctx context.Context, table, leftCol, rightCol, appCode string, links map[string][]string) error {
	if len(links) == 0 {
		return nil
	}
	leftCodes := mapz.Keys(links)
	slices.Sort(leftCodes)
	if err := t.deleteByAppAndCodes(ctx, []string{table}, appCode, leftCol, leftCodes); err != nil {
		return err
	}

	type linkPair struct{ left, right string }
	var pairs []linkPair
	for _, left := range leftCodes {
		for _, right := range slicez.Unique(nil, links[left]) {
			pairs = append(pairs, linkPair{left: left, right: right})
		}
	}
	cols := []string{"app_code", leftCol, rightCol, "created_at"}
	now := t.now()
	return batchWriteRows(ctx, t, pairs, len(cols),
		func(n int) string { return buildInsertSQL(table, cols, n) },
		func(args []any, p linkPair) []any { return append(args, appCode, p.left, p.right, now) },
	)
}
