package perm

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/welllog/golib/slicez"
)

const (
	appSelectCols         = "app_code, app_name, status, created_at, updated_at"
	subjectTypeSelectCols = "app_code, subject_type, contributor, created_at, updated_at"
	roleSelectCols        = "app_code, role_code, role_name, description, status, is_super, created_at, updated_at"
)

func (r *sqlRepo) scanApp(s rowScanner) (App, error) {
	var item App
	createdAt, updated := r.newSQLTime(), r.newSQLTime()
	if err := s.Scan(&item.AppCode, &item.AppName, &item.Status, &createdAt, &updated); err != nil {
		return App{}, err
	}
	item.CreatedAt = createdAt.Time
	item.UpdatedAt = updated.Time
	return item, nil
}

func (r *sqlRepo) scanSubjectType(s rowScanner) (SubjectType, error) {
	var item SubjectType
	createdAt, updated := r.newSQLTime(), r.newSQLTime()
	if err := s.Scan(&item.AppCode, &item.SubjectType, &item.Contributor, &createdAt, &updated); err != nil {
		return SubjectType{}, err
	}
	item.CreatedAt = createdAt.Time
	item.UpdatedAt = updated.Time
	return item, nil
}

func (r *sqlRepo) scanRole(s rowScanner) (RoleInfo, error) {
	var item RoleInfo
	createdAt, updated := r.newSQLTime(), r.newSQLTime()
	if err := s.Scan(&item.AppCode, &item.RoleCode, &item.RoleName, &item.Description, &item.Status, &item.IsSuper, &createdAt, &updated); err != nil {
		return RoleInfo{}, err
	}
	item.CreatedAt = createdAt.Time
	item.UpdatedAt = updated.Time
	return item, nil
}

func scanRoleBrief(s rowScanner) (RoleBrief, error) {
	var item RoleBrief
	return item, s.Scan(&item.RoleCode, &item.RoleName, &item.Status, &item.IsSuper)
}

func (r *sqlRepo) GetApp(ctx context.Context, appCode string) (App, error) {
	app, err := r.scanApp(r.queryRow(ctx,
		"SELECT "+appSelectCols+" FROM auth_app WHERE app_code = ?",
		appCode,
	))
	if err != nil {
		return App{}, translateReadErr(err)
	}
	return app, nil
}

func (r *sqlRepo) GetAppRuntime(ctx context.Context, appCode string) (appRuntime, error) {
	var rt appRuntime
	err := r.queryRow(ctx,
		"SELECT status, revision FROM auth_app WHERE app_code = ?",
		appCode,
	).Scan(&rt.Status, &rt.Revision)
	if err != nil {
		return appRuntime{}, translateReadErr(err)
	}
	return rt, nil
}

func (r *sqlRepo) GetAppRevision(ctx context.Context, appCode string) (uint64, error) {
	var rev uint64
	err := r.queryRow(ctx,
		"SELECT revision FROM auth_app WHERE app_code = ?",
		appCode,
	).Scan(&rev)
	if err != nil {
		return 0, translateReadErr(err)
	}
	return rev, nil
}

func (r *sqlRepo) ListApps(ctx context.Context, offset, limit int, includeDisabled bool) (Page[App], error) {
	wb := newWhereBuilder(1)
	if !includeDisabled {
		wb.eq("status", Enabled)
	}
	whereClause := wb.clause()

	var total int64
	if err := r.queryRow(ctx, "SELECT COUNT(*) FROM auth_app"+whereClause, wb.args...).Scan(&total); err != nil {
		return Page[App]{}, err
	}
	if total == 0 || int64(offset) >= total {
		return Page[App]{Items: []App{}, Total: total}, nil
	}
	items, err := querySlice(ctx, r,
		"SELECT "+appSelectCols+" FROM auth_app"+whereClause+" ORDER BY id ASC LIMIT ? OFFSET ?",
		wb.argsWith(limit, offset),
		r.scanApp,
	)
	if err != nil {
		return Page[App]{}, err
	}
	return Page[App]{Items: items, Total: total}, nil
}

func (r *sqlRepo) GetSubjectType(ctx context.Context, appCode, subjectType string) (SubjectType, error) {
	item, err := r.scanSubjectType(r.queryRow(ctx,
		"SELECT "+subjectTypeSelectCols+" FROM auth_subject_type WHERE app_code = ? AND subject_type = ?",
		appCode, subjectType,
	))
	if err != nil {
		return SubjectType{}, translateReadErr(err)
	}
	return item, nil
}

func (r *sqlRepo) ListSubjectTypes(ctx context.Context, appCode string) ([]SubjectType, error) {
	return querySlice(ctx, r,
		"SELECT "+subjectTypeSelectCols+" FROM auth_subject_type WHERE app_code = ? ORDER BY subject_type ASC",
		[]any{appCode},
		r.scanSubjectType,
	)
}

func (r *sqlRepo) GetRole(ctx context.Context, appCode, roleCode string) (RoleInfo, error) {
	item, err := r.scanRole(r.queryRow(ctx,
		"SELECT "+roleSelectCols+" FROM auth_role WHERE app_code = ? AND role_code = ?",
		appCode, roleCode,
	))
	if err != nil {
		return RoleInfo{}, translateReadErr(err)
	}
	return item, nil
}

func (r *sqlRepo) ListRoles(ctx context.Context, appCode string, opts RoleListOptions) (Page[RoleInfo], error) {
	wb := newWhereBuilder(6)
	wb.eq("app_code", appCode)
	if opts.Status != "" {
		wb.eq("status", opts.Status)
	} else if !opts.IncludeDisabled {
		wb.eq("status", Enabled)
	}
	if opts.IsSuper != nil {
		wb.eq("is_super", *opts.IsSuper)
	}
	if kw := strings.TrimSpace(opts.Keyword); kw != "" {
		// 设计取舍（Intentional Trade-off）：直接以 "%"+kw+"%" 下推 (role_code LIKE ? OR role_name LIKE ?)，
		// 不在库内叠加 LOWER(...) 大小写折叠或转义 %/_ 通配符，以保持 SQL 简洁并避免函数包裹破坏底层排序规则/索引评估。
		// 适用前提：管理端角色搜索场景，由业务侧在写入与查询时自行统一大小写规范，大小写与通配符行为遵循底层数据库自身的 SQL LIKE 规则。
		pattern := "%" + kw + "%"
		wb.and("(role_code LIKE ? OR role_name LIKE ?)", pattern, pattern)
	}
	whereClause := wb.clause()

	var total int64
	if err := r.queryRow(ctx, "SELECT COUNT(*) FROM auth_role"+whereClause, wb.args...).Scan(&total); err != nil {
		return Page[RoleInfo]{}, err
	}
	if total == 0 || int64(opts.Offset) >= total {
		return Page[RoleInfo]{Items: []RoleInfo{}, Total: total}, nil
	}
	items, err := querySlice(ctx, r,
		"SELECT "+roleSelectCols+" FROM auth_role"+whereClause+" ORDER BY id ASC LIMIT ? OFFSET ?",
		wb.argsWith(opts.Limit, opts.Offset),
		r.scanRole,
	)
	if err != nil {
		return Page[RoleInfo]{}, err
	}
	return Page[RoleInfo]{Items: items, Total: total}, nil
}

func (r *sqlRepo) ListRoleBriefs(ctx context.Context, appCode string, includeDisabled bool) ([]RoleBrief, error) {
	wb := newWhereBuilder(2)
	wb.eq("app_code", appCode)
	if !includeDisabled {
		wb.eq("status", Enabled)
	}
	return querySlice(ctx, r,
		"SELECT role_code, role_name, status, is_super FROM auth_role"+wb.clause()+" ORDER BY role_code ASC",
		wb.args,
		scanRoleBrief,
	)
}

func (r *sqlRepo) ListRolesByCodes(ctx context.Context, appCode string, roleCodes []string) ([]RoleBrief, error) {
	uniqueCodes := slicez.Unique(nil, roleCodes)
	if len(uniqueCodes) == 0 {
		return nil, nil
	}
	result := make([]RoleBrief, 0, len(uniqueCodes))
	err := slicez.ChunkProcess(uniqueCodes, queryBatchSize, func(batch []string) error {
		wb := newWhereBuilder(1 + len(batch))
		wb.eq("app_code", appCode).inStrings("role_code", batch)
		return r.eachRow(ctx, "SELECT role_code, role_name, status, is_super FROM auth_role"+wb.clause(), wb.args, func(rows *sql.Rows) error {
			item, err := scanRoleBrief(rows)
			if err != nil {
				return err
			}
			result = append(result, item)
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (r *sqlRepo) HasRoleUsers(ctx context.Context, appCode, roleCode string) (bool, error) {
	return r.exists(ctx,
		"SELECT 1 FROM auth_user_role WHERE app_code = ? AND role_code = ? LIMIT 1",
		appCode, roleCode,
	)
}

func (r *sqlRepo) CountRoleUsers(ctx context.Context, appCode string, roleCodes []string) (map[string]int64, error) {
	uniqueCodes := slicez.Unique(nil, roleCodes)
	counts := make(map[string]int64, len(uniqueCodes))
	err := slicez.ChunkProcess(uniqueCodes, queryBatchSize, func(batch []string) error {
		wb := newWhereBuilder(1 + len(batch))
		wb.eq("app_code", appCode).inStrings("role_code", batch)
		return r.eachRow(ctx, "SELECT role_code, COUNT(*) FROM auth_user_role"+wb.clause()+" GROUP BY role_code", wb.args, func(rows *sql.Rows) error {
			var (
				code  string
				total int64
			)
			if err := rows.Scan(&code, &total); err != nil {
				return err
			}
			counts[code] = total
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return counts, nil
}

func (t *sqlTxStore) LockApp(ctx context.Context, appCode string) (appRuntime, error) {
	var rt appRuntime
	err := t.queryRow(ctx,
		"SELECT app_name, status, perm_uid_seq, revision FROM auth_app WHERE app_code = ?"+t.dialect.forUpdateClause(),
		appCode,
	).Scan(&rt.AppName, &rt.Status, &rt.PermUIDSeq, &rt.Revision)
	if err != nil {
		return appRuntime{}, translateReadErr(err)
	}
	return rt, nil
}

func (t *sqlTxStore) IncrementAppRevision(ctx context.Context, appCode string) error {
	res, err := t.exec(ctx,
		"UPDATE auth_app SET revision = revision + 1, updated_at = ? WHERE app_code = ?",
		t.now(), appCode,
	)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func (t *sqlTxStore) ReservePermUIDs(ctx context.Context, appCode string, count uint64) (uint64, error) {
	var seq uint64
	err := t.queryRow(ctx,
		"SELECT perm_uid_seq FROM auth_app WHERE app_code = ?"+t.dialect.forUpdateClause(),
		appCode,
	).Scan(&seq)
	if err != nil {
		return 0, translateReadErr(err)
	}
	const maxPermUIDLimit = maxBitmapPermUID + 1
	if seq > maxPermUIDLimit || count > maxPermUIDLimit-seq {
		return 0, fmt.Errorf("%w: UID exhausted", ErrInvalid)
	}
	if _, err := t.exec(ctx,
		"UPDATE auth_app SET perm_uid_seq = ?, updated_at = ? WHERE app_code = ?",
		seq+count, t.now(), appCode,
	); err != nil {
		return 0, err
	}
	return seq, nil
}

func (t *sqlTxStore) LockRoleForUpdate(ctx context.Context, appCode, roleCode string) (RoleInfo, error) {
	item, err := t.scanRole(t.queryRow(ctx,
		"SELECT "+roleSelectCols+" FROM auth_role WHERE app_code = ? AND role_code = ?"+t.dialect.forUpdateClause(),
		appCode, roleCode,
	))
	if err != nil {
		return RoleInfo{}, translateReadErr(err)
	}
	return item, nil
}

func (t *sqlTxStore) CreateApp(ctx context.Context, input CreateAppInput) error {
	now := t.now()
	_, err := t.exec(ctx,
		"INSERT INTO auth_app (app_code, app_name, status, perm_uid_seq, revision, created_at, updated_at) VALUES (?, ?, ?, 0, 1, ?, ?)",
		input.AppCode, input.AppName, input.Status, now, now,
	)
	return translateWriteErr(err)
}

func (t *sqlTxStore) UpdateApp(ctx context.Context, appCode string, input UpdateAppInput, bumpRev bool) error {
	sets := []string{"app_name = ?"}
	args := []any{input.AppName}
	if input.Status != "" {
		sets = append(sets, "status = ?")
		args = append(args, input.Status)
	}
	if bumpRev {
		sets = append(sets, "revision = revision + 1")
	}
	sets = append(sets, "updated_at = ?")
	args = append(args, t.now(), appCode)

	res, err := t.exec(ctx, "UPDATE auth_app SET "+strings.Join(sets, ", ")+" WHERE app_code = ?", args...)
	if err != nil {
		return translateWriteErr(err)
	}
	return t.ensureExistsOnZeroAffected(ctx, res, "SELECT 1 FROM auth_app WHERE app_code = ? LIMIT 1", appCode)
}

func (t *sqlTxStore) UpdateAppStatus(ctx context.Context, appCode string, status Status) error {
	_, err := t.exec(ctx,
		"UPDATE auth_app SET status = ?, revision = revision + 1, updated_at = ? WHERE app_code = ?",
		status, t.now(), appCode,
	)
	return err
}

func (t *sqlTxStore) HasAppDefinitions(ctx context.Context, appCode string) (bool, error) {
	tables := []string{
		"auth_subject_type",
		"auth_role",
		"auth_permission_group",
		"auth_permission",
		"auth_data_rule",
		"auth_menu",
		"auth_user_role",
		"auth_grant",
		"auth_grant_data_scope",
		"auth_grant_field_rule",
	}
	for _, table := range tables {
		has, err := t.exists(ctx, "SELECT 1 FROM "+table+" WHERE app_code = ? LIMIT 1", appCode)
		if err != nil || has {
			return has, err
		}
	}
	return false, nil
}

func (t *sqlTxStore) ListAppCacheSubjects(ctx context.Context, appCode string) ([]string, []string, []string, error) {
	userIDs, err := t.queryStrings(ctx, "SELECT DISTINCT user_id FROM auth_user_role WHERE app_code = ?", appCode)
	if err != nil {
		return nil, nil, nil, err
	}
	grantSubjects, err := t.queryStrings(ctx, "SELECT DISTINCT subject FROM auth_grant WHERE app_code = ?", appCode)
	if err != nil {
		return nil, nil, nil, err
	}
	roleCodes, err := t.queryStrings(ctx, "SELECT role_code FROM auth_role WHERE app_code = ?", appCode)
	if err != nil {
		return nil, nil, nil, err
	}
	return userIDs, grantSubjects, roleCodes, nil
}

func (t *sqlTxStore) DeleteAppCascade(ctx context.Context, appCode string) error {
	tables := []string{
		"auth_menu_permission",
		"auth_menu",
		"auth_permission_data_rule",
		"auth_permission_resource",
		"auth_grant",
		"auth_grant_data_scope",
		"auth_data_rule",
		"auth_grant_field_rule",
		"auth_permission",
		"auth_permission_group",
		"auth_user_role",
		"auth_role",
		"auth_subject_type",
		"auth_app",
	}
	for _, table := range tables {
		if _, err := t.exec(ctx, "DELETE FROM "+table+" WHERE app_code = ?", appCode); err != nil {
			return err
		}
	}
	return nil
}

func (t *sqlTxStore) UpsertSubjectTypes(ctx context.Context, appCode string, inputs []SubjectTypeInput) error {
	dedup := dedupLastBy(inputs, func(in SubjectTypeInput) string { return in.SubjectType })
	cols := []string{"app_code", "subject_type", "contributor", "created_at", "updated_at"}
	conflictCols := []string{"app_code", "subject_type"}
	updateCols := []string{"contributor", "updated_at"}
	now := t.now()
	return batchWriteRows(ctx, t, dedup, len(cols),
		func(n int) string {
			return t.dialect.buildUpsertSQL("auth_subject_type", cols, conflictCols, updateCols, n)
		},
		func(args []any, item SubjectTypeInput) []any {
			return append(args, appCode, item.SubjectType, item.Contributor, now, now)
		},
	)
}

func (t *sqlTxStore) DeleteSubjectTypes(ctx context.Context, appCode string, subjectTypes []string) error {
	return t.deleteByAppAndCodes(ctx, []string{"auth_subject_type"}, appCode, "subject_type", subjectTypes)
}

func (t *sqlTxStore) PurgeSubjectTypesFunctionalGrants(ctx context.Context, appCode string, subjectTypes []string, collectSubjects bool) ([]string, error) {
	uniqueTypes := slicez.Unique(nil, subjectTypes)
	const typeBatchSize = 100
	var purged []string
	err := slicez.ChunkProcess(uniqueTypes, typeBatchSize, func(batch []string) error {
		clauses := make([]string, 0, len(batch))
		args := make([]any, 0, 1+len(batch)*2)
		args = append(args, appCode)
		for _, st := range batch {
			clause, cArgs := t.dialect.subjectTypePrefixClause("subject", st)
			clauses = append(clauses, clause)
			args = append(args, cArgs...)
		}
		whereCond := strings.Join(clauses, " OR ")
		if collectSubjects && t.dialect == Postgres {
			subs, err := t.queryStrings(ctx,
				"WITH deleted AS (DELETE FROM auth_grant WHERE app_code = ? AND ("+whereCond+") RETURNING subject) SELECT DISTINCT subject FROM deleted",
				args...,
			)
			if err != nil {
				return err
			}
			purged = append(purged, subs...)
			return nil
		}
		// 设计取舍（Intentional Trade-off）：非 PG 分支为“快照 SELECT + 当前读 DELETE”。MySQL RR 下二者之间并发新增的同类型授权
		// 可能被 DELETE 删除却未出现在 purged 列表中，其 gr: 缓存键（不含 revision）会残留至 CacheTTL。
		// 适用前提：类型切换与授权写入不并发，或接受 CacheTTL 内的残留窗口；窗口较窄，改为 FOR UPDATE 当前读暂不采用。
		if collectSubjects {
			subs, err := t.queryStrings(ctx,
				"SELECT DISTINCT subject FROM auth_grant WHERE app_code = ? AND ("+whereCond+")",
				args...,
			)
			if err != nil {
				return err
			}
			purged = append(purged, subs...)
		}
		_, err := t.exec(ctx,
			"DELETE FROM auth_grant WHERE app_code = ? AND ("+whereCond+")",
			args...,
		)
		return err
	})
	if err != nil {
		return nil, err
	}
	return uniqueSortedInPlace(purged), nil
}

func (t *sqlTxStore) CreateRole(ctx context.Context, appCode string, input CreateRoleInput) error {
	now := t.now()
	_, err := t.exec(ctx,
		"INSERT INTO auth_role (app_code, role_code, role_name, description, status, is_super, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
		appCode, input.RoleCode, input.RoleName, input.Description, input.Status, input.IsSuper, now, now,
	)
	return translateWriteErr(err)
}

func (t *sqlTxStore) UpdateRole(ctx context.Context, appCode string, input UpdateRoleInput) error {
	sets := []string{"role_name = ?", "description = ?"}
	args := []any{input.RoleName, input.Description}
	if input.Status != "" {
		sets = append(sets, "status = ?")
		args = append(args, input.Status)
	}
	sets = append(sets, "updated_at = ?")
	args = append(args, t.now(), appCode, input.RoleCode)

	res, err := t.exec(ctx, "UPDATE auth_role SET "+strings.Join(sets, ", ")+" WHERE app_code = ? AND role_code = ?", args...)
	if err != nil {
		return translateWriteErr(err)
	}
	return t.ensureExistsOnZeroAffected(ctx, res, "SELECT 1 FROM auth_role WHERE app_code = ? AND role_code = ? LIMIT 1", appCode, input.RoleCode)
}

func (t *sqlTxStore) UpdateRoleStatus(ctx context.Context, appCode, roleCode string, status Status) error {
	_, err := t.exec(ctx,
		"UPDATE auth_role SET status = ?, updated_at = ? WHERE app_code = ? AND role_code = ?",
		status, t.now(), appCode, roleCode,
	)
	return err
}

func (t *sqlTxStore) DeleteRoleCascade(ctx context.Context, appCode, roleCode string) error {
	subject := Role(roleCode).String()
	for _, table := range []string{"auth_grant", "auth_grant_data_scope", "auth_grant_field_rule"} {
		if _, err := t.exec(ctx,
			"DELETE FROM "+table+" WHERE app_code = ? AND subject = ?",
			appCode, subject,
		); err != nil {
			return err
		}
	}
	if _, err := t.exec(ctx,
		"DELETE FROM auth_user_role WHERE app_code = ? AND role_code = ?",
		appCode, roleCode,
	); err != nil {
		return err
	}
	_, err := t.exec(ctx,
		"DELETE FROM auth_role WHERE app_code = ? AND role_code = ?",
		appCode, roleCode,
	)
	return err
}
