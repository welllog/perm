package perm

import (
	"cmp"
	"context"
	"database/sql"
	"hash/fnv"
	"slices"

	"github.com/welllog/golib/setz"
	"github.com/welllog/golib/slicez"
)

func scanDataGrant(s rowScanner) (dataGrant, error) {
	var item dataGrant
	return item, s.Scan(&item.Subject, &item.RuleCode, &item.ScopeID)
}

func (r *sqlRepo) ListUserRoleCodes(ctx context.Context, appCode, userID string) ([]string, error) {
	return r.queryStrings(ctx,
		"SELECT role_code FROM auth_user_role WHERE app_code = ? AND user_id = ? ORDER BY role_code ASC",
		appCode, userID,
	)
}

func (r *sqlRepo) ListUsersRoleCodes(ctx context.Context, appCode string, userIDs []string) (map[string][]string, error) {
	uniqueUsers := slicez.Unique(nil, userIDs)
	result := make(map[string][]string, len(uniqueUsers))
	err := slicez.ChunkProcess(uniqueUsers, queryBatchSize, func(batch []string) error {
		wb := newWhereBuilder(1 + len(batch))
		wb.eq("app_code", appCode).inStrings("user_id", batch)
		return r.eachRow(ctx, "SELECT user_id, role_code FROM auth_user_role"+wb.clause(), wb.args, func(rows *sql.Rows) error {
			var uid, code string
			if err := rows.Scan(&uid, &code); err != nil {
				return err
			}
			result[uid] = append(result[uid], code)
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (r *sqlRepo) PageRoleUsers(ctx context.Context, appCode, roleCode string, offset, limit int) (Page[string], error) {
	var total int64
	if err := r.queryRow(ctx,
		"SELECT COUNT(*) FROM auth_user_role WHERE app_code = ? AND role_code = ?",
		appCode, roleCode,
	).Scan(&total); err != nil {
		return Page[string]{}, err
	}
	if total == 0 || int64(offset) >= total {
		return Page[string]{Items: []string{}, Total: total}, nil
	}
	userIDs, err := r.queryStrings(ctx,
		"SELECT user_id FROM auth_user_role WHERE app_code = ? AND role_code = ? ORDER BY user_id ASC LIMIT ? OFFSET ?",
		appCode, roleCode, limit, offset,
	)
	if err != nil {
		return Page[string]{}, err
	}
	return Page[string]{Items: userIDs, Total: total}, nil
}

func (r *sqlRepo) ListRoleUserIDs(ctx context.Context, appCode, roleCode string) ([]string, error) {
	return r.queryStrings(ctx,
		"SELECT user_id FROM auth_user_role WHERE app_code = ? AND role_code = ? ORDER BY user_id ASC",
		appCode, roleCode,
	)
}

func (r *sqlRepo) ListPermissionGrants(ctx context.Context, appCode, subject string, includeDisabled bool) ([]Grant, error) {
	query := "SELECT g.permission_code, g.effect FROM auth_grant AS g INNER JOIN auth_permission AS p ON g.app_code = p.app_code AND g.permission_code = p.permission_code AND g.perm_uid = p.perm_uid WHERE g.app_code = ? AND g.subject = ?"
	args := []any{appCode, subject}
	if !includeDisabled {
		query += " AND p.status = ?"
		args = append(args, Enabled)
	}
	query += " ORDER BY g.permission_code ASC"
	return querySlice(ctx, r, query, args, func(s rowScanner) (Grant, error) {
		var item Grant
		return item, s.Scan(&item.PermissionCode, &item.Effect)
	})
}

func (r *sqlRepo) ListSubjectsGrantUIDs(ctx context.Context, appCode string, subjects []string) ([]grantUID, error) {
	uniqueSubs := slicez.Unique(nil, subjects)
	if len(uniqueSubs) == 0 {
		return nil, nil
	}
	result := make([]grantUID, 0)
	err := slicez.ChunkProcess(uniqueSubs, queryBatchSize, func(batch []string) error {
		wb := newWhereBuilder(1 + len(batch))
		wb.eq("app_code", appCode).inStrings("subject", batch)
		return r.eachRow(ctx, "SELECT subject, perm_uid, effect FROM auth_grant"+wb.clause(), wb.args, func(rows *sql.Rows) error {
			var item grantUID
			if err := rows.Scan(&item.Subject, &item.PermUID, &item.Effect); err != nil {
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

func (r *sqlRepo) ListDataGrants(ctx context.Context, appCode, subject, ruleCode string) ([]string, error) {
	return r.queryStrings(ctx,
		"SELECT scope_id FROM auth_grant_data_scope WHERE app_code = ? AND subject = ? AND rule_code = ? ORDER BY scope_id ASC",
		appCode, subject, ruleCode,
	)
}

func (r *sqlRepo) ListSubjectDataGrants(ctx context.Context, appCode, subject string) ([]dataGrant, error) {
	return querySlice(ctx, r,
		"SELECT subject, rule_code, scope_id FROM auth_grant_data_scope WHERE app_code = ? AND subject = ? ORDER BY rule_code ASC, scope_id ASC",
		[]any{appCode, subject},
		scanDataGrant,
	)
}

func (r *sqlRepo) ListSubjectsDataGrants(ctx context.Context, appCode string, subjects, ruleCodes []string) ([]dataGrant, error) {
	uniqueSubs := slicez.Unique(nil, subjects)
	uniqueRules := slicez.Unique(nil, ruleCodes)
	if len(uniqueSubs) == 0 || len(uniqueRules) == 0 {
		return nil, nil
	}
	result := make([]dataGrant, 0)
	err := slicez.ChunkProcess(uniqueSubs, queryBatchSize, func(subBatch []string) error {
		return slicez.ChunkProcess(uniqueRules, queryBatchSize, func(ruleBatch []string) error {
			wb := newWhereBuilder(1 + len(subBatch) + len(ruleBatch))
			wb.eq("app_code", appCode).
				inStrings("subject", subBatch).
				inStrings("rule_code", ruleBatch)
			return r.eachRow(ctx, "SELECT subject, rule_code, scope_id FROM auth_grant_data_scope"+wb.clause(), wb.args, func(rows *sql.Rows) error {
				item, err := scanDataGrant(rows)
				if err != nil {
					return err
				}
				result = append(result, item)
				return nil
			})
		})
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (r *sqlRepo) ListSubjectsDataGrantsForScopes(ctx context.Context, appCode string, subjects, ruleCodes, scopeIDs []string) ([]dataGrant, error) {
	uniqueSubs := slicez.Unique(nil, subjects)
	uniqueRules := slicez.Unique(nil, ruleCodes)
	uniqueScopes := slicez.Unique(nil, scopeIDs)
	if len(uniqueSubs) == 0 || len(uniqueRules) == 0 || len(uniqueScopes) == 0 {
		return nil, nil
	}
	const scopeBatchCap = queryBatchSize - 1
	result := make([]dataGrant, 0)
	for sStart := 0; sStart < len(uniqueSubs); sStart += queryBatchSize {
		subBatch := uniqueSubs[sStart:min(sStart+queryBatchSize, len(uniqueSubs))]
		for rStart := 0; rStart < len(uniqueRules); rStart += queryBatchSize {
			ruleBatch := uniqueRules[rStart:min(rStart+queryBatchSize, len(uniqueRules))]
			for scStart := 0; scStart < len(uniqueScopes); scStart += scopeBatchCap {
				scopeBatch := uniqueScopes[scStart:min(scStart+scopeBatchCap, len(uniqueScopes))]
				candidates := scopeBatch
				if scStart == 0 {
					candidates = make([]string, 0, len(scopeBatch)+1)
					candidates = append(candidates, allDataScopeSentinel)
					candidates = append(candidates, scopeBatch...)
				}
				wb := newWhereBuilder(1 + len(subBatch) + len(ruleBatch) + len(candidates))
				wb.eq("app_code", appCode).
					inStrings("subject", subBatch).
					inStrings("rule_code", ruleBatch).
					inStrings("scope_id", candidates)
				allWildcard := false
				if err := r.eachRow(ctx, "SELECT subject, rule_code, scope_id FROM auth_grant_data_scope"+wb.clause(), wb.args, func(rows *sql.Rows) error {
					item, err := scanDataGrant(rows)
					if err != nil {
						return err
					}
					if len(uniqueRules) == 1 && item.ScopeID == allDataScopeSentinel {
						allWildcard = true
					}
					result = append(result, item)
					return nil
				}); err != nil {
					return nil, err
				}
				if allWildcard {
					return result, nil
				}
			}
		}
	}
	return result, nil
}

func (r *sqlRepo) ListFieldGrants(ctx context.Context, appCode, subject, permCode string) ([]FieldGrant, error) {
	return querySlice(ctx, r,
		"SELECT field_code, effect FROM auth_grant_field_rule WHERE app_code = ? AND subject = ? AND permission_code = ?",
		[]any{appCode, subject, permCode},
		func(s rowScanner) (FieldGrant, error) {
			var item FieldGrant
			return item, s.Scan(&item.FieldCode, &item.Effect)
		},
	)
}

func (r *sqlRepo) ListSubjectFieldGrants(ctx context.Context, appCode, subject string) ([]permissionFieldGrant, error) {
	return querySlice(ctx, r,
		"SELECT permission_code, field_code, effect FROM auth_grant_field_rule WHERE app_code = ? AND subject = ? ORDER BY permission_code ASC, field_code ASC",
		[]any{appCode, subject},
		func(s rowScanner) (permissionFieldGrant, error) {
			var item permissionFieldGrant
			return item, s.Scan(&item.PermissionCode, &item.FieldCode, &item.Effect)
		},
	)
}

func (r *sqlRepo) ListSubjectsFieldGrants(ctx context.Context, appCode string, subjects, permCodes []string) ([]subjectFieldGrant, error) {
	uniqueSubs := slicez.Unique(nil, subjects)
	uniquePerms := slicez.Unique(nil, permCodes)
	if len(uniqueSubs) == 0 || len(uniquePerms) == 0 {
		return nil, nil
	}
	result := make([]subjectFieldGrant, 0)
	err := slicez.ChunkProcess(uniqueSubs, queryBatchSize, func(subBatch []string) error {
		return slicez.ChunkProcess(uniquePerms, queryBatchSize, func(permBatch []string) error {
			wb := newWhereBuilder(1 + len(subBatch) + len(permBatch))
			wb.eq("app_code", appCode).
				inStrings("subject", subBatch).
				inStrings("permission_code", permBatch)
			return r.eachRow(ctx, "SELECT subject, permission_code, field_code, effect FROM auth_grant_field_rule"+wb.clause(), wb.args, func(rows *sql.Rows) error {
				var item subjectFieldGrant
				if err := rows.Scan(&item.Subject, &item.PermissionCode, &item.FieldCode, &item.Effect); err != nil {
					return err
				}
				result = append(result, item)
				return nil
			})
		})
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// 设计取舍（Intentional Trade-off）：以下 4 个全量覆盖写操作（ReplaceUserRoles、ReplacePermissionGrants、
// ReplaceDataGrants、ReplaceFieldGrants）均采用“先查当前集（FOR UPDATE）→ 对比差集 → 精准删/改/插”的 Diff 策略，
// 故意不对 auth_app / auth_role 加父行锁或表锁，以保留未变更行的审计时间与自增 ID、避免无变更写库与热点父行锁争用：
//   - PostgreSQL（READ COMMITTED）无范围锁且 EvalPlanQual 不会重扫并发新插行，因此先获取事务级 pg_advisory_xact_lock
//     串行化同主体的覆盖与单主体增删写（兼容 PgBouncer 事务池，且严格先于任何行锁避免死锁）：gr/fr/dr 按主体加锁（dr/fr 不按
//     规则码/权限码细分），用户维度按 ur 加锁；PurgeSubject 按 gr→fr→dr→ur 全局顺序获取同一组锁键。
//     按角色批量写用户的 AddRoleUsers/RemoveRoleUsers 故意不逐用户加咨询锁，避免大批量绑定的锁往返开销；单角色增删无 effect 覆盖语义，
//     不与覆盖写混写。适用前提与残留窗口：AddRoleUsers 与 PurgeSubject(USER) 并发时可能留下该用户的角色绑定，需要严格撤权时须串行化二者；
//   - MySQL InnoDB（REPEATABLE READ）下非空存量靠 Next-Key Lock 串行，仅首次空集双写可能触发 Gap Lock + Insert Intention Lock
//     死锁（可由上层重试）；SQLite 靠 BEGIN IMMEDIATE 写事务串行。

func advisoryLockKey(scope, appCode string, parts ...string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("perm:v1:"))
	_, _ = h.Write([]byte(scope))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(appCode))
	for _, p := range parts {
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(p))
	}
	return int64(h.Sum64())
}

func (t *sqlTxStore) lockGrantSubject(ctx context.Context, scope, appCode string, parts ...string) error {
	if t.dialect != Postgres {
		return nil
	}
	_, err := t.exec(ctx, "SELECT pg_advisory_xact_lock(?)", advisoryLockKey(scope, appCode, parts...))
	return err
}

func diffStringSet(current, target []string) (toDelete, toInsert []string) {
	curSet := setz.FromSlice(current)
	tgtSet := setz.FromSlice(target)
	for v := range curSet {
		if !tgtSet.Has(v) {
			toDelete = append(toDelete, v)
		}
	}
	for v := range tgtSet {
		if !curSet.Has(v) {
			toInsert = append(toInsert, v)
		}
	}
	slices.Sort(toDelete)
	slices.Sort(toInsert)
	return toDelete, toInsert
}

func (t *sqlTxStore) deleteScopedInBatches(
	ctx context.Context,
	table string,
	clearAll bool,
	codes []string,
	codeCol string,
	scopeWhere func(*whereBuilder),
) error {
	if clearAll {
		wb := newWhereBuilder(4)
		scopeWhere(wb)
		_, err := t.exec(ctx, "DELETE FROM "+table+wb.clause(), wb.args...)
		return err
	}
	return slicez.ChunkProcess(codes, queryBatchSize, func(batch []string) error {
		wb := newWhereBuilder(4 + len(batch))
		scopeWhere(wb)
		wb.inStrings(codeCol, batch)
		_, err := t.exec(ctx, "DELETE FROM "+table+wb.clause(), wb.args...)
		return err
	})
}

func (t *sqlTxStore) insertUserRoleRows(ctx context.Context, appCode string, items []string, buildPair func(string) (userID, roleCode string)) error {
	cols := []string{"app_code", "user_id", "role_code", "created_at", "updated_at"}
	conflictCols := []string{"app_code", "user_id", "role_code"}
	now := t.now()
	return batchWriteRows(ctx, t, items, len(cols),
		func(n int) string { return t.dialect.buildInsertIgnoreSQL("auth_user_role", cols, conflictCols, n) },
		func(args []any, item string) []any {
			uid, rcode := buildPair(item)
			return append(args, appCode, uid, rcode, now, now)
		},
	)
}

func (t *sqlTxStore) ReplaceUserRoles(ctx context.Context, appCode, userID string, roleCodes []string) (bool, error) {
	if err := t.lockGrantSubject(ctx, "ur", appCode, userID); err != nil {
		return false, err
	}
	current, err := t.queryStrings(ctx,
		"SELECT role_code FROM auth_user_role WHERE app_code = ? AND user_id = ?"+t.dialect.forUpdateClause(),
		appCode, userID,
	)
	if err != nil {
		return false, err
	}
	uniqueCodes := slicez.Unique(nil, roleCodes)
	toDelete, toInsert := diffStringSet(current, uniqueCodes)
	if len(toDelete) == 0 && len(toInsert) == 0 {
		return false, nil
	}
	if err := t.deleteScopedInBatches(ctx, "auth_user_role", len(uniqueCodes) == 0, toDelete, "role_code", func(wb *whereBuilder) {
		wb.eq("app_code", appCode).eq("user_id", userID)
	}); err != nil {
		return false, err
	}
	if err := t.insertUserRoleRows(ctx, appCode, toInsert, func(code string) (string, string) {
		return userID, code
	}); err != nil {
		return false, err
	}
	return true, nil
}

func (t *sqlTxStore) AddUserRoles(ctx context.Context, appCode, userID string, roleCodes []string) error {
	if err := t.lockGrantSubject(ctx, "ur", appCode, userID); err != nil {
		return err
	}
	return t.insertUserRoleRows(ctx, appCode, slicez.Unique(nil, roleCodes), func(code string) (string, string) {
		return userID, code
	})
}

func (t *sqlTxStore) RemoveUserRoles(ctx context.Context, appCode, userID string, roleCodes []string) error {
	if err := t.lockGrantSubject(ctx, "ur", appCode, userID); err != nil {
		return err
	}
	return t.deleteScopedInBatches(ctx, "auth_user_role", false, slicez.Unique(nil, roleCodes), "role_code", func(wb *whereBuilder) {
		wb.eq("app_code", appCode).eq("user_id", userID)
	})
}

func (t *sqlTxStore) AddRoleUsers(ctx context.Context, appCode, roleCode string, userIDs []string) error {
	return t.insertUserRoleRows(ctx, appCode, slicez.Unique(nil, userIDs), func(uid string) (string, string) {
		return uid, roleCode
	})
}

func (t *sqlTxStore) RemoveRoleUsers(ctx context.Context, appCode, roleCode string, userIDs []string) error {
	return t.deleteScopedInBatches(ctx, "auth_user_role", false, slicez.Unique(nil, userIDs), "user_id", func(wb *whereBuilder) {
		wb.eq("app_code", appCode).eq("role_code", roleCode)
	})
}

func (t *sqlTxStore) ReplacePermissionGrants(ctx context.Context, appCode, subject string, grants []grantWrite) (bool, error) {
	if err := t.lockGrantSubject(ctx, "gr", appCode, subject); err != nil {
		return false, err
	}
	type existingGrant struct {
		permUID uint64
		effect  Effect
	}
	current := make(map[string]existingGrant)
	if err := t.eachRow(ctx,
		"SELECT permission_code, perm_uid, effect FROM auth_grant WHERE app_code = ? AND subject = ?"+t.dialect.forUpdateClause(),
		[]any{appCode, subject},
		func(rows *sql.Rows) error {
			var (
				code    string
				permUID uint64
				effect  Effect
			)
			if err := rows.Scan(&code, &permUID, &effect); err != nil {
				return err
			}
			current[code] = existingGrant{permUID: permUID, effect: effect}
			return nil
		},
	); err != nil {
		return false, err
	}

	target := make(map[string]grantWrite, len(grants))
	for _, g := range grants {
		target[g.PermissionCode] = g
	}
	var toUpdate, toInsert []grantWrite
	for code, g := range target {
		if old, ok := current[code]; !ok {
			toInsert = append(toInsert, g)
		} else if old.effect != g.Effect || old.permUID != g.PermUID {
			toUpdate = append(toUpdate, g)
		}
	}
	var toDelete []string
	for code := range current {
		if _, ok := target[code]; !ok {
			toDelete = append(toDelete, code)
		}
	}
	if len(toDelete) == 0 && len(toUpdate) == 0 && len(toInsert) == 0 {
		return false, nil
	}

	slices.Sort(toDelete)
	slices.SortFunc(toUpdate, func(a, b grantWrite) int { return cmp.Compare(a.PermissionCode, b.PermissionCode) })
	slices.SortFunc(toInsert, func(a, b grantWrite) int { return cmp.Compare(a.PermissionCode, b.PermissionCode) })

	if err := t.deleteScopedInBatches(ctx, "auth_grant", len(grants) == 0, toDelete, "permission_code", func(wb *whereBuilder) {
		wb.eq("app_code", appCode).eq("subject", subject)
	}); err != nil {
		return false, err
	}

	now := t.now()
	if len(toUpdate) == 1 {
		if _, err := t.exec(ctx,
			"UPDATE auth_grant SET perm_uid = ?, effect = ?, updated_at = ? WHERE app_code = ? AND subject = ? AND permission_code = ?",
			toUpdate[0].PermUID, toUpdate[0].Effect, now, appCode, subject, toUpdate[0].PermissionCode,
		); err != nil {
			return false, translateWriteErr(err)
		}
	} else if len(toUpdate) > 1 {
		castBigIntExpr := t.dialect.castBigIntExpr()
		colNames := []string{"perm_uid", "effect"}
		if err := slicez.ChunkProcess(toUpdate, updateCaseBatchSize, func(batch []grantWrite) error {
			cb := newCaseUpdateBuilder("auth_grant", "permission_code", colNames, len(batch))
			for _, item := range batch {
				cb.addKey(item.PermissionCode)
				cb.whenExpr(0, item.PermissionCode, castBigIntExpr, item.PermUID)
				cb.whenVal(1, item.PermissionCode, item.Effect)
			}
			wb := newWhereBuilder(2 + len(batch))
			wb.eq("app_code", appCode).eq("subject", subject)
			query, args := cb.build("updated_at = ?", []any{now}, wb)
			_, err := t.exec(ctx, query, args...)
			return translateWriteErr(err)
		}); err != nil {
			return false, err
		}
	}

	if err := t.upsertPermissionGrantsAt(ctx, appCode, subject, toInsert, now); err != nil {
		return false, err
	}
	return true, nil
}

func (t *sqlTxStore) UpsertPermissionGrants(ctx context.Context, appCode, subject string, grants []grantWrite) error {
	if err := t.lockGrantSubject(ctx, "gr", appCode, subject); err != nil {
		return err
	}
	return t.upsertPermissionGrantsAt(ctx, appCode, subject, grants, t.now())
}

func (t *sqlTxStore) upsertPermissionGrantsAt(ctx context.Context, appCode, subject string, grants []grantWrite, now any) error {
	cols := []string{"app_code", "subject", "permission_code", "perm_uid", "effect", "created_at", "updated_at"}
	conflictCols := []string{"app_code", "subject", "permission_code"}
	updateCols := []string{"perm_uid", "effect", "updated_at"}
	return batchWriteRows(ctx, t, grants, len(cols),
		func(n int) string { return t.dialect.buildUpsertSQL("auth_grant", cols, conflictCols, updateCols, n) },
		func(args []any, g grantWrite) []any {
			return append(args, appCode, subject, g.PermissionCode, g.PermUID, g.Effect, now, now)
		},
	)
}

func (t *sqlTxStore) RemovePermissionGrants(ctx context.Context, appCode, subject string, permCodes []string) error {
	if err := t.lockGrantSubject(ctx, "gr", appCode, subject); err != nil {
		return err
	}
	return t.deleteScopedInBatches(ctx, "auth_grant", false, slicez.Unique(nil, permCodes), "permission_code", func(wb *whereBuilder) {
		wb.eq("app_code", appCode).eq("subject", subject)
	})
}

func (t *sqlTxStore) ReplaceDataGrants(ctx context.Context, appCode, subject, ruleCode string, scopeIDs []string) (bool, error) {
	if err := t.lockGrantSubject(ctx, "dr", appCode, subject); err != nil {
		return false, err
	}
	current, err := t.queryStrings(ctx,
		"SELECT scope_id FROM auth_grant_data_scope WHERE app_code = ? AND subject = ? AND rule_code = ?"+t.dialect.forUpdateClause(),
		appCode, subject, ruleCode,
	)
	if err != nil {
		return false, err
	}
	uniqueScopes := slicez.Unique(nil, scopeIDs)
	toDelete, toInsert := diffStringSet(current, uniqueScopes)
	if len(toDelete) == 0 && len(toInsert) == 0 {
		return false, nil
	}
	if err := t.deleteScopedInBatches(ctx, "auth_grant_data_scope", len(uniqueScopes) == 0, toDelete, "scope_id", func(wb *whereBuilder) {
		wb.eq("app_code", appCode).eq("subject", subject).eq("rule_code", ruleCode)
	}); err != nil {
		return false, err
	}

	cols := []string{"app_code", "subject", "rule_code", "scope_id", "created_at", "updated_at"}
	conflictCols := []string{"app_code", "subject", "rule_code", "scope_id"}
	now := t.now()
	if err := batchWriteRows(ctx, t, toInsert, len(cols),
		func(n int) string {
			return t.dialect.buildInsertIgnoreSQL("auth_grant_data_scope", cols, conflictCols, n)
		},
		func(args []any, scopeID string) []any {
			return append(args, appCode, subject, ruleCode, scopeID, now, now)
		},
	); err != nil {
		return false, err
	}
	return true, nil
}

func (t *sqlTxStore) ReplaceFieldGrants(ctx context.Context, appCode, subject, permCode string, access FieldAccess) (bool, error) {
	if err := t.lockGrantSubject(ctx, "fr", appCode, subject); err != nil {
		return false, err
	}
	current := make(map[string]FieldEffect)
	if err := t.eachRow(ctx,
		"SELECT field_code, effect FROM auth_grant_field_rule WHERE app_code = ? AND subject = ? AND permission_code = ?"+t.dialect.forUpdateClause(),
		[]any{appCode, subject, permCode},
		func(rows *sql.Rows) error {
			var (
				field  string
				effect FieldEffect
			)
			if err := rows.Scan(&field, &effect); err != nil {
				return err
			}
			current[field] = effect
			return nil
		},
	); err != nil {
		return false, err
	}

	var toDelete []string
	var toUpdate, toInsert []FieldGrant
	for field, effect := range access {
		if oldEffect, ok := current[field]; !ok {
			toInsert = append(toInsert, FieldGrant{FieldCode: field, Effect: effect})
		} else if oldEffect != effect {
			toUpdate = append(toUpdate, FieldGrant{FieldCode: field, Effect: effect})
		}
	}
	for field := range current {
		if _, ok := access[field]; !ok {
			toDelete = append(toDelete, field)
		}
	}
	if len(toDelete) == 0 && len(toUpdate) == 0 && len(toInsert) == 0 {
		return false, nil
	}

	slices.Sort(toDelete)
	slices.SortFunc(toUpdate, func(a, b FieldGrant) int { return cmp.Compare(a.FieldCode, b.FieldCode) })
	slices.SortFunc(toInsert, func(a, b FieldGrant) int { return cmp.Compare(a.FieldCode, b.FieldCode) })

	if err := t.deleteScopedInBatches(ctx, "auth_grant_field_rule", len(access) == 0, toDelete, "field_code", func(wb *whereBuilder) {
		wb.eq("app_code", appCode).eq("subject", subject).eq("permission_code", permCode)
	}); err != nil {
		return false, err
	}

	now := t.now()
	if len(toUpdate) == 1 {
		if _, err := t.exec(ctx,
			"UPDATE auth_grant_field_rule SET effect = ?, updated_at = ? WHERE app_code = ? AND subject = ? AND permission_code = ? AND field_code = ?",
			toUpdate[0].Effect, now, appCode, subject, permCode, toUpdate[0].FieldCode,
		); err != nil {
			return false, translateWriteErr(err)
		}
	} else if len(toUpdate) > 1 {
		colNames := []string{"effect"}
		if err := slicez.ChunkProcess(toUpdate, updateCaseBatchSize, func(batch []FieldGrant) error {
			cb := newCaseUpdateBuilder("auth_grant_field_rule", "field_code", colNames, len(batch))
			for _, item := range batch {
				cb.addKey(item.FieldCode)
				cb.whenVal(0, item.FieldCode, item.Effect)
			}
			wb := newWhereBuilder(3 + len(batch))
			wb.eq("app_code", appCode).eq("subject", subject).eq("permission_code", permCode)
			query, args := cb.build("updated_at = ?", []any{now}, wb)
			_, err := t.exec(ctx, query, args...)
			return translateWriteErr(err)
		}); err != nil {
			return false, err
		}
	}

	cols := []string{"app_code", "subject", "permission_code", "field_code", "effect", "created_at", "updated_at"}
	conflictCols := []string{"app_code", "subject", "permission_code", "field_code"}
	updateCols := []string{"effect", "updated_at"}
	if err := batchWriteRows(ctx, t, toInsert, len(cols),
		func(n int) string {
			return t.dialect.buildUpsertSQL("auth_grant_field_rule", cols, conflictCols, updateCols, n)
		},
		func(args []any, item FieldGrant) []any {
			return append(args, appCode, subject, permCode, item.FieldCode, item.Effect, now, now)
		},
	); err != nil {
		return false, err
	}
	return true, nil
}

// PurgeSubject 删除主体的全部授权与（USER）角色绑定。PostgreSQL 下先按全局固定顺序 gr→fr→dr→ur 获取同主体咨询锁，
// 与覆盖写/增删写使用的锁键一一对应，使撤权与并发授权写串行，避免 READ COMMITTED 下漏删并发新插行。
// 锁严格先于任何 DELETE 获取；其余写事务至多持 1 把咨询锁且按同一全局顺序获取，因此不会形成死锁环。
func (t *sqlTxStore) PurgeSubject(ctx context.Context, appCode string, subject Subject) error {
	subStr := subject.String()
	for _, scope := range []string{"gr", "fr", "dr"} {
		if err := t.lockGrantSubject(ctx, scope, appCode, subStr); err != nil {
			return err
		}
	}
	if subject.Type() == "USER" {
		if err := t.lockGrantSubject(ctx, "ur", appCode, subject.Key()); err != nil {
			return err
		}
	}
	for _, table := range []string{"auth_grant", "auth_grant_data_scope", "auth_grant_field_rule"} {
		if _, err := t.exec(ctx,
			"DELETE FROM "+table+" WHERE app_code = ? AND subject = ?",
			appCode, subStr,
		); err != nil {
			return err
		}
	}
	if subject.Type() == "USER" {
		if _, err := t.exec(ctx,
			"DELETE FROM auth_user_role WHERE app_code = ? AND user_id = ?",
			appCode, subject.Key(),
		); err != nil {
			return err
		}
	}
	return nil
}
