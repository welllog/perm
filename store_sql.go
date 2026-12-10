package perm

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"time"

	"github.com/welllog/golib/slicez"
	"github.com/welllog/perm/internal/bitmap"
)

const (
	queryBatchSize        = 500
	writeBatchSize        = 200
	updateCaseBatchSize   = 100
	deleteTupleBatchSize  = 100
	sqliteRollbackTimeout = 5 * time.Second
	maxBitmapPermUID      = bitmap.MaxPermUID
)

type sqlRunner interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type rowScanner interface {
	Scan(dest ...any) error
}

type sqlRepo struct {
	runner  sqlRunner
	dialect Dialect
	loc     *time.Location
}

type sqlStore struct {
	*sqlRepo
	db *sql.DB
}

type sqlTxStore struct {
	*sqlRepo
}

var _ storeBackend = (*sqlStore)(nil)
var _ storeTx = (*sqlTxStore)(nil)

func newSQLStore(db *sql.DB, dialect Dialect, loc *time.Location) *sqlStore {
	if loc == nil {
		loc = time.Local
	}
	return &sqlStore{
		sqlRepo: &sqlRepo{runner: db, dialect: dialect, loc: loc},
		db:      db,
	}
}

func (r *sqlRepo) now() time.Time {
	return time.Now().In(r.loc)
}

func (r *sqlRepo) newSQLTime() sqlTime {
	return sqlTime{loc: r.loc}
}

func (r *sqlRepo) exec(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return r.runner.ExecContext(ctx, r.dialect.rebind(query), args...)
}

func (r *sqlRepo) query(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return r.runner.QueryContext(ctx, r.dialect.rebind(query), args...)
}

func (r *sqlRepo) queryRow(ctx context.Context, query string, args ...any) *sql.Row {
	return r.runner.QueryRowContext(ctx, r.dialect.rebind(query), args...)
}

func (r *sqlRepo) eachRow(ctx context.Context, query string, args []any, fn func(*sql.Rows) error) error {
	rows, err := r.query(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		if err := fn(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

func querySlice[T any](ctx context.Context, r *sqlRepo, query string, args []any, scan func(rowScanner) (T, error)) ([]T, error) {
	items := make([]T, 0)
	err := r.eachRow(ctx, query, args, func(rows *sql.Rows) error {
		item, err := scan(rows)
		if err != nil {
			return err
		}
		items = append(items, item)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return items, nil
}

func (r *sqlRepo) queryStrings(ctx context.Context, query string, args ...any) ([]string, error) {
	return querySlice(ctx, r, query, args, func(s rowScanner) (string, error) {
		var val string
		return val, s.Scan(&val)
	})
}

func (r *sqlRepo) queryStringMap(ctx context.Context, query string, args ...any) (map[string]string, error) {
	result := make(map[string]string)
	err := r.eachRow(ctx, query, args, func(rows *sql.Rows) error {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return err
		}
		result[k] = v
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (r *sqlRepo) exists(ctx context.Context, query string, args ...any) (bool, error) {
	var dummy int
	err := r.queryRow(ctx, query, args...).Scan(&dummy)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func (r *sqlRepo) listExistingCodes(ctx context.Context, table, codeCol, appCode string, codes []string) (map[string]bool, error) {
	uniqueCodes := slicez.Unique(nil, codes)
	result := make(map[string]bool, len(uniqueCodes))
	err := slicez.ChunkProcess(uniqueCodes, queryBatchSize, func(batch []string) error {
		wb := newWhereBuilder(1 + len(batch))
		wb.eq("app_code", appCode).inStrings(codeCol, batch)
		found, err := r.queryStrings(ctx, "SELECT "+codeCol+" FROM "+table+wb.clause(), wb.args...)
		if err != nil {
			return err
		}
		for _, code := range found {
			result[code] = true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func runTx(commit func() error, rollback func(), fn func() error) error {
	committed := false
	defer func() {
		if recovered := recover(); recovered != nil {
			rollback()
			panic(recovered)
		}
		if !committed {
			rollback()
		}
	}()
	if err := fn(); err != nil {
		return err
	}
	if err := commit(); err != nil {
		return err
	}
	committed = true
	return nil
}

// ReadTransaction 提供只读一致性快照事务，保证跨多表导出看到同一提交时刻的视图且不阻塞并发写。
// 设计取舍（Intentional Trade-off）：前提是 DSN 不得设置 _txlock=immediate。go-sqlite3 会对所有事务（含只读）发 BEGIN IMMEDIATE 并忽略 ReadOnly，
// 此时导出期间会阻塞并发写入；本包不改写 DSN，由部署方保证该前提。
func (s *sqlStore) ReadTransaction(ctx context.Context, fn func(storeReader) error) error {
	opts := &sql.TxOptions{ReadOnly: true}
	if s.dialect != SQLite {
		opts.Isolation = sql.LevelRepeatableRead
	}
	tx, err := s.db.BeginTx(ctx, opts)
	if err != nil {
		return err
	}
	return runTx(tx.Commit, func() { _ = tx.Rollback() }, func() error {
		return fn(&sqlRepo{runner: tx, dialect: s.dialect, loc: s.loc})
	})
}

func rollbackSQLiteConn(ctx context.Context, conn *sql.Conn) {
	rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sqliteRollbackTimeout)
	defer cancel()
	if _, err := conn.ExecContext(rbCtx, "ROLLBACK"); err != nil {
		// ROLLBACK 失败（或连接事务状态已异常）时将底层连接标记为 ErrBadConn 销毁，禁止带锁脏连接回到连接池。
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	}
}

// Transaction 提供原子事务；SQLite 写事务绑定单连接并以 BEGIN IMMEDIATE 启动，避免并发锁升级死锁。
func (s *sqlStore) Transaction(ctx context.Context, fn func(storeTx) error) error {
	if s.dialect == SQLite {
		conn, err := s.db.Conn(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
			return err
		}
		commit := func() error {
			_, err := conn.ExecContext(ctx, "COMMIT")
			return err
		}
		return runTx(commit, func() { rollbackSQLiteConn(ctx, conn) }, func() error {
			return fn(&sqlTxStore{sqlRepo: &sqlRepo{runner: conn, dialect: s.dialect, loc: s.loc}})
		})
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	return runTx(tx.Commit, func() { _ = tx.Rollback() }, func() error {
		return fn(&sqlTxStore{sqlRepo: &sqlRepo{runner: tx, dialect: s.dialect, loc: s.loc}})
	})
}

func dedupLastBy[T any, K comparable](items []T, key func(T) K) []T {
	dedup := make([]T, 0, len(items))
	indexByKey := make(map[K]int, len(items))
	for _, item := range items {
		k := key(item)
		if idx, ok := indexByKey[k]; ok {
			dedup[idx] = item
		} else {
			indexByKey[k] = len(dedup)
			dedup = append(dedup, item)
		}
	}
	return dedup
}

func batchWriteRows[T any](
	ctx context.Context,
	t *sqlTxStore,
	items []T,
	colCount int,
	buildSQL func(rowCount int) string,
	appendRow func(args []any, item T) []any,
) error {
	return slicez.ChunkProcess(items, writeBatchSize, func(batch []T) error {
		args := make([]any, 0, len(batch)*colCount)
		for _, item := range batch {
			args = appendRow(args, item)
		}
		_, err := t.exec(ctx, buildSQL(len(batch)), args...)
		return translateWriteErr(err)
	})
}

func (t *sqlTxStore) deleteByAppAndCodes(ctx context.Context, tables []string, appCode, col string, codes []string) error {
	uniqueCodes := slicez.Unique(nil, codes)
	return slicez.ChunkProcess(uniqueCodes, queryBatchSize, func(batch []string) error {
		wb := newWhereBuilder(1 + len(batch))
		wb.eq("app_code", appCode).inStrings(col, batch)
		whereClause := wb.clause()
		for _, table := range tables {
			if _, err := t.exec(ctx, "DELETE FROM "+table+whereClause, wb.args...); err != nil {
				return err
			}
		}
		return nil
	})
}

func (t *sqlTxStore) ensureExistsOnZeroAffected(ctx context.Context, res sql.Result, existsQuery string, args ...any) error {
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected > 0 {
		return nil
	}
	exists, err := t.exists(ctx, existsQuery, args...)
	if err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	return nil
}
