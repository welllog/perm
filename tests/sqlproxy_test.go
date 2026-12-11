package perm_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	sqlite3 "github.com/mattn/go-sqlite3"
)

type sqlEntry struct {
	query  string
	isExec bool
	inTx   bool
	args   []any
}

// sqlProxy 包装 go-sqlite3 驱动以记录 SQL 计数、事务与测试钩子。
type sqlProxy struct {
	dsn     string
	baseDrv driver.Driver
	proxyDB *sql.DB
	rawDB   *sql.DB

	totalReads           atomic.Int64
	totalWrites          atomic.Int64
	appRevisionReads     atomic.Int64
	appRuntimeReads      atomic.Int64
	permRuntimeReads     atomic.Int64
	enabledRolesReads    atomic.Int64
	rolesByCodesReads    atomic.Int64
	resourceReads        atomic.Int64
	fullResourceReads    atomic.Int64
	apiRouteReads        atomic.Int64
	fieldRuntimeReads    atomic.Int64
	menuReads            atomic.Int64
	dataRuleReads        atomic.Int64
	userRolesReads       atomic.Int64
	usersRolesReads      atomic.Int64
	grantUIDsReads       atomic.Int64
	dataGrantsReads      atomic.Int64
	dataGrantScopeChecks atomic.Int64
	fieldGrantsReads     atomic.Int64
	countRoleUsersCalls  atomic.Int64
	roleShareLockCalls   atomic.Int64
	lockAppCalls         atomic.Int64
	bumpRevisionCalls    atomic.Int64
	txBegins             atomic.Int64
	txCommits            atomic.Int64
	txRollbacks          atomic.Int64

	mu                      sync.Mutex
	events                  []string
	recordedScopeBatches    [][]string
	sqlEntries              []sqlEntry
	onListPermissionsRun    func()
	onListSubjectsGrantUIDs func()
	onListSubjectsDataGrant func()
	beforeQuery             func(ctx context.Context, query string, args []any) error
	beforeExec              func(ctx context.Context, query string, args []any) error
}

func newSQLProxy(t testing.TB) *sqlProxy {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "perm.db")
	dsn := dbPath + "?_busy_timeout=10000&_journal_mode=WAL&_foreign_keys=on"

	p := &sqlProxy{
		dsn:     dsn,
		baseDrv: &sqlite3.SQLiteDriver{},
	}
	p.proxyDB = sql.OpenDB(&proxyConnector{proxy: p})
	rawDB, err := sql.Open("sqlite3", dsn)
	if err != nil {
		_ = p.proxyDB.Close()
		t.Fatalf("open raw sqlite db: %v", err)
	}
	p.rawDB = rawDB
	if err := p.proxyDB.Ping(); err != nil {
		_ = p.proxyDB.Close()
		_ = p.rawDB.Close()
		t.Fatalf("ping proxy sqlite db: %v", err)
	}
	t.Cleanup(func() {
		_ = p.proxyDB.Close()
		_ = p.rawDB.Close()
	})
	return p
}

func (p *sqlProxy) resetCounts() {
	p.totalReads.Store(0)
	p.totalWrites.Store(0)
	p.appRevisionReads.Store(0)
	p.appRuntimeReads.Store(0)
	p.permRuntimeReads.Store(0)
	p.enabledRolesReads.Store(0)
	p.rolesByCodesReads.Store(0)
	p.resourceReads.Store(0)
	p.fullResourceReads.Store(0)
	p.apiRouteReads.Store(0)
	p.fieldRuntimeReads.Store(0)
	p.menuReads.Store(0)
	p.dataRuleReads.Store(0)
	p.userRolesReads.Store(0)
	p.usersRolesReads.Store(0)
	p.grantUIDsReads.Store(0)
	p.dataGrantsReads.Store(0)
	p.dataGrantScopeChecks.Store(0)
	p.fieldGrantsReads.Store(0)
	p.countRoleUsersCalls.Store(0)
	p.roleShareLockCalls.Store(0)
	p.lockAppCalls.Store(0)
	p.bumpRevisionCalls.Store(0)
	p.txBegins.Store(0)
	p.txCommits.Store(0)
	p.txRollbacks.Store(0)

	p.mu.Lock()
	p.events = nil
	p.recordedScopeBatches = nil
	p.sqlEntries = nil
	p.mu.Unlock()
}

func (p *sqlProxy) recordEvent(name string) {
	p.mu.Lock()
	p.events = append(p.events, name)
	p.mu.Unlock()
}

func (p *sqlProxy) snapshotEvents() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.events...)
}

func (p *sqlProxy) recordedScopes() [][]string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([][]string, len(p.recordedScopeBatches))
	for i, batch := range p.recordedScopeBatches {
		out[i] = append([]string(nil), batch...)
	}
	return out
}

func (p *sqlProxy) entries() []sqlEntry {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]sqlEntry, len(p.sqlEntries))
	for i, e := range p.sqlEntries {
		e.args = append([]any(nil), e.args...)
		out[i] = e
	}
	return out
}

func (p *sqlProxy) appendEntry(query string, isExec, inTx bool, args []any) {
	p.mu.Lock()
	p.sqlEntries = append(p.sqlEntries, sqlEntry{
		query:  query,
		isExec: isExec,
		inTx:   inTx,
		args:   append([]any(nil), args...),
	})
	p.mu.Unlock()
}

func (p *sqlProxy) interceptQuery(ctx context.Context, query string, named []driver.NamedValue, inTx bool) error {
	args := extractArgs(named)
	upper := strings.ToUpper(strings.TrimSpace(query))
	if strings.HasPrefix(upper, "SELECT") {
		p.totalReads.Add(1)
	}
	p.appendEntry(query, false, inTx, args)

	var oneShot func()
	switch {
	case strings.Contains(query, "SELECT app_name, status, perm_uid_seq, revision FROM auth_app WHERE app_code = ?"):
		if inTx {
			p.lockAppCalls.Add(1)
			p.recordEvent("LockApp")
		}
	case strings.Contains(query, "SELECT status, revision FROM auth_app WHERE app_code = ?"):
		p.appRuntimeReads.Add(1)
	case strings.Contains(query, "SELECT revision FROM auth_app WHERE app_code = ?"):
		p.appRevisionReads.Add(1)
	case strings.Contains(query, "SELECT app_code, app_name, status, created_at, updated_at FROM auth_app WHERE app_code = ?"):
		p.recordEvent("GetApp")
	case strings.Contains(query, "SELECT permission_code, status, perm_uid FROM auth_permission"):
		p.permRuntimeReads.Add(1)
		p.mu.Lock()
		oneShot = p.onListPermissionsRun
		p.onListPermissionsRun = nil
		p.mu.Unlock()
	case strings.Contains(query, "SELECT app_code, permission_code, permission_name, description, group_code, depends_on, sort_order, status, created_at, updated_at FROM auth_permission WHERE app_code = ? AND permission_code = ?"):
		p.recordEvent("GetPermission")
	case strings.Contains(query, "SELECT app_code, permission_code, resource_type, resource_key, description, meta_info, status, created_at, updated_at FROM auth_permission_resource WHERE app_code = ? AND permission_code = ? AND resource_type = ? AND resource_key = ?"):
		p.recordEvent("GetResource")
	case strings.Contains(query, "SELECT app_code, parent_code, menu_code, menu_name, sort_order, is_public, meta, status, created_at, updated_at FROM auth_menu WHERE app_code = ? AND menu_code = ?"):
		p.recordEvent("GetMenu")
	case strings.Contains(query, "SELECT app_code, rule_code, rule_name, scope_type, expression_type, expression, description, status, created_at, updated_at FROM auth_data_rule WHERE app_code = ? AND rule_code = ?"):
		p.recordEvent("GetDataRule")
	case strings.Contains(query, "SELECT role_code, is_super FROM auth_role WHERE app_code = ? AND status = ?"):
		p.enabledRolesReads.Add(1)
	case strings.Contains(query, "SELECT role_code, role_name, status, is_super FROM auth_role WHERE app_code = ? AND role_code IN (") && strings.Contains(query, "ORDER BY role_code ASC"):
		p.roleShareLockCalls.Add(1)
		p.recordEvent("LockRolesForShare")
	case strings.Contains(query, "SELECT role_code, role_name, status, is_super FROM auth_role WHERE app_code = ? AND role_code IN ("):
		p.rolesByCodesReads.Add(1)
	case strings.Contains(query, "SELECT app_code, role_code, role_name, description, status, is_super, created_at, updated_at FROM auth_role WHERE app_code = ? AND role_code = ?"):
		if inTx {
			p.recordEvent("LockRoleForUpdate")
		} else {
			p.recordEvent("GetRole")
		}
	case strings.Contains(query, "FROM auth_permission_resource"):
		if strings.Contains(query, "WHERE app_code = ? AND resource_type = ?") && len(args) >= 2 {
			p.resourceReads.Add(1)
			typ, _ := args[1].(string)
			switch {
			case typ == "API" && !strings.Contains(query, "AND status = ?"):
				p.apiRouteReads.Add(1)
			case typ == "FIELD" && strings.Contains(query, "AND status = ?"):
				p.fieldRuntimeReads.Add(1)
			default:
				p.fullResourceReads.Add(1)
			}
		} else if !strings.Contains(query, "AND permission_code = ?") {
			p.resourceReads.Add(1)
			p.fullResourceReads.Add(1)
		}
	case strings.Contains(query, "SELECT app_code, parent_code, menu_code, menu_name, sort_order, is_public, meta, status, created_at, updated_at FROM auth_menu WHERE app_code = ? ORDER BY"):
		p.menuReads.Add(1)
	case strings.Contains(query, "SELECT app_code, rule_code, rule_name") && !strings.Contains(query, "AND rule_code = ?"):
		p.dataRuleReads.Add(1)
	case strings.Contains(query, "SELECT role_code FROM auth_user_role WHERE app_code = ? AND user_id = ?"):
		p.userRolesReads.Add(1)
	case strings.Contains(query, "SELECT user_id, role_code FROM auth_user_role WHERE app_code = ? AND user_id IN ("):
		p.usersRolesReads.Add(1)
	case strings.Contains(query, "COUNT(*)") && strings.Contains(query, "FROM auth_user_role"):
		p.countRoleUsersCalls.Add(1)
	case strings.Contains(query, "SELECT subject, perm_uid, effect FROM auth_grant"):
		p.grantUIDsReads.Add(1)
		p.mu.Lock()
		oneShot = p.onListSubjectsGrantUIDs
		p.onListSubjectsGrantUIDs = nil
		p.mu.Unlock()
	case strings.Contains(query, "FROM auth_grant_data_scope"):
		if strings.Contains(query, "AND scope_id IN (") {
			p.dataGrantScopeChecks.Add(1)
			scopeBatch := extractTrailingScopeArgs(query, args)
			p.mu.Lock()
			p.recordedScopeBatches = append(p.recordedScopeBatches, scopeBatch)
			oneShot = p.onListSubjectsDataGrant
			p.onListSubjectsDataGrant = nil
			p.mu.Unlock()
		} else if strings.Contains(query, "AND subject IN (") {
			p.dataGrantsReads.Add(1)
			p.mu.Lock()
			oneShot = p.onListSubjectsDataGrant
			p.onListSubjectsDataGrant = nil
			p.mu.Unlock()
		}
	case strings.Contains(query, "FROM auth_grant_field_rule") && strings.Contains(query, "AND subject IN ("):
		p.fieldGrantsReads.Add(1)
	}

	if oneShot != nil {
		oneShot()
	}

	p.mu.Lock()
	hook := p.beforeQuery
	p.mu.Unlock()
	if hook != nil {
		return hook(ctx, query, args)
	}
	return nil
}

func (p *sqlProxy) interceptExec(ctx context.Context, query string, named []driver.NamedValue, inTx bool) error {
	args := extractArgs(named)
	upper := strings.ToUpper(strings.TrimSpace(query))
	if strings.HasPrefix(upper, "INSERT") || strings.HasPrefix(upper, "UPDATE") || strings.HasPrefix(upper, "DELETE") {
		p.totalWrites.Add(1)
	}
	if strings.Contains(query, "UPDATE auth_app SET") && strings.Contains(query, "revision = revision + 1") {
		p.bumpRevisionCalls.Add(1)
		p.recordEvent("BumpAppRevision")
	}
	p.appendEntry(query, true, inTx, args)

	p.mu.Lock()
	hook := p.beforeExec
	p.mu.Unlock()
	if hook != nil {
		return hook(ctx, query, args)
	}
	return nil
}

func extractArgs(named []driver.NamedValue) []any {
	if len(named) == 0 {
		return nil
	}
	out := make([]any, len(named))
	for i, nv := range named {
		out[i] = nv.Value
	}
	return out
}

func extractTrailingScopeArgs(query string, args []any) []string {
	idx := strings.Index(query, "AND scope_id IN (")
	if idx < 0 {
		return nil
	}
	sub := query[idx:]
	end := strings.Index(sub, ")")
	if end < 0 {
		return nil
	}
	n := strings.Count(sub[:end], "?")
	if n <= 0 || n > len(args) {
		return nil
	}
	out := make([]string, 0, n)
	for _, v := range args[len(args)-n:] {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

type proxyConnector struct {
	proxy *sqlProxy
}

func (c *proxyConnector) Connect(context.Context) (driver.Conn, error) {
	conn, err := c.proxy.baseDrv.Open(c.proxy.dsn)
	if err != nil {
		return nil, err
	}
	return &proxyConn{proxy: c.proxy, inner: conn}, nil
}

func (c *proxyConnector) Driver() driver.Driver {
	return c.proxy.baseDrv
}

type proxyConn struct {
	proxy *sqlProxy
	inner driver.Conn
	inTx  bool
}

func (c *proxyConn) Prepare(query string) (driver.Stmt, error) {
	stmt, err := c.inner.Prepare(query)
	if err != nil {
		return nil, err
	}
	return &proxyStmt{conn: c, query: query, inner: stmt}, nil
}

func (c *proxyConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	if p, ok := c.inner.(driver.ConnPrepareContext); ok {
		stmt, err := p.PrepareContext(ctx, query)
		if err != nil {
			return nil, err
		}
		return &proxyStmt{conn: c, query: query, inner: stmt}, nil
	}
	return c.Prepare(query)
}

func (c *proxyConn) Close() error {
	return c.inner.Close()
}

func (c *proxyConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *proxyConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	var tx driver.Tx
	var err error
	if b, ok := c.inner.(driver.ConnBeginTx); ok {
		tx, err = b.BeginTx(ctx, opts)
	} else {
		tx, err = c.inner.Begin() //nolint:staticcheck
	}
	if err != nil {
		return nil, err
	}
	c.inTx = true
	c.proxy.txBegins.Add(1)
	return &proxyTx{conn: c, inner: tx}, nil
}

func (c *proxyConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	upper := strings.ToUpper(strings.TrimSpace(query))
	isBegin := false
	isCommit := false
	isRollback := false
	switch upper {
	case "BEGIN", "BEGIN IMMEDIATE", "BEGIN EXCLUSIVE", "BEGIN DEFERRED":
		isBegin = true
	case "COMMIT", "END":
		isCommit = true
	case "ROLLBACK":
		isRollback = true
	}
	if err := c.proxy.interceptExec(ctx, query, args, c.inTx); err != nil {
		if isRollback {
			c.inTx = false
		}
		return nil, err
	}
	ec, ok := c.inner.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	res, err := ec.ExecContext(ctx, query, args)
	if isRollback {
		c.inTx = false
		if err == nil {
			c.proxy.txRollbacks.Add(1)
		}
		return res, err
	}
	if err != nil {
		return nil, err
	}
	if isBegin {
		c.inTx = true
		c.proxy.txBegins.Add(1)
	} else if isCommit {
		c.inTx = false
		c.proxy.txCommits.Add(1)
	}
	return res, nil
}

func (c *proxyConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if err := c.proxy.interceptQuery(ctx, query, args, c.inTx); err != nil {
		return nil, err
	}
	qc, ok := c.inner.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	return qc.QueryContext(ctx, query, args)
}

func (c *proxyConn) Ping(ctx context.Context) error {
	if p, ok := c.inner.(driver.Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}

func (c *proxyConn) ResetSession(ctx context.Context) error {
	c.inTx = false
	if r, ok := c.inner.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

type proxyTx struct {
	conn  *proxyConn
	inner driver.Tx
}

func (t *proxyTx) Commit() error {
	t.conn.inTx = false
	t.conn.proxy.txCommits.Add(1)
	return t.inner.Commit()
}

func (t *proxyTx) Rollback() error {
	t.conn.inTx = false
	t.conn.proxy.txRollbacks.Add(1)
	return t.inner.Rollback()
}

type proxyStmt struct {
	conn  *proxyConn
	query string
	inner driver.Stmt
}

func (s *proxyStmt) Close() error  { return s.inner.Close() }
func (s *proxyStmt) NumInput() int { return s.inner.NumInput() }

func (s *proxyStmt) Exec(args []driver.Value) (driver.Result, error) {
	named := make([]driver.NamedValue, len(args))
	for i, v := range args {
		named[i] = driver.NamedValue{Ordinal: i + 1, Value: v}
	}
	if err := s.conn.proxy.interceptExec(context.Background(), s.query, named, s.conn.inTx); err != nil {
		return nil, err
	}
	return s.inner.Exec(args) //nolint:staticcheck
}

func (s *proxyStmt) Query(args []driver.Value) (driver.Rows, error) {
	named := make([]driver.NamedValue, len(args))
	for i, v := range args {
		named[i] = driver.NamedValue{Ordinal: i + 1, Value: v}
	}
	if err := s.conn.proxy.interceptQuery(context.Background(), s.query, named, s.conn.inTx); err != nil {
		return nil, err
	}
	return s.inner.Query(args) //nolint:staticcheck
}

func (s *proxyStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	if err := s.conn.proxy.interceptExec(ctx, s.query, args, s.conn.inTx); err != nil {
		return nil, err
	}
	if ec, ok := s.inner.(driver.StmtExecContext); ok {
		return ec.ExecContext(ctx, args)
	}
	vals, err := namedToValues(args)
	if err != nil {
		return nil, err
	}
	return s.inner.Exec(vals) //nolint:staticcheck
}

func (s *proxyStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	if err := s.conn.proxy.interceptQuery(ctx, s.query, args, s.conn.inTx); err != nil {
		return nil, err
	}
	if qc, ok := s.inner.(driver.StmtQueryContext); ok {
		return qc.QueryContext(ctx, args)
	}
	vals, err := namedToValues(args)
	if err != nil {
		return nil, err
	}
	return s.inner.Query(vals) //nolint:staticcheck
}

func namedToValues(args []driver.NamedValue) ([]driver.Value, error) {
	out := make([]driver.Value, len(args))
	for i, a := range args {
		if a.Name != "" {
			return nil, fmt.Errorf("named parameters not supported: %s", a.Name)
		}
		out[i] = a.Value
	}
	return out, nil
}
