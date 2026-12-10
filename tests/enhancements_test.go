package perm_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	sqlite3 "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/require"
	"github.com/welllog/perm"
)

func tableColumns(t testing.TB, db *sql.DB, table string) map[string]bool {
	t.Helper()
	rows, err := db.QueryContext(ctx, "PRAGMA table_info("+table+")")
	require.NoError(t, err)
	defer rows.Close()
	cols := make(map[string]bool)
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt sql.NullString
		var pk int
		require.NoError(t, rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk))
		cols[name] = true
	}
	require.NoError(t, rows.Err())
	return cols
}

func TestAssociationTablesNoUpdatedAt(t *testing.T) {
	f := newFixture(t, nil)
	pdrCols := tableColumns(t, f.proxy.rawDB, "auth_permission_data_rule")
	mpCols := tableColumns(t, f.proxy.rawDB, "auth_menu_permission")
	menuCols := tableColumns(t, f.proxy.rawDB, "auth_menu")

	require.False(t, pdrCols["updated_at"])
	require.False(t, mpCols["updated_at"])
	require.True(t, pdrCols["created_at"])
	require.True(t, mpCols["created_at"])
	for _, dropped := range []string{"menu_type", "path", "component", "icon", "is_visible", "redirect"} {
		require.False(t, menuCols[dropped], "auth_menu should not have column %s", dropped)
	}

	f.permission(t, "orders:view", "")
	f.rule(t, "stores", perm.In)
	f.menu(t, "root", "")
	f.menu(t, "orders", "root")

	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "orders:view", []string{"stores"}))
	links, err := f.a.GetPermissionDataRules(ctx, "shop", "orders:view")
	require.NoError(t, err)
	require.Equal(t, []string{"stores"}, links)
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "orders:view", nil))
	links, err = f.a.GetPermissionDataRules(ctx, "shop", "orders:view")
	require.NoError(t, err)
	require.Empty(t, links)

	require.NoError(t, f.a.SetMenuPermissions(ctx, "shop", "orders", []string{"orders:view"}))
	menuPerms, err := f.a.GetMenuPermissions(ctx, "shop", "orders")
	require.NoError(t, err)
	require.Equal(t, []string{"orders:view"}, menuPerms)
	require.NoError(t, f.a.SetMenuPermissions(ctx, "shop", "orders", nil))
	menuPerms, err = f.a.GetMenuPermissions(ctx, "shop", "orders")
	require.NoError(t, err)
	require.Empty(t, menuPerms)
}

func TestAlreadyExistsErrorClassification(t *testing.T) {
	proxy := newSQLProxy(t)
	require.NoError(t, perm.Migrate(ctx, proxy.rawDB, perm.SQLite))
	c, err := perm.New(perm.Options{DB: proxy.proxyDB, Dialect: perm.SQLite})
	require.NoError(t, err)
	t.Cleanup(c.Close)
	a := c.Admin()

	require.NoError(t, a.CreateApp(ctx, perm.CreateAppInput{AppCode: "shop", AppName: "商城"}))
	dupAppErr := a.CreateApp(ctx, perm.CreateAppInput{AppCode: "shop", AppName: "重复商城"})
	require.ErrorIs(t, dupAppErr, perm.ErrAlreadyExists)
	assertWrappedSQLiteCause(t, dupAppErr)

	require.NoError(t, a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "admin", RoleName: "管理员"}))
	var beforeRev uint64
	require.NoError(t, proxy.rawDB.QueryRowContext(ctx, "SELECT revision FROM auth_app WHERE app_code = 'shop'").Scan(&beforeRev))
	dupRoleErr := a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "admin", RoleName: "重复角色"})
	require.ErrorIs(t, dupRoleErr, perm.ErrAlreadyExists)
	assertWrappedSQLiteCause(t, dupRoleErr)
	var afterRev uint64
	require.NoError(t, proxy.rawDB.QueryRowContext(ctx, "SELECT revision FROM auth_app WHERE app_code = 'shop'").Scan(&afterRev))
	require.Equal(t, beforeRev, afterRev)

	notFoundErr := a.UpdateRole(ctx, "shop", perm.UpdateRoleInput{RoleCode: "missing", RoleName: "不存在"})
	require.ErrorIs(t, notFoundErr, perm.ErrNotFound)
	require.NotErrorIs(t, notFoundErr, perm.ErrAlreadyExists)
}

func TestCacheErrorClassificationAndSyncSplit(t *testing.T) {
	cache := newStubCache()
	f := newFixture(t, cache)
	f.permission(t, "p", "")
	f.grant(t, perm.User("5"), "p", perm.Allow)

	redisDown := errors.New("redis connection refused")

	cache.mgetErr = func(_ context.Context, keys []string) error {
		for _, key := range keys {
			if strings.HasPrefix(key, "ver:") {
				return redisDown
			}
		}
		return nil
	}
	_, err := f.r.CheckPermission(ctx, "shop", "p", perm.User("5"))
	require.ErrorIs(t, err, perm.ErrCacheUnavailable)
	require.ErrorIs(t, err, redisDown)
	var syncErr *perm.CacheSyncError
	require.False(t, errors.As(err, &syncErr))

	cache.mgetErr = nil
	cache.getErr = func(_ context.Context, key string) error {
		if strings.HasPrefix(key, "ver:") {
			return redisDown
		}
		return nil
	}
	_, err = f.r.CheckPermission(ctx, "shop", "p")
	require.ErrorIs(t, err, perm.ErrCacheUnavailable)
	require.ErrorIs(t, err, redisDown)
	require.False(t, errors.As(err, &syncErr))

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	cache.getErr = func(c context.Context, _ string) error { return c.Err() }
	cache.mgetErr = func(c context.Context, _ []string) error { return c.Err() }
	_, err = f.r.CheckPermission(canceledCtx, "shop", "p", perm.User("5"))
	require.ErrorIs(t, err, context.Canceled)
	require.NotErrorIs(t, err, perm.ErrCacheUnavailable)

	cache.getErr = nil
	cache.mgetErr = nil
	cache.mu.Lock()
	cache.values["ver:shop"] = []byte("not-a-number")
	cache.mu.Unlock()
	ok, err := f.r.CheckPermission(ctx, "shop", "p", perm.User("5"))
	require.NoError(t, err)
	require.True(t, ok)
	cache.mu.Lock()
	repairedVer := string(cache.values["ver:shop"])
	cache.mu.Unlock()
	require.NotEqual(t, "not-a-number", repairedVer)
	require.NotEmpty(t, repairedVer)

	cache.mu.Lock()
	delete(cache.values, "ver:shop")
	cache.mu.Unlock()
	cache.publishErr = func(_ context.Context, _ string) error { return redisDown }
	_, err = f.r.CheckPermission(ctx, "shop", "p", perm.User("5"))
	require.ErrorIs(t, err, perm.ErrCacheUnavailable)
	require.False(t, errors.As(err, &syncErr))

	err = f.c.SyncCache(ctx, "shop")
	require.ErrorIs(t, err, perm.ErrCacheUnavailable)
	require.False(t, errors.As(err, &syncErr))

	cache.publishErr = nil
	cache.delErr = func(_ context.Context, _ []string) error { return redisDown }
	err = f.c.InvalidateSubjectGrantsCache(ctx, "shop", perm.User("5"))
	require.ErrorIs(t, err, perm.ErrCacheUnavailable)
	require.False(t, errors.As(err, &syncErr))

	cache.delErr = nil
	cache.mgetErr = func(_ context.Context, _ []string) error { return redisDown }
	_, err = f.r.CheckPermission(ctx, "shop", "p", perm.User("5"))
	require.ErrorIs(t, err, perm.ErrCacheUnavailable)

	cache.mgetErr = nil
	cache.mu.Lock()
	for k := range cache.values {
		if k != "ver:shop" {
			delete(cache.values, k)
		}
	}
	cache.mu.Unlock()
	cache.setErr = func(_ context.Context, _ string) error { return redisDown }
	_, err = f.r.CheckPermission(ctx, "shop", "p", perm.User("5"))
	require.ErrorIs(t, err, perm.ErrCacheUnavailable)

	cache.setErr = nil
	ok, err = f.r.CheckPermission(ctx, "shop", "p", perm.User("5"))
	require.NoError(t, err)
	require.True(t, ok)

	cache.delErr = func(_ context.Context, _ []string) error { return redisDown }
	err = f.a.SetPermissionGrants(ctx, "shop", perm.User("5"), nil)
	require.ErrorAs(t, err, &syncErr)
	require.ErrorIs(t, err, perm.ErrCacheUnavailable)
	require.ErrorIs(t, err, redisDown)
	require.Contains(t, syncErr.Error(), "pending_keys=1")

	cache.delErr = nil
	require.NoError(t, f.c.RecoverCacheSync(ctx, err))
	ok, err = f.r.CheckPermission(ctx, "shop", "p", perm.User("5"))
	require.NoError(t, err)
	require.False(t, ok)

	cache.publishErr = func(_ context.Context, _ string) error { return redisDown }
	err = f.a.SetPermissionStatus(ctx, "shop", "p", perm.Disabled)
	require.ErrorAs(t, err, &syncErr)
	require.ErrorIs(t, err, perm.ErrCacheUnavailable)
	require.Contains(t, syncErr.Error(), "revision_pending=true")

	cache.publishErr = nil
	require.NoError(t, f.c.SyncCache(ctx, "shop"))
}

func TestCacheEscapeHatchOperations(t *testing.T) {
	t.Run("redis multi-node L1 bump and L2 invalidation", func(t *testing.T) {
		cache := newStubCache()
		f := newFixture(t, cache)
		f.permission(t, "orders:view", "")
		f.role(t, "staff")
		f.grant(t, perm.Role("staff"), "orders:view", perm.Allow)
		f.grant(t, perm.User("u2"), "orders:view", perm.Allow)
		require.NoError(t, f.a.SetUserRoles(ctx, "shop", "u1", []string{"staff"}))

		c2, err := perm.New(perm.Options{DB: f.proxy.rawDB, Dialect: perm.SQLite, Cache: cache})
		require.NoError(t, err)
		t.Cleanup(c2.Close)

		for _, rt := range []*perm.Runtime{f.r, c2.Runtime()} {
			ok, checkErr := rt.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
			require.NoError(t, checkErr)
			require.True(t, ok)
			ok, checkErr = rt.CheckPermission(ctx, "shop", "orders:view", perm.User("u2"))
			require.NoError(t, checkErr)
			require.True(t, ok)
		}

		_, err = f.proxy.rawDB.ExecContext(ctx,
			"UPDATE auth_permission SET status = 'disabled' WHERE app_code = ? AND permission_code = ?",
			"shop", "orders:view",
		)
		require.NoError(t, err)
		for _, rt := range []*perm.Runtime{f.r, c2.Runtime()} {
			ok, checkErr := rt.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
			require.NoError(t, checkErr)
			require.True(t, ok)
		}

		oldRev := f.appRevision(t, "shop")
		newRev, err := f.a.BumpRevision(ctx, "shop")
		require.NoError(t, err)
		require.Equal(t, oldRev+1, newRev)

		cache.mu.Lock()
		require.Equal(t, fmt.Sprint(newRev), string(cache.values["ver:shop"]))
		cache.mu.Unlock()

		for _, rt := range []*perm.Runtime{f.r, c2.Runtime()} {
			ok, checkErr := rt.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
			require.NoError(t, checkErr)
			require.False(t, ok)
		}

		_, err = f.proxy.rawDB.ExecContext(ctx,
			"UPDATE auth_permission SET status = 'enabled' WHERE app_code = ? AND permission_code = ?",
			"shop", "orders:view",
		)
		require.NoError(t, err)
		newRev2, err := f.a.BumpRevision(ctx, "shop")
		require.NoError(t, err)
		require.Equal(t, newRev+1, newRev2)
		ok, err := c2.Runtime().CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, ok)

		_, err = f.proxy.rawDB.ExecContext(ctx,
			"DELETE FROM auth_user_role WHERE app_code = ? AND user_id = ? AND role_code = ?",
			"shop", "u1", "staff",
		)
		require.NoError(t, err)
		_, err = f.a.BumpRevision(ctx, "shop")
		require.NoError(t, err)
		ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, ok)

		var deletedKeys []string
		delCalls := 0
		cache.delErr = func(_ context.Context, keys []string) error {
			delCalls++
			deletedKeys = append([]string(nil), keys...)
			return nil
		}
		require.NoError(t, f.c.InvalidateUserRolesCache(ctx, "shop"))
		require.Zero(t, delCalls)
		require.NoError(t, f.c.InvalidateUserRolesCache(ctx, "shop", "u1", "u1"))
		require.Equal(t, 1, delCalls)
		require.Len(t, deletedKeys, 1)
		cache.delErr = nil

		ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.False(t, ok)
		ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u2"))
		require.NoError(t, err)
		require.True(t, ok)

		_, err = f.proxy.rawDB.ExecContext(ctx,
			"DELETE FROM auth_grant WHERE app_code = ? AND subject = ? AND permission_code = ?",
			"shop", "USER:u2", "orders:view",
		)
		require.NoError(t, err)
		_, err = f.a.BumpRevision(ctx, "shop")
		require.NoError(t, err)
		ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u2"))
		require.NoError(t, err)
		require.True(t, ok)

		delCalls = 0
		deletedKeys = nil
		cache.delErr = func(_ context.Context, keys []string) error {
			delCalls++
			deletedKeys = append([]string(nil), keys...)
			return nil
		}
		require.NoError(t, f.c.InvalidateSubjectGrantsCache(ctx, "shop"))
		require.Zero(t, delCalls)
		require.NoError(t, f.c.InvalidateSubjectGrantsCache(ctx, "shop", perm.Role("staff"), perm.User("u2"), perm.User("u2")))
		require.Equal(t, 1, delCalls)
		require.Len(t, deletedKeys, 2)
		cache.delErr = nil

		ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u2"))
		require.NoError(t, err)
		require.False(t, ok)

		require.NoError(t, f.c.InvalidateUserRolesCache(ctx, "ghost", "u1"))
		require.NoError(t, f.c.InvalidateSubjectGrantsCache(ctx, "ghost", perm.User("u1")))

		redisDown := errors.New("redis down")
		beforeErrRev := f.appRevision(t, "shop")
		cache.publishErr = func(_ context.Context, _ string) error { return redisDown }
		bumpedRev, err := f.a.BumpRevision(ctx, "shop")
		var syncErr *perm.CacheSyncError
		require.ErrorAs(t, err, &syncErr)
		require.ErrorIs(t, err, perm.ErrCacheUnavailable)
		require.Equal(t, beforeErrRev+1, bumpedRev)
		require.Contains(t, syncErr.Error(), "revision_pending=true")
		require.Equal(t, "shop", syncErr.AppCode)
		cache.publishErr = nil
		require.NoError(t, f.c.SyncCache(ctx, "shop"))
		cache.mu.Lock()
		require.Equal(t, fmt.Sprint(bumpedRev), string(cache.values["ver:shop"]))
		cache.mu.Unlock()

		cache.delErr = func(_ context.Context, _ []string) error { return redisDown }
		err = f.c.InvalidateUserRolesCache(ctx, "shop", "u1")
		require.ErrorIs(t, err, perm.ErrCacheUnavailable)
		require.False(t, errors.As(err, &syncErr))
		err = f.c.InvalidateSubjectGrantsCache(ctx, "shop", perm.User("u1"))
		require.ErrorIs(t, err, perm.ErrCacheUnavailable)
		require.False(t, errors.As(err, &syncErr))

		canceledCtx, cancel := context.WithCancel(ctx)
		cancel()
		cache.delErr = func(c context.Context, _ []string) error { return c.Err() }
		err = f.c.InvalidateUserRolesCache(canceledCtx, "shop", "u1")
		require.ErrorIs(t, err, context.Canceled)
		require.NotErrorIs(t, err, perm.ErrCacheUnavailable)
		err = f.c.InvalidateSubjectGrantsCache(canceledCtx, "shop", perm.User("u1"))
		require.ErrorIs(t, err, context.Canceled)
		require.NotErrorIs(t, err, perm.ErrCacheUnavailable)
		cache.delErr = nil

		rev, err := f.a.BumpRevision(ctx, " bad ")
		require.Zero(t, rev)
		require.ErrorIs(t, err, perm.ErrInvalid)
		rev, err = f.a.BumpRevision(ctx, "missing_app")
		require.Zero(t, rev)
		require.ErrorIs(t, err, perm.ErrNotFound)

		require.ErrorIs(t, f.c.InvalidateUserRolesCache(ctx, " bad "), perm.ErrInvalid)
		require.ErrorIs(t, f.c.InvalidateUserRolesCache(ctx, "shop", "u1", ""), perm.ErrInvalid)
		require.ErrorIs(t, f.c.InvalidateSubjectGrantsCache(ctx, ""), perm.ErrInvalid)
		require.ErrorIs(t, f.c.InvalidateSubjectGrantsCache(ctx, "shop", perm.User("u1"), perm.Subject{}), perm.ErrInvalid)
	})

	t.Run("no redis L1 bump and nil-cache parameter checks", func(t *testing.T) {
		f := newFixture(t, nil)
		f.permission(t, "orders:view", "")
		f.grant(t, perm.User("u1"), "orders:view", perm.Allow)

		ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, ok)

		_, err = f.proxy.rawDB.ExecContext(ctx,
			"UPDATE auth_permission SET status = 'disabled' WHERE app_code = ? AND permission_code = ?",
			"shop", "orders:view",
		)
		require.NoError(t, err)
		ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.True(t, ok)

		oldRev := f.appRevision(t, "shop")
		newRev, err := f.a.BumpRevision(ctx, "shop")
		require.NoError(t, err)
		require.Equal(t, oldRev+1, newRev)

		ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u1"))
		require.NoError(t, err)
		require.False(t, ok)

		require.NoError(t, f.c.InvalidateUserRolesCache(ctx, "shop", "u1"))
		require.NoError(t, f.c.InvalidateSubjectGrantsCache(ctx, "shop", perm.User("u1")))
		require.ErrorIs(t, f.c.InvalidateUserRolesCache(ctx, " bad ", "u1"), perm.ErrInvalid)
		require.ErrorIs(t, f.c.InvalidateUserRolesCache(ctx, "shop", " bad "), perm.ErrInvalid)
		require.ErrorIs(t, f.c.InvalidateSubjectGrantsCache(ctx, "shop", perm.User("")), perm.ErrInvalid)
	})
}

func TestSingleflightDoesNotPropagateFirstCallerCancel(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache)
	f.permission(t, "p", "")
	f.grant(t, perm.User("5"), "p", perm.Allow)

	c2, err := perm.New(perm.Options{DB: f.proxy.proxyDB, Dialect: perm.SQLite, Cache: cache})
	require.NoError(t, err)
	t.Cleanup(c2.Close)

	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	f.proxy.onListPermissionsRun = func() {
		once.Do(func() {
			close(entered)
			<-release
		})
	}

	ctx1, cancel1 := context.WithCancel(ctx)
	err1Ch := make(chan error, 1)
	go func() {
		_, callErr := c2.Runtime().CheckPermission(ctx1, "shop", "p", perm.User("5"))
		err1Ch <- callErr
	}()
	<-entered

	type res struct {
		ok  bool
		err error
	}
	res2Ch := make(chan res, 1)
	go func() {
		ok, callErr := c2.Runtime().CheckPermission(ctx, "shop", "p", perm.User("5"))
		res2Ch <- res{ok: ok, err: callErr}
	}()
	time.Sleep(20 * time.Millisecond)
	cancel1()
	require.ErrorIs(t, <-err1Ch, context.Canceled)

	close(release)
	r2 := <-res2Ch
	require.NoError(t, r2.err)
	require.True(t, r2.ok)
}

func TestRoleManagementQueriesAndIncrementalBindings(t *testing.T) {
	f := newFixture(t, newCache())
	require.NoError(t, f.a.CreateApp(ctx, perm.CreateAppInput{AppCode: "other", AppName: "其他应用"}))
	require.NoError(t, f.a.CreateRole(ctx, "other", perm.CreateRoleInput{RoleCode: "r1", RoleName: "他应用角色"}))
	require.NoError(t, f.a.SetUserRoles(ctx, "other", "u1", []string{"r1"}))

	emptyPage, err := f.a.ListRoles(ctx, "shop", perm.RoleListOptions{IncludeDisabled: true})
	require.NoError(t, err)
	require.Empty(t, emptyPage.Items)
	require.Zero(t, f.proxy.countRoleUsersCalls.Load())

	for _, r := range []perm.CreateRoleInput{
		{RoleCode: "r1", RoleName: "店长"},
		{RoleCode: "r2", RoleName: "收银"},
		{RoleCode: "r3", RoleName: "禁用角色", Status: perm.Disabled},
		{RoleCode: "r4", RoleName: "空角色"},
	} {
		require.NoError(t, f.a.CreateRole(ctx, "shop", r))
	}

	require.NoError(t, f.a.AddUserRoles(ctx, "shop", "u1", nil))
	require.NoError(t, f.a.AddUserRoles(ctx, "shop", "u1", []string{"r1", "r2"}))
	require.NoError(t, f.a.AddUserRoles(ctx, "shop", "u1", []string{"r2", "r3"}))
	require.ErrorIs(t, f.a.AddUserRoles(ctx, "shop", "u1", []string{"missing"}), perm.ErrNotFound)
	require.NoError(t, f.a.AddUserRoles(ctx, "shop", "u2", []string{"r1"}))
	require.NoError(t, f.a.AddUserRoles(ctx, "shop", "u3", []string{"r1", "r3"}))

	f.proxy.countRoleUsersCalls.Store(0)
	page, err := f.a.ListRoles(ctx, "shop", perm.RoleListOptions{IncludeDisabled: true, Limit: 3})
	require.NoError(t, err)
	require.EqualValues(t, 4, page.Total)
	require.Len(t, page.Items, 3)
	require.EqualValues(t, 1, f.proxy.countRoleUsersCalls.Load())
	counts := make(map[string]int64, len(page.Items))
	for _, item := range page.Items {
		counts[item.RoleCode] = item.BoundUserCount
	}
	require.Equal(t, map[string]int64{"r1": 3, "r2": 1, "r3": 2}, counts)

	page2, err := f.a.ListRoles(ctx, "shop", perm.RoleListOptions{IncludeDisabled: true, Offset: 3, Limit: 3})
	require.NoError(t, err)
	require.Len(t, page2.Items, 1)
	require.Equal(t, "r4", page2.Items[0].RoleCode)
	require.Zero(t, page2.Items[0].BoundUserCount)

	readsBefore := f.proxy.totalReads.Load()
	emptyMap, err := f.a.ListUserRoles(ctx, "shop", nil)
	require.NoError(t, err)
	require.Empty(t, emptyMap)
	require.Equal(t, readsBefore, f.proxy.totalReads.Load())

	_, err = f.a.ListUserRoles(ctx, "", []string{"u1"})
	require.ErrorIs(t, err, perm.ErrInvalid)
	_, err = f.a.ListUserRoles(ctx, "shop", []string{"u1", ""})
	require.ErrorIs(t, err, perm.ErrInvalid)

	byUser, err := f.a.ListUserRoles(ctx, "shop", []string{"u1", "u1", "unbound"})
	require.NoError(t, err)
	require.Equal(t, []perm.RoleBrief{
		{RoleCode: "r1", RoleName: "店长", Status: perm.Enabled},
		{RoleCode: "r2", RoleName: "收银", Status: perm.Enabled},
		{RoleCode: "r3", RoleName: "禁用角色", Status: perm.Disabled},
	}, byUser["u1"])
	require.NotNil(t, byUser["unbound"])
	require.Empty(t, byUser["unbound"])

	require.NoError(t, f.a.RemoveUserRoles(ctx, "shop", "u1", nil))
	require.NoError(t, f.a.RemoveUserRoles(ctx, "shop", "u1", []string{"r2", "nonexistent"}))
	roles, err := f.a.GetUserRoles(ctx, "shop", "u1")
	require.NoError(t, err)
	require.Equal(t, []string{"r1", "r3"}, roles)

	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for _, code := range []string{"r2", "r4"} {
		wg.Add(1)
		go func(c string) {
			defer wg.Done()
			errs <- f.a.AddUserRoles(ctx, "shop", "u2", []string{c})
		}(code)
	}
	wg.Wait()
	close(errs)
	for callErr := range errs {
		require.NoError(t, callErr)
	}
	u2Roles, err := f.a.GetUserRoles(ctx, "shop", "u2")
	require.NoError(t, err)
	require.Equal(t, []string{"r1", "r2", "r4"}, u2Roles)

	_, err = f.a.PageRoleUsers(ctx, "shop", "missing", perm.PageOptions{})
	require.ErrorIs(t, err, perm.ErrNotFound)

	r3Page, err := f.a.PageRoleUsers(ctx, "shop", "r3", perm.PageOptions{Limit: 1})
	require.NoError(t, err)
	require.EqualValues(t, 2, r3Page.Total)
	require.Equal(t, []string{"u1"}, r3Page.Items)

	r3Page2, err := f.a.PageRoleUsers(ctx, "shop", "r3", perm.PageOptions{Offset: 1, Limit: 1})
	require.NoError(t, err)
	require.EqualValues(t, 2, r3Page2.Total)
	require.Equal(t, []string{"u3"}, r3Page2.Items)

	manyUsers := make([]string, 0, 520)
	for i := range 520 {
		manyUsers = append(manyUsers, fmt.Sprintf("batch-%03d", i))
	}
	require.NoError(t, f.a.AddUserRoles(ctx, "shop", "batch-510", []string{"r1"}))
	batchRes, err := f.a.ListUserRoles(ctx, "shop", manyUsers)
	require.NoError(t, err)
	require.Len(t, batchRes, 520)
	require.Len(t, batchRes["batch-510"], 1)
	require.Equal(t, "店长", batchRes["batch-510"][0].RoleName)
}

func TestErrInvalidContext(t *testing.T) {
	f := newFixture(t, nil)
	f.permission(t, "p1", "")
	dupErr := f.a.AddPermissionGrants(ctx, "shop", perm.User("5"), []perm.Grant{
		{PermissionCode: "p1", Effect: perm.Allow},
		{PermissionCode: "p1", Effect: perm.Deny},
	})
	require.ErrorIs(t, dupErr, perm.ErrInvalid)
	require.Contains(t, dupErr.Error(), "duplicate")

	effErr := f.a.AddPermissionGrants(ctx, "shop", perm.User("5"), []perm.Grant{
		{PermissionCode: "p1", Effect: "UNKNOWN"},
	})
	require.ErrorIs(t, effErr, perm.ErrInvalid)
	require.Contains(t, effErr.Error(), "effect")
}

func TestBootstrapInitialAdminWorkflow(t *testing.T) {
	cache := newCache()
	proxy := newSQLProxy(t)
	require.NoError(t, perm.Migrate(ctx, proxy.rawDB, perm.SQLite))
	c, err := perm.New(perm.Options{DB: proxy.proxyDB, Dialect: perm.SQLite, Cache: cache})
	require.NoError(t, err)
	t.Cleanup(c.Close)
	admin, rt := c.Admin(), c.Runtime()

	const bootstrapYAML = `
app:
  app_code: console
  app_name: 权限控制台
menus:
  - menu_code: rbac_dir
    menu_name: 权限管理
    children:
      - menu_code: role_page
        menu_name: 角色管理
        meta:
          path: /rbac/roles
        permissions: [rbac:access]
permissions:
  - permission_code: rbac:access
    permission_name: 进入管理端
  - permission_code: rbac:role:manage
    permission_name: 管理角色与授权
  - permission_code: billing:refund
    permission_name: 财务退款
`

	bootstrap := func(initialUser string) error {
		if err := admin.ImportYAML(ctx, strings.NewReader(bootstrapYAML), perm.ImportOptions{}); err != nil {
			return err
		}
		if err := admin.CreateRole(ctx, "console", perm.CreateRoleInput{RoleCode: "rbac_admin", RoleName: "权限管理员"}); err != nil && !errors.Is(err, perm.ErrAlreadyExists) {
			return err
		}
		if err := admin.AddPermissionGrants(ctx, "console", perm.Role("rbac_admin"), []perm.Grant{
			{PermissionCode: "rbac:access", Effect: perm.Allow},
			{PermissionCode: "rbac:role:manage", Effect: perm.Allow},
		}); err != nil {
			return err
		}
		return admin.AddUserRoles(ctx, "console", initialUser, []string{"rbac_admin"})
	}

	require.NoError(t, admin.ImportYAML(ctx, strings.NewReader(bootstrapYAML), perm.ImportOptions{}))
	require.NoError(t, admin.CreateRole(ctx, "console", perm.CreateRoleInput{RoleCode: "staff", RoleName: "普通员工"}))
	require.NoError(t, admin.SetUserRoles(ctx, "console", "u-init", []string{"staff"}))

	cache.mu.Lock()
	cache.failDel = true
	cache.mu.Unlock()
	err = bootstrap("u-init")
	var syncErr *perm.CacheSyncError
	require.ErrorAs(t, err, &syncErr)

	cache.mu.Lock()
	cache.failDel = false
	cache.mu.Unlock()
	require.NoError(t, c.RecoverCacheSync(ctx, err))
	require.NoError(t, bootstrap("u-init"))

	roles, err := admin.GetUserRoles(ctx, "console", "u-init")
	require.NoError(t, err)
	require.Equal(t, []string{"rbac_admin", "staff"}, roles)

	ok, err := rt.CheckPermission(ctx, "console", "rbac:role:manage", perm.User("u-init"))
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = rt.CheckPermission(ctx, "console", "billing:refund", perm.User("u-init"))
	require.NoError(t, err)
	require.False(t, ok)
	ok, err = rt.CheckPermission(ctx, "console", "rbac:role:manage", perm.User("u-other"))
	require.NoError(t, err)
	require.False(t, ok)

	tree, err := rt.GetMenuTree(ctx, "console", perm.User("u-init"))
	require.NoError(t, err)
	require.Len(t, tree, 1)
	require.Len(t, tree[0].Children, 1)

	require.NoError(t, admin.CreatePermission(ctx, "console", perm.CreatePermissionInput{PermissionCode: "audit:export", PermissionName: "导出审计"}))
	ok, err = rt.CheckPermission(ctx, "console", "audit:export", perm.User("u-init"))
	require.NoError(t, err)
	require.False(t, ok)

	require.NoError(t, admin.RemoveUserRoles(ctx, "console", "u-init", []string{"rbac_admin"}))
	cRestart, err := perm.New(perm.Options{DB: proxy.proxyDB, Dialect: perm.SQLite, Cache: cache})
	require.NoError(t, err)
	t.Cleanup(cRestart.Close)
	ok, err = cRestart.Runtime().CheckPermission(ctx, "console", "rbac:role:manage", perm.User("u-init"))
	require.NoError(t, err)
	require.False(t, ok)
}

func TestSuperRoleLifecycleAndShortCircuit(t *testing.T) {
	f := newFixture(t, newCache())
	f.permission(t, "orders:view", "")
	f.permission(t, "orders:disabled", "")
	require.NoError(t, f.a.SetPermissionStatus(ctx, "shop", "orders:disabled", perm.Disabled))
	f.resource(t, "orders:view", perm.API, "GET /orders/{path...}", "")
	f.resource(t, "orders:disabled", perm.API, "GET /orders/secret", "")
	f.resource(t, "orders:view", perm.Field, "phone", "")
	f.resource(t, "orders:view", perm.Field, "secret_field", "")
	require.NoError(t, f.a.SetResourceStatus(ctx, "shop", perm.ResourceKey{
		PermissionCode: "orders:view",
		ResourceType:   perm.Field,
		ResourceKey:    "secret_field",
	}, perm.Disabled))
	f.rule(t, "stores", perm.In)
	f.rule(t, "custom_rule", perm.Custom)
	f.rule(t, "global_in", perm.In)
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "orders:view", []string{"stores", "custom_rule"}))
	f.menu(t, "root", "")
	f.menu(t, "page", "root")
	require.NoError(t, f.a.SetMenuPermissions(ctx, "shop", "page", []string{"orders:view"}))
	f.menu(t, "hidden_dir", "")
	f.menu(t, "hidden_leaf", "hidden_dir")
	require.NoError(t, f.a.SetMenuPermissions(ctx, "shop", "hidden_leaf", []string{"orders:view"}))
	require.NoError(t, f.a.SetMenuStatus(ctx, "shop", "hidden_dir", perm.Disabled))

	require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "super", RoleName: "超级管理员", IsSuper: true}))
	require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "normal", RoleName: "普通角色"}))
	require.NoError(t, f.a.UpdateRole(ctx, "shop", perm.UpdateRoleInput{RoleCode: "super", RoleName: "系统超管"}))

	page, err := f.a.ListRoles(ctx, "shop", perm.RoleListOptions{IncludeDisabled: true})
	require.NoError(t, err)
	require.True(t, page.Items[0].IsSuper)
	require.Equal(t, "系统超管", page.Items[0].RoleName)
	briefs, err := f.a.ListRoleBriefs(ctx, "shop", false)
	require.NoError(t, err)
	for _, b := range briefs {
		if b.RoleCode == "super" {
			require.True(t, b.IsSuper)
		}
	}

	require.ErrorIs(t, f.a.AddPermissionGrants(ctx, "shop", perm.Role("super"), []perm.Grant{{PermissionCode: "orders:view", Effect: perm.Allow}}), perm.ErrProtected)
	require.ErrorIs(t, f.a.SetDataScopes(ctx, "shop", perm.Role("super"), "stores", perm.DataScopeIDs("s1")), perm.ErrProtected)
	require.ErrorIs(t, f.a.SetFieldGrants(ctx, "shop", perm.Role("super"), "orders:view", perm.FieldAccess{"phone": perm.Read}), perm.ErrProtected)

	require.NoError(t, f.a.AddUserRoles(ctx, "shop", "u-super", []string{"super"}))
	require.NoError(t, f.a.SetPermissionGrants(ctx, "shop", perm.User("u-super"), []perm.Grant{{PermissionCode: "orders:view", Effect: perm.Deny}}))
	byUser, err := f.a.ListUserRoles(ctx, "shop", []string{"u-super"})
	require.NoError(t, err)
	require.Equal(t, []perm.RoleBrief{{RoleCode: "super", RoleName: "系统超管", Status: perm.Enabled, IsSuper: true}}, byUser["u-super"])

	warmSess := f.r.NewSession("shop", perm.User("u-super"))
	ok, err := warmSess.CheckPermission(ctx, "orders:view")
	require.NoError(t, err)
	require.True(t, ok)
	_, err = warmSess.CheckAPI(ctx, "GET", "/orders/123")
	require.NoError(t, err)
	_, err = warmSess.GetMenuTree(ctx)
	require.NoError(t, err)
	_, err = warmSess.GlobalData("global_in").Scope(ctx)
	require.NoError(t, err)
	_, err = warmSess.Permission("orders:view").FieldAccess(ctx)
	require.NoError(t, err)

	f.proxy.resetCounts()

	_, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.Role("super"), perm.Sub("", "bad"))
	require.ErrorIs(t, err, perm.ErrInvalid)

	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u-super"), perm.User("never-expanded"))
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = f.r.CheckPermission(ctx, "shop", "orders:disabled", perm.Role("super"), perm.User("never-expanded"))
	require.NoError(t, err)
	require.False(t, ok)
	ok, err = f.r.CheckPermission(ctx, "shop", "unknown", perm.User("u-super"))
	require.NoError(t, err)
	require.False(t, ok)

	perms, err := f.r.GetPermissions(ctx, "shop", perm.User("u-super"), perm.User("never-expanded"))
	require.NoError(t, err)
	require.Equal(t, []string{"orders:view"}, perms)

	ok, err = f.r.CheckAPI(ctx, "shop", "GET", "/orders/123", perm.User("u-super"))
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = f.r.CheckAPI(ctx, "shop", "GET", "/orders/secret", perm.User("u-super"))
	require.NoError(t, err)
	require.False(t, ok)

	tree, err := f.r.GetMenuTree(ctx, "shop", perm.User("u-super"), perm.User("never-expanded"))
	require.NoError(t, err)
	require.Len(t, tree, 1)
	require.Equal(t, "root", tree[0].MenuCode)
	require.Len(t, tree[0].Children, 1)

	superMulti := f.r.NewSession("shop", perm.User("u-super"), perm.User("never-expanded"))
	gScope, err := superMulti.GlobalData("global_in").Scope(ctx)
	require.NoError(t, err)
	require.True(t, gScope.All)
	require.Empty(t, gScope.IDs)
	ok, err = f.r.NewSession("shop", perm.User("u-super")).GlobalData("global_in").Check(ctx, "any-store")
	require.NoError(t, err)
	require.True(t, ok)

	superPerm := f.r.NewSession("shop", perm.User("u-super")).Permission("orders:view")
	pScopes, err := superPerm.DataScopes(ctx)
	require.NoError(t, err)
	require.Len(t, pScopes, 2)
	require.True(t, pScopes[0].All)
	require.True(t, pScopes[1].All)
	ok, err = superPerm.CheckSingleInData(ctx, "any-store")
	require.NoError(t, err)
	require.True(t, ok)
	_, err = superPerm.CheckData(ctx, "custom_rule", "x")
	require.ErrorIs(t, err, perm.ErrCustomRule)

	fields, err := superMulti.Permission("orders:view").FieldAccess(ctx)
	require.NoError(t, err)
	require.Equal(t, perm.FieldAccess{"phone": perm.Write}, fields)

	require.Zero(t, f.proxy.grantUIDsReads.Load())
	require.Zero(t, f.proxy.dataGrantsReads.Load())
	require.Zero(t, f.proxy.fieldGrantsReads.Load())
	// u-super 与 never-expanded 同批展开时，never-expanded 缺失的 ur: 会先批量回源再检查 role: 超管短路；
	// 单独传已预热的超管角色/用户时 userRolesReads 为 0。
	f.proxy.resetCounts()
	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.Role("super"))
	require.NoError(t, err)
	require.True(t, ok)
	require.Zero(t, f.proxy.userRolesReads.Load())
	require.Zero(t, f.proxy.grantUIDsReads.Load())

	require.NoError(t, f.a.SetRoleStatus(ctx, "shop", "super", perm.Disabled))
	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u-super"))
	require.NoError(t, err)
	require.False(t, ok)
	require.NoError(t, f.a.SetRoleStatus(ctx, "shop", "super", perm.Enabled))
	require.NoError(t, f.a.SetAppStatus(ctx, "shop", perm.Disabled))
	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u-super"))
	require.NoError(t, err)
	require.False(t, ok)
	require.NoError(t, f.a.SetAppStatus(ctx, "shop", perm.Enabled))

	require.ErrorIs(t, f.a.DeleteRole(ctx, "shop", "super", perm.DeleteOptions{}), perm.ErrProtected)
	require.NoError(t, f.a.DeleteRole(ctx, "shop", "super", perm.DeleteOptions{Force: true}))
	require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "super", RoleName: "同名普通角色"}))
	require.NoError(t, f.a.AddUserRoles(ctx, "shop", "u-super", []string{"super"}))
	ok, err = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("u-super"))
	require.NoError(t, err)
	require.False(t, ok)
}

func TestSuperRoleMenuTree(t *testing.T) {
	f := newFixture(t, newCache())
	f.permission(t, "root", "")
	f.permission(t, "leaf", "root")
	f.permission(t, "off_perm", "")
	require.NoError(t, f.a.SetPermissionStatus(ctx, "shop", "off_perm", perm.Disabled))

	require.NoError(t, f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
		MenuCode:  "home",
		MenuName:  "工作台",
		IsPublic:  true,
		SortOrder: 1,
	}))
	f.menu(t, "root_menu", "")
	require.NoError(t, f.a.MoveMenu(ctx, "shop", "root_menu", "", 2))
	f.menu(t, "leaf_menu", "root_menu")
	f.menu(t, "off_leaf_menu", "root_menu")
	f.menu(t, "empty_dir", "")
	require.NoError(t, f.a.SetMenuPermissions(ctx, "shop", "leaf_menu", []string{"leaf"}))
	require.NoError(t, f.a.SetMenuPermissions(ctx, "shop", "off_leaf_menu", []string{"off_perm"}))

	require.NoError(t, f.a.CreateRole(ctx, "shop", perm.CreateRoleInput{RoleCode: "super", RoleName: "超管", IsSuper: true}))
	require.NoError(t, f.a.AddUserRoles(ctx, "shop", "u1", []string{"super"}))
	tree, err := f.r.GetMenuTree(ctx, "shop", perm.User("u1"))
	require.NoError(t, err)
	require.Len(t, tree, 2)
	require.Equal(t, "home", tree[0].MenuCode)
	require.Equal(t, "root_menu", tree[1].MenuCode)
	require.Len(t, tree[1].Children, 1)
	require.Equal(t, "leaf_menu", tree[1].Children[0].MenuCode)
}

func TestLocalCacheSlidingExpiration(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache)
	f.permission(t, "orders:view", "")
	f.grant(t, perm.User("5"), "orders:view", perm.Allow)

	ok, err := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("5"))
	require.NoError(t, err)
	require.True(t, ok)

	f.proxy.resetCounts()

	synctest.Test(t, func(t *testing.T) {
		c, err := perm.New(perm.Options{
			DB:            f.proxy.proxyDB,
			Dialect:       perm.SQLite,
			Cache:         cache,
			CacheTTL:      time.Minute,
			LocalCacheTTL: 5 * time.Second,
		})
		require.NoError(t, err)
		defer c.Close()

		allowed, err := c.Runtime().CheckPermission(ctx, "shop", "orders:view", perm.User("5"))
		require.NoError(t, err)
		require.True(t, allowed)
		require.EqualValues(t, 1, f.proxy.permRuntimeReads.Load())

		time.Sleep(3 * time.Second)
		allowed, err = c.Runtime().CheckPermission(ctx, "shop", "orders:view", perm.User("5"))
		require.NoError(t, err)
		require.True(t, allowed)
		require.EqualValues(t, 1, f.proxy.permRuntimeReads.Load())

		time.Sleep(3 * time.Second)
		allowed, err = c.Runtime().CheckPermission(ctx, "shop", "orders:view", perm.User("5"))
		require.NoError(t, err)
		require.True(t, allowed)
		require.EqualValues(t, 1, f.proxy.permRuntimeReads.Load())

		time.Sleep(6 * time.Second)
		allowed, err = c.Runtime().CheckPermission(ctx, "shop", "orders:view", perm.User("5"))
		require.NoError(t, err)
		require.True(t, allowed)
		require.EqualValues(t, 2, f.proxy.permRuntimeReads.Load())

		c.Close()
	})
}

func assertWrappedSQLiteCause(t *testing.T, err error) {
	t.Helper()
	var sqErr sqlite3.Error
	require.ErrorAs(t, err, &sqErr)
	multi, ok := err.(interface{ Unwrap() []error })
	require.True(t, ok, "expected wrapped error chain preserving original cause")
	require.Len(t, multi.Unwrap(), 2)
	require.NotNil(t, multi.Unwrap()[1])
}

type stubCache struct {
	mu         sync.Mutex
	values     map[string][]byte
	getErr     func(context.Context, string) error
	mgetErr    func(context.Context, []string) error
	setErr     func(context.Context, string) error
	delErr     func(context.Context, []string) error
	publishErr func(context.Context, string) error
}

func newStubCache() *stubCache { return &stubCache{values: make(map[string][]byte)} }

func (s *stubCache) Get(c context.Context, key string) ([]byte, bool, error) {
	s.mu.Lock()
	fn := s.getErr
	s.mu.Unlock()
	if fn != nil {
		if err := fn(c, key); err != nil {
			return nil, false, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	val, ok := s.values[key]
	return append([]byte(nil), val...), ok, nil
}

func (s *stubCache) MGet(c context.Context, keys []string) ([][]byte, []bool, error) {
	s.mu.Lock()
	fn := s.mgetErr
	s.mu.Unlock()
	if fn != nil {
		if err := fn(c, keys); err != nil {
			return nil, nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	values := make([][]byte, len(keys))
	hits := make([]bool, len(keys))
	for i, key := range keys {
		if val, ok := s.values[key]; ok {
			values[i] = append([]byte(nil), val...)
			hits[i] = true
		}
	}
	return values, hits, nil
}

func (s *stubCache) Set(c context.Context, key string, val []byte, _ time.Duration) error {
	s.mu.Lock()
	fn := s.setErr
	s.mu.Unlock()
	if fn != nil {
		if err := fn(c, key); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values[key] = append([]byte(nil), val...)
	return nil
}

func (s *stubCache) MSet(c context.Context, items map[string][]byte, ttl time.Duration) error {
	for key, val := range items {
		if err := s.Set(c, key, val, ttl); err != nil {
			return err
		}
	}
	return nil
}

func (s *stubCache) Del(c context.Context, keys ...string) error {
	s.mu.Lock()
	fn := s.delErr
	s.mu.Unlock()
	if fn != nil {
		if err := fn(c, keys); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, key := range keys {
		delete(s.values, key)
	}
	return nil
}

var (
	_ perm.Cache       = (*stubCache)(nil)
	_ perm.AtomicCache = (*stubCache)(nil)
)

func (s *stubCache) Publish(c context.Context, key string, rev uint64) error {
	s.mu.Lock()
	fn := s.publishErr
	s.mu.Unlock()
	if fn != nil {
		if err := fn(c, key); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values[key] = []byte(fmt.Sprint(rev))
	return nil
}

func (s *stubCache) MSetNX(_ context.Context, keys []string, val []byte, _ time.Duration) ([]bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acquired := make([]bool, len(keys))
	for i, key := range keys {
		if _, exists := s.values[key]; !exists {
			s.values[key] = append([]byte(nil), val...)
			acquired[i] = true
		}
	}
	return acquired, nil
}

func (s *stubCache) MCompareAndSet(c context.Context, items map[string][]byte, expected []byte, _ time.Duration) error {
	s.mu.Lock()
	fn := s.setErr
	s.mu.Unlock()
	if fn != nil {
		for key := range items {
			if err := fn(c, key); err != nil {
				return err
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, val := range items {
		if cur, ok := s.values[key]; ok && string(cur) == string(expected) {
			s.values[key] = append([]byte(nil), val...)
		}
	}
	return nil
}

func (s *stubCache) MCompareAndDel(c context.Context, keys []string, expected []byte) error {
	s.mu.Lock()
	fn := s.delErr
	s.mu.Unlock()
	if fn != nil {
		if err := fn(c, keys); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, key := range keys {
		if cur, ok := s.values[key]; ok && string(cur) == string(expected) {
			delete(s.values, key)
		}
	}
	return nil
}
