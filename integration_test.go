package perm_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/welllog/perm"
	"github.com/welllog/perm/gormstore"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

var ctx = context.Background()

type memoryCache struct {
	mu          sync.Mutex
	values      map[string][]byte
	failPublish bool
	beforeSet   func(string)
}

func newCache() *memoryCache { return &memoryCache{values: map[string][]byte{}} }
func (m *memoryCache) Get(_ context.Context, k string) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.values[k]
	return append([]byte(nil), b...), ok, nil
}
func (m *memoryCache) Set(_ context.Context, k string, b []byte, _ time.Duration) error {
	if m.beforeSet != nil {
		m.beforeSet(k)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.values[k] = append([]byte(nil), b...)
	return nil
}
func (m *memoryCache) Publish(_ context.Context, k string, n uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failPublish {
		return errors.New("redis unavailable")
	}
	old, _ := strconv.ParseUint(string(m.values[k]), 10, 64)
	if n >= old {
		m.values[k] = []byte(strconv.FormatUint(n, 10))
	}
	return nil
}

type countingStore struct {
	perm.Store
	reads      atomic.Int64
	beforeFind func(any)
}

func (s *countingStore) Find(c context.Context, f perm.Filter, out any) error {
	s.reads.Add(1)
	if s.beforeFind != nil {
		s.beforeFind(out)
	}
	return s.Store.Find(c, f, out)
}

type fixture struct {
	c     *perm.Client
	a     *perm.Admin
	r     *perm.Runtime
	store *countingStore
	db    *gorm.DB
}

func newFixture(t testing.TB, cache perm.Cache, style perm.RouteStyle, mode perm.Mode) *fixture {
	t.Helper()
	db, e := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "perm.db")+"?_busy_timeout=10000&_journal_mode=WAL"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, e)
	sqlDB, e := db.DB()
	require.NoError(t, e)
	sqlDB.SetMaxOpenConns(4)
	t.Cleanup(func() { sqlDB.Close() })
	s := gormstore.New(db)
	require.NoError(t, s.Migrate(ctx))
	cs := &countingStore{Store: s}
	c, e := perm.New(perm.Options{Store: cs, Cache: cache, RouteStyle: style})
	require.NoError(t, e)
	t.Cleanup(c.Close)
	f := &fixture{c, c.Admin(), c.Runtime(), cs, db}
	require.NoError(t, f.a.CreateApp(ctx, perm.App{AppCode: "shop", AppName: "商城", Config: perm.AppConfig{Mode: mode}}))
	return f
}
func (f *fixture) permission(t testing.TB, code, parent string) {
	t.Helper()
	require.NoError(t, f.a.CreatePermission(ctx, perm.Permission{AppCode: "shop", PermissionCode: code, PermissionName: code, ParentCode: parent}))
}
func (f *fixture) role(t testing.TB, code string) {
	t.Helper()
	require.NoError(t, f.a.CreateRole(ctx, perm.RoleInfo{AppCode: "shop", RoleCode: code, RoleName: code}))
}
func (f *fixture) grant(t testing.TB, s perm.Subject, code string, e perm.Effect) {
	t.Helper()
	require.NoError(t, f.a.SavePermissionGrants(ctx, "shop", s, []perm.Grant{{PermissionCode: code, Effect: e}}, perm.SaveOptions{}))
}
func (f *fixture) rule(t testing.TB, code string, typ perm.ExpressionType) {
	t.Helper()
	require.NoError(t, f.a.CreateDataRule(ctx, perm.DataRule{AppCode: "shop", RuleCode: code, RuleName: code, ScopeType: "STORE", ExpressionType: typ, Expression: "business expression"}))
}
func (f *fixture) resource(t testing.TB, code string, typ perm.ResourceType, key, meta string) {
	t.Helper()
	require.NoError(t, f.a.CreateResource(ctx, perm.Resource{AppCode: "shop", PermissionCode: code, ResourceType: typ, ResourceKey: key, MetaInfo: []byte(meta)}))
}
func (f *fixture) menu(t testing.TB, code, parent string) {
	t.Helper()
	typ := perm.PageMenu
	if parent == "" {
		typ = perm.Directory
	}
	require.NoError(t, f.a.CreateMenu(ctx, perm.Menu{AppCode: "shop", MenuCode: code, ParentCode: parent, MenuMeta: perm.MenuMeta{MenuName: code, MenuType: typ}}))
}

func TestAuthorization(t *testing.T) {
	for _, cached := range []bool{false, true} {
		t.Run(fmt.Sprint("cached=", cached), func(t *testing.T) {
			var cache perm.Cache
			if cached {
				cache = newCache()
			}
			f := newFixture(t, cache, perm.Brace, perm.DualTrack)
			f.permission(t, "orders", "")
			f.permission(t, "orders:view", "orders")
			f.role(t, "manager")
			f.grant(t, perm.Role("manager"), "orders:view", perm.Allow)
			require.NoError(t, f.a.SetUserRoles(ctx, "shop", "5", []string{"manager"}))
			ok, e := f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("5"))
			require.NoError(t, e)
			require.True(t, ok)
			f.grant(t, perm.User("5"), "orders:view", perm.Deny)
			ok, e = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("5"), perm.Role("manager"))
			require.NoError(t, e)
			require.False(t, ok)
			require.NoError(t, f.a.SavePermissionGrants(ctx, "shop", perm.User("5"), nil, perm.SaveOptions{Replace: true}))
			require.NoError(t, f.a.SetPermissionStatus(ctx, "shop", "orders", perm.Disabled))
			ok, e = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("5"))
			require.NoError(t, e)
			require.True(t, ok)
			require.NoError(t, f.a.SetRoleStatus(ctx, "shop", "manager", perm.Disabled))
			ok, e = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("5"), perm.Role("manager"))
			require.NoError(t, e)
			require.False(t, ok)
			require.NoError(t, f.a.SetRoleStatus(ctx, "shop", "manager", perm.Enabled))
			ok, e = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("5"))
			require.NoError(t, e)
			require.True(t, ok)
			require.NoError(t, f.a.SetSubjectType(ctx, perm.SubjectType{AppCode: "shop", SubjectType: "ROLE", Contributor: perm.Principal}))
			ok, e = f.r.CheckPermission(ctx, "shop", "orders:view", perm.User("5"))
			require.NoError(t, e)
			require.False(t, ok)
			require.ErrorIs(t, f.a.SavePermissionGrants(ctx, "shop", perm.Role("manager"), []perm.Grant{{PermissionCode: "orders:view", Effect: perm.Allow}}, perm.SaveOptions{}), perm.ErrInvalid)
		})
	}
}

func TestQualifiedDataAndFields(t *testing.T) {
	f := newFixture(t, newCache(), perm.Brace, perm.DualTrack)
	f.permission(t, "orders", "")
	f.permission(t, "shipping", "")
	f.rule(t, "stores", perm.In)
	f.rule(t, "global", perm.In)
	f.rule(t, "custom", perm.Custom)
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "orders", []string{"stores", "custom"}))
	for _, role := range []string{"a", "b", "unrelated"} {
		f.role(t, role)
	}
	f.grant(t, perm.Role("a"), "orders", perm.Allow)
	f.grant(t, perm.Role("b"), "orders", perm.Allow)
	f.grant(t, perm.Role("unrelated"), "shipping", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "5", []string{"a", "b", "unrelated"}))
	for role, ids := range map[string][]string{"a": {"a", "b"}, "b": {"b", "c"}, "unrelated": {"d", "e"}} {
		require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role(role), "stores", ids))
	}
	require.NoError(t, f.a.SetSubjectType(ctx, perm.SubjectType{AppCode: "shop", SubjectType: "DEPT", Contributor: perm.Principal}))
	dept := perm.Sub("DEPT", "10")
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", dept, "stores", []string{"z"}))
	ds, e := f.r.GetPermissionDataScopes(ctx, "shop", "orders", perm.User("5"), dept)
	require.NoError(t, e)
	require.Len(t, ds, 2)
	require.Equal(t, []string{"a", "b", "c", "z"}, ds[1].IDs)
	require.Equal(t, "business expression", ds[0].Rule.Expression)
	ok, e := f.r.CheckPermissionDataScope(ctx, "shop", "orders", "stores", "d", perm.User("5"), dept)
	require.NoError(t, e)
	require.False(t, ok)
	ok, e = f.r.CheckPermissionSingleInData(ctx, "shop", "orders", "z", perm.User("5"), dept)
	require.NoError(t, e)
	require.True(t, ok)
	_, e = f.r.CheckPermissionDataScope(ctx, "shop", "orders", "custom", "x", perm.User("5"))
	require.ErrorIs(t, e, perm.ErrCustomRule)
	_, e = f.r.GetGlobalDataScope(ctx, "shop", "stores", perm.User("5"))
	require.ErrorIs(t, e, perm.ErrRuleBound)
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.Role("unrelated"), "global", []string{"*"}))
	scope, e := f.r.GetGlobalDataScope(ctx, "shop", "global", perm.User("5"))
	require.NoError(t, e)
	require.True(t, scope.All)
	require.Empty(t, scope.IDs)
	f.resource(t, "orders", perm.Field, "phone", "")
	f.resource(t, "orders", perm.Field, "price", "")
	require.NoError(t, f.a.SetFieldRules(ctx, "shop", perm.Role("a"), "orders", perm.FieldAccess{"phone": perm.Mask, "price": perm.Write}))
	require.NoError(t, f.a.SetFieldRules(ctx, "shop", perm.Role("b"), "orders", perm.FieldAccess{"phone": perm.Read}))
	require.NoError(t, f.a.SetFieldRules(ctx, "shop", dept, "orders", perm.FieldAccess{"phone": perm.Write, "price": perm.FieldDeny}))
	fields, e := f.r.GetFieldAccess(ctx, "shop", "orders", perm.User("5"), dept)
	require.NoError(t, e)
	require.Equal(t, perm.FieldAccess{"phone": perm.Write}, fields)
	require.True(t, fields.CanWrite("phone"))
	require.True(t, fields.CanRead("phone"))
	require.False(t, perm.FieldAccess{"phone": perm.Mask}.CanRead("phone"))
	f.grant(t, perm.User("5"), "orders", perm.Deny)
	ds, e = f.r.GetPermissionDataScopes(ctx, "shop", "orders", perm.User("5"), dept)
	require.NoError(t, e)
	require.Empty(t, ds)
	fields, e = f.r.GetFieldAccess(ctx, "shop", "orders", perm.User("5"), dept)
	require.NoError(t, e)
	require.Empty(t, fields)
}

func TestSingleInContract(t *testing.T) {
	f := newFixture(t, nil, perm.Brace, perm.DualTrack)
	f.permission(t, "p", "")
	f.grant(t, perm.User("5"), "p", perm.Allow)
	_, e := f.r.CheckPermissionSingleInData(ctx, "shop", "p", "a", perm.User("5"))
	require.ErrorIs(t, e, perm.ErrNotSingleInRule)
	ok, e := f.r.CheckPermissionSingleInData(ctx, "shop", "p", "a", perm.User("unknown"))
	require.NoError(t, e)
	require.False(t, ok)
	for _, code := range []string{"a", "b"} {
		f.rule(t, code, perm.In)
	}
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "p", []string{"a", "b"}))
	_, e = f.r.CheckPermissionSingleInData(ctx, "shop", "p", "x", perm.User("5"))
	require.ErrorIs(t, e, perm.ErrNotSingleInRule)
	require.NoError(t, f.a.SetDataRuleStatus(ctx, "shop", "b", perm.Disabled))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.User("5"), "a", []string{"*"}))
	ok, e = f.r.CheckPermissionSingleInData(ctx, "shop", "p", "x", perm.User("5"))
	require.NoError(t, e)
	require.True(t, ok)
}

func TestRoutes(t *testing.T) {
	f := newFixture(t, newCache(), perm.Brace, perm.DualTrack)
	for _, p := range []string{"wild", "detail", "static", "shared"} {
		f.permission(t, p, "")
	}
	f.resource(t, "wild", perm.API, "GET /orders/{path...}", "")
	f.resource(t, "detail", perm.API, "GET /orders/{id}", "")
	f.resource(t, "static", perm.API, "GET /orders/export", "")
	f.resource(t, "shared", perm.API, "GET /orders/export", "")
	f.grant(t, perm.User("5"), "wild", perm.Allow)
	for _, path := range []string{"/orders/5", "/orders/export"} {
		ok, e := f.r.CheckAPI(ctx, "shop", "GET", path, perm.User("5"))
		require.NoError(t, e)
		require.False(t, ok)
	}
	f.grant(t, perm.User("5"), "shared", perm.Allow)
	ok, e := f.r.CheckAPI(ctx, "shop", "HEAD", "/orders/export", perm.User("5"))
	require.NoError(t, e)
	require.True(t, ok)
	require.NoError(t, f.a.SetPermissionStatus(ctx, "shop", "static", perm.Disabled))
	require.NoError(t, f.a.SetPermissionStatus(ctx, "shop", "shared", perm.Disabled))
	ok, e = f.r.CheckAPI(ctx, "shop", "GET", "/orders/export", perm.User("5"))
	require.NoError(t, e)
	require.False(t, ok)
	bad := perm.Resource{AppCode: "shop", PermissionCode: "wild", ResourceType: perm.API, ResourceKey: "GET /orders/:id"}
	require.ErrorIs(t, f.a.CreateResource(ctx, bad), perm.ErrInvalid)
	bad.ResourceKey = "GET /orders/{other}"
	require.ErrorIs(t, f.a.CreateResource(ctx, bad), perm.ErrInvalid)
	f.rule(t, "stores", perm.In)
	require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "wild", []string{"stores"}))
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", perm.User("5"), "stores", []string{"s1"}))
	ok, e = f.r.CheckAPISingleInData(ctx, "shop", "GET", "/orders/a/b", "s1", perm.User("5"))
	require.NoError(t, e)
	require.True(t, ok)
	ds, e := f.r.GetAPIDataScopes(ctx, "shop", "GET", "/orders/a/b", perm.User("5"))
	require.NoError(t, e)
	require.Len(t, ds, 1)
}
func TestColonRoutes(t *testing.T) {
	f := newFixture(t, nil, perm.Colon, perm.DualTrack)
	f.permission(t, "p", "")
	f.resource(t, "p", perm.API, "GET /orders/:id", "")
	f.grant(t, perm.User("5"), "p", perm.Allow)
	ok, e := f.r.CheckAPI(ctx, "shop", "GET", "/orders/5", perm.User("5"))
	require.NoError(t, e)
	require.True(t, ok)
	for _, key := range []string{"GET /orders/export", "GET /bad/{id}", "/any"} {
		e = f.a.CreateResource(ctx, perm.Resource{AppCode: "shop", PermissionCode: "p", ResourceType: perm.API, ResourceKey: key})
		require.ErrorIs(t, e, perm.ErrInvalid)
	}
}

func TestMenuModes(t *testing.T) {
	for _, mode := range []perm.Mode{perm.DualTrack, perm.PermissionDriven, perm.UnifiedTree} {
		t.Run(string(mode), func(t *testing.T) {
			f := newFixture(t, newCache(), perm.Brace, mode)
			f.permission(t, "root", "")
			f.permission(t, "leaf", "root")
			f.grant(t, perm.User("5"), "leaf", perm.Allow)
			if mode == perm.UnifiedTree {
				f.resource(t, "root", perm.MenuResource, "root-menu", `{"menu_type":"DIR"}`)
				f.resource(t, "leaf", perm.MenuResource, "leaf-menu", `{"menu_type":"MENU"}`)
			} else {
				f.menu(t, "root-menu", "")
				f.menu(t, "leaf-menu", "root-menu")
			}
			if mode == perm.DualTrack {
				require.NoError(t, f.a.SaveMenuGrants(ctx, "shop", perm.User("5"), []perm.MenuGrant{{MenuCode: "leaf-menu", Effect: perm.Allow}}, perm.SaveOptions{}))
			}
			if mode == perm.PermissionDriven {
				require.NoError(t, f.a.SetMenuPermissions(ctx, "shop", "leaf-menu", []string{"leaf"}))
			}
			tree, e := f.r.GetMenuTree(ctx, "shop", perm.User("5"))
			require.NoError(t, e)
			if mode != perm.PermissionDriven {
				require.Empty(t, tree)
			} else {
				require.Len(t, tree, 1)
				require.Len(t, tree[0].Children, 1)
			}
			if mode == perm.DualTrack {
				require.NoError(t, f.a.SaveMenuGrants(ctx, "shop", perm.User("5"), []perm.MenuGrant{{MenuCode: "root-menu", Effect: perm.Allow}}, perm.SaveOptions{}))
			} else {
				f.grant(t, perm.User("5"), "root", perm.Allow)
			}
			tree, e = f.r.GetMenuTree(ctx, "shop", perm.User("5"))
			require.NoError(t, e)
			require.Len(t, tree, 1)
			require.Len(t, tree[0].Children, 1)
			if mode == perm.UnifiedTree {
				require.Equal(t, "root", tree[0].MenuName)
				require.NoError(t, f.a.SetResourceStatus(ctx, perm.Resource{AppCode: "shop", PermissionCode: "root", ResourceType: perm.MenuResource, ResourceKey: "root-menu"}, perm.Disabled))
			} else {
				require.NoError(t, f.a.SetMenuStatus(ctx, "shop", "root-menu", perm.Disabled))
			}
			tree, e = f.r.GetMenuTree(ctx, "shop", perm.User("5"))
			require.NoError(t, e)
			require.Empty(t, tree)
			ok, e := f.r.CheckPermission(ctx, "shop", "leaf", perm.User("5"))
			require.NoError(t, e)
			require.True(t, ok)
		})
	}
}

func TestDisabledApplication(t *testing.T) {
	f := newFixture(t, newCache(), perm.Brace, perm.DualTrack)
	f.permission(t, "p", "")
	f.grant(t, perm.User("5"), "p", perm.Allow)
	require.NoError(t, f.a.SetAppStatus(ctx, "shop", perm.Disabled))
	ok, e := f.r.CheckAPI(ctx, "shop", "GET", "/any", perm.User("5"))
	require.NoError(t, e)
	require.False(t, ok)
	ds, e := f.r.GetGlobalDataScope(ctx, "shop", "missing", perm.User("5"))
	require.NoError(t, e)
	require.Empty(t, ds.IDs)
	fields, e := f.r.GetFieldAccess(ctx, "shop", "p", perm.User("5"))
	require.NoError(t, e)
	require.Empty(t, fields)
	require.NoError(t, f.a.SetAppStatus(ctx, "shop", perm.Enabled))
	ok, e = f.r.CheckPermission(ctx, "shop", "p", perm.User("5"))
	require.NoError(t, e)
	require.True(t, ok)
}

func TestUnifiedMenusFollowPermissionOrder(t *testing.T) {
	f := newFixture(t, newCache(), perm.Brace, perm.UnifiedTree)
	user := perm.User("5")
	for _, code := range []string{"a", "b"} {
		f.permission(t, code, "")
		f.resource(t, code, perm.MenuResource, code, `{"menu_type":"MENU","sort_order":90}`)
		f.grant(t, user, code, perm.Allow)
	}
	require.NoError(t, f.a.MovePermission(ctx, "shop", "a", "", 20))
	tree, e := f.r.GetMenuTree(ctx, "shop", user)
	require.NoError(t, e)
	require.Len(t, tree, 2)
	require.Equal(t, "b", tree[0].MenuCode)
	require.Zero(t, tree[0].SortOrder)
	require.Equal(t, 20, tree[1].SortOrder)
}

func TestDeletionAndUIDs(t *testing.T) {
	f := newFixture(t, newCache(), perm.Brace, perm.DualTrack)
	f.permission(t, "root", "")
	f.permission(t, "leaf", "root")
	f.role(t, "r")
	f.grant(t, perm.Role("r"), "leaf", perm.Allow)
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", "5", []string{"r"}))
	require.ErrorIs(t, f.a.DeleteRole(ctx, "shop", "r", perm.DeleteOptions{}), perm.ErrProtected)
	require.ErrorIs(t, f.a.DeletePermission(ctx, "shop", "root", perm.DeleteOptions{}), perm.ErrProtected)
	require.ErrorIs(t, f.a.MovePermission(ctx, "shop", "root", "leaf", 0), perm.ErrInvalid)
	before, e := f.a.ListPermissions(ctx, "shop")
	require.NoError(t, e)
	require.NoError(t, f.a.DeletePermission(ctx, "shop", "root", perm.DeleteOptions{Force: true}))
	grants, e := f.a.GetPermissionGrants(ctx, "shop", perm.Role("r"))
	require.NoError(t, e)
	require.Empty(t, grants)
	f.permission(t, "new", "")
	after, e := f.a.ListPermissions(ctx, "shop")
	require.NoError(t, e)
	require.Greater(t, after[0].PermUID, before[1].PermUID)
	require.NoError(t, f.a.DeleteRole(ctx, "shop", "r", perm.DeleteOptions{Force: true}))
	f.role(t, "r")
	ok, e := f.r.CheckPermission(ctx, "shop", "new", perm.User("5"))
	require.NoError(t, e)
	require.False(t, ok)
}

func TestCacheAndRecovery(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache, perm.Brace, perm.DualTrack)
	f.permission(t, "p", "")
	f.grant(t, perm.User("5"), "p", perm.Allow)
	ok, e := f.r.CheckPermission(ctx, "shop", "p", perm.User("5"))
	require.NoError(t, e)
	require.True(t, ok)
	before := f.store.reads.Load()
	for range 10 {
		ok, e = f.r.CheckPermission(ctx, "shop", "p", perm.User("5"))
		require.NoError(t, e)
		require.True(t, ok)
	}
	require.Equal(t, before, f.store.reads.Load())
	cache.mu.Lock()
	cache.failPublish = true
	cache.mu.Unlock()
	e = f.a.SavePermissionGrants(ctx, "shop", perm.User("5"), nil, perm.SaveOptions{Replace: true})
	var syncError *perm.CacheSyncError
	require.ErrorAs(t, e, &syncError)
	grants, e := f.a.GetPermissionGrants(ctx, "shop", perm.User("5"))
	require.NoError(t, e)
	require.Empty(t, grants)
	cache.mu.Lock()
	cache.failPublish = false
	cache.mu.Unlock()
	require.NoError(t, f.c.SyncCache(ctx, "shop"))
	ok, e = f.r.CheckPermission(ctx, "shop", "p", perm.User("5"))
	require.NoError(t, e)
	require.False(t, ok)
}
func TestLateCacheFillCannotRestoreGrant(t *testing.T) {
	cache := newCache()
	f := newFixture(t, cache, perm.Brace, perm.DualTrack)
	f.permission(t, "p", "")
	f.grant(t, perm.User("5"), "p", perm.Allow)
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	cache.beforeSet = func(key string) {
		if strings.Contains(key, ":permissions:") {
			once.Do(func() { close(started); <-release })
		}
	}
	done := make(chan error, 1)
	go func() { _, e := f.r.CheckPermission(ctx, "shop", "p", perm.User("5")); done <- e }()
	<-started
	require.NoError(t, f.a.SavePermissionGrants(ctx, "shop", perm.User("5"), nil, perm.SaveOptions{Replace: true}))
	close(release)
	require.NoError(t, <-done)
	ok, e := f.r.CheckPermission(ctx, "shop", "p", perm.User("5"))
	require.NoError(t, e)
	require.False(t, ok)
}

func TestColdPermissionReadRefreshesRevision(t *testing.T) {
	for _, cached := range []bool{false, true} {
		t.Run(fmt.Sprint("cached=", cached), func(t *testing.T) {
			var cache perm.Cache
			if cached {
				cache = newCache()
			}
			f := newFixture(t, cache, perm.Brace, perm.DualTrack)
			f.permission(t, "view", "")
			role := perm.Role("viewer")
			f.role(t, "viewer")
			f.grant(t, role, "view", perm.Allow)
			pinned, e := f.c.Pin(ctx, "shop")
			require.NoError(t, e)
			changed := false
			f.store.beforeFind = func(out any) {
				if _, ok := out.(*[]perm.Grant); ok && !changed {
					changed = true
					require.NoError(t, f.a.SetAppStatus(ctx, "shop", perm.Disabled))
				}
			}
			allowed, e := f.r.CheckPermission(pinned, "shop", "view", role)
			require.NoError(t, e)
			require.True(t, changed)
			require.False(t, allowed)
			if cached {
				for key := range cache.(*memoryCache).values {
					require.NotContains(t, key, ":permissions:")
				}
			}
		})
	}
}

func TestGlobalAndDualTrackReadOnlyRelevantGrants(t *testing.T) {
	f := newFixture(t, nil, perm.Brace, perm.DualTrack)
	f.role(t, "viewer")
	role, user := perm.Role("viewer"), perm.User("5")
	require.NoError(t, f.a.SetUserRoles(ctx, "shop", user.Key(), []string{role.Key()}))
	f.rule(t, "stores", perm.In)
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", role, "stores", []string{"a"}))
	f.menu(t, "page", "")
	require.NoError(t, f.a.SaveMenuGrants(ctx, "shop", role, []perm.MenuGrant{{MenuCode: "page", Effect: perm.Allow}}, perm.SaveOptions{}))
	f.store.beforeFind = func(out any) {
		if _, ok := out.(*[]perm.Grant); ok {
			t.Error("read unrelated functional grants")
		}
	}
	scope, e := f.r.GetGlobalDataScope(ctx, "shop", "stores", user)
	require.NoError(t, e)
	require.Equal(t, []string{"a"}, scope.IDs)
	tree, e := f.r.GetMenuTree(ctx, "shop", user)
	require.NoError(t, e)
	require.Len(t, tree, 1)
	require.Equal(t, "page", tree[0].MenuCode)
}

func TestGlobalScopeRechecksRuleAfterRevisionChange(t *testing.T) {
	f := newFixture(t, newCache(), perm.Brace, perm.DualTrack)
	f.permission(t, "view", "")
	f.rule(t, "stores", perm.In)
	user := perm.User("5")
	require.NoError(t, f.a.SetDataScopes(ctx, "shop", user, "stores", []string{"a"}))
	changed := false
	f.store.beforeFind = func(out any) {
		if _, ok := out.(*[]perm.DataGrant); ok && !changed {
			changed = true
			require.NoError(t, f.a.SetPermissionDataRules(ctx, "shop", "view", []string{"stores"}))
		}
	}
	scope, e := f.r.GetGlobalDataScope(ctx, "shop", "stores", user)
	require.True(t, changed)
	require.ErrorIs(t, e, perm.ErrRuleBound)
	require.Empty(t, scope.IDs)
}
func TestConcurrentUIDAllocation(t *testing.T) {
	f := newFixture(t, nil, perm.Brace, perm.DualTrack)
	errs := make(chan error, 12)
	for i := range 12 {
		go func() {
			errs <- f.a.CreatePermission(ctx, perm.Permission{AppCode: "shop", PermissionCode: fmt.Sprint("p", i), PermissionName: "p"})
		}()
	}
	for range 12 {
		require.NoError(t, <-errs)
	}
	vs, e := f.a.ListPermissions(ctx, "shop")
	require.NoError(t, e)
	require.Len(t, vs, 12)
	ids := map[uint64]bool{}
	for _, v := range vs {
		require.False(t, ids[v.PermUID])
		ids[v.PermUID] = true
	}
	app, e := f.a.GetApp(ctx, "shop")
	require.NoError(t, e)
	require.EqualValues(t, 12, app.PermUIDSeq)
}
func TestAppIsolationAndRollback(t *testing.T) {
	f := newFixture(t, newCache(), perm.Brace, perm.DualTrack)
	f.permission(t, "p", "")
	f.grant(t, perm.User("5"), "p", perm.Allow)
	require.NoError(t, f.a.CreateApp(ctx, perm.App{AppCode: "other", AppName: "other"}))
	require.NoError(t, f.a.CreatePermission(ctx, perm.Permission{AppCode: "other", PermissionCode: "p", PermissionName: "p"}))
	ok, e := f.r.CheckPermission(ctx, "other", "p", perm.User("5"))
	require.NoError(t, e)
	require.False(t, ok)
	before, e := f.a.GetApp(ctx, "shop")
	require.NoError(t, e)
	e = f.a.CreatePermissions(ctx, "shop", []perm.Permission{{PermissionCode: "q", PermissionName: "q"}, {PermissionCode: "bad", PermissionName: "bad", ParentCode: "missing"}})
	require.ErrorIs(t, e, perm.ErrNotFound)
	after, e := f.a.GetApp(ctx, "shop")
	require.NoError(t, e)
	require.Equal(t, before.PermUIDSeq, after.PermUIDSeq)
	require.Equal(t, before.Revision, after.Revision)
	ps, e := f.a.ListPermissions(ctx, "shop")
	require.NoError(t, e)
	require.Len(t, ps, 1)
}
