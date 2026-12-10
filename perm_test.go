package perm

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type stubStore struct {
	storeReader
	mu        sync.Mutex
	appRev    uint64
	appStat   Status
	permUID   uint64
	grants    map[string][]grantUID
	userRoles map[string][]string
}

func newStubStore() *stubStore {
	return &stubStore{
		appRev:  1,
		appStat: Enabled,
		permUID: 1,
		grants:  make(map[string][]grantUID),
	}
}

func (s *stubStore) GetAppRuntime(context.Context, string) (appRuntime, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return appRuntime{Status: s.appStat, PermUIDSeq: s.permUID, Revision: s.appRev}, nil
}

func (s *stubStore) GetAppRevision(context.Context, string) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appRev, nil
}

func (s *stubStore) ListSubjectTypes(context.Context, string) ([]SubjectType, error) {
	return nil, nil
}

func (s *stubStore) ListRolesByCodes(_ context.Context, _ string, roleCodes []string) ([]RoleBrief, error) {
	var out []RoleBrief
	for _, code := range roleCodes {
		if code == "manager" {
			out = append(out, RoleBrief{RoleCode: "manager", RoleName: "manager", Status: Enabled})
		}
	}
	return out, nil
}

func (s *stubStore) ListPermissionsRuntime(context.Context, string) ([]permissionRuntime, error) {
	return []permissionRuntime{{PermissionCode: "order:view", Status: Enabled, PermUID: 0}}, nil
}

func (s *stubStore) ListUserRoleCodes(_ context.Context, _ string, userID string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.userRoles != nil {
		return slices.Clone(s.userRoles[userID]), nil
	}
	return []string{"manager"}, nil
}

func (s *stubStore) ListUsersRoleCodes(ctx context.Context, appCode string, userIDs []string) (map[string][]string, error) {
	out := make(map[string][]string, len(userIDs))
	for _, uid := range userIDs {
		codes, err := s.ListUserRoleCodes(ctx, appCode, uid)
		if err != nil {
			return nil, err
		}
		out[uid] = codes
	}
	return out, nil
}

func (s *stubStore) ListSubjectsGrantUIDs(_ context.Context, _ string, subjects []string) ([]grantUID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []grantUID
	for _, sub := range subjects {
		out = append(out, s.grants[sub]...)
	}
	return out, nil
}

func (s *stubStore) ReadTransaction(_ context.Context, fn func(storeReader) error) error {
	return fn(s)
}

func (s *stubStore) Transaction(_ context.Context, fn func(storeTx) error) error {
	return fn(&stubTx{st: s})
}

type stubTx struct {
	storeTx
	st *stubStore
}

func (t *stubTx) LockApp(ctx context.Context, appCode string) (appRuntime, error) {
	return t.st.GetAppRuntime(ctx, appCode)
}

func (t *stubTx) IncrementAppRevision(_ context.Context, _ string) error {
	t.st.mu.Lock()
	t.st.appRev++
	t.st.mu.Unlock()
	return nil
}

func (t *stubTx) CreateApp(context.Context, CreateAppInput) error { return nil }

func TestNewValidationAndDefaults(t *testing.T) {
	if _, err := New(Options{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for empty options, got %v", err)
	}
	if _, err := New(Options{DB: &sql.DB{}, Dialect: Dialect("ORACLE")}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for unsupported dialect, got %v", err)
	}

	st := newStubStore()
	invalidOpts := []Options{
		{store: st, CacheTTL: -time.Second},
		{store: st, CacheTTL: 500 * time.Microsecond},
		{store: st, LocalCacheTTL: -time.Second},
		{store: st, LocalCacheTTL: 500 * time.Microsecond},
		{store: st, LocalCacheCapacity: -1},
		{store: st, LoadTimeout: -time.Second},
		{store: st, LeaseTTL: 500 * time.Microsecond},
		{store: st, CacheSyncTimeout: 500 * time.Microsecond},
	}
	for i, opts := range invalidOpts {
		if _, err := New(opts); !errors.Is(err, ErrInvalid) {
			t.Fatalf("case %d: expected ErrInvalid, got %v", i, err)
		}
	}

	c, err := New(Options{store: st})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer c.Close()

	if c.runtime.cacheTTL != 5*time.Minute || c.runtime.localTTL != 5*time.Minute || c.runtime.localCapacity != 1024 {
		t.Fatalf("unexpected default cache params: cacheTTL=%v localTTL=%v cap=%d", c.runtime.cacheTTL, c.runtime.localTTL, c.runtime.localCapacity)
	}
	if c.runtime.loadTimeout != 10*time.Second || c.runtime.leaseTTL != 4*time.Second || c.cacheSyncTimeout != 3*time.Second {
		t.Fatalf("unexpected default timeouts: load=%v lease=%v sync=%v", c.runtime.loadTimeout, c.runtime.leaseTTL, c.cacheSyncTimeout)
	}
	if c.Admin().client != c || c.Runtime().client != c {
		t.Fatal("client pointer mismatch")
	}
	if c.App("mall").AppCode() != "mall" {
		t.Fatal("App view code mismatch")
	}
}

func TestEncodeDecodeUserRoles(t *testing.T) {
	if got := encodeUserRoles(nil); len(got) != 0 || got == nil {
		t.Fatalf("expected non-nil empty slice for nil roles, got %#v", got)
	}
	if codes, ok := decodeUserRoles([]byte{}); !ok || len(codes) != 0 {
		t.Fatalf("expected empty slice decoded as valid empty roles, got codes=%v ok=%v", codes, ok)
	}
	if codes, ok := decodeUserRoles(nil); !ok || len(codes) != 0 {
		t.Fatalf("expected nil decoded as valid empty roles, got codes=%v ok=%v", codes, ok)
	}

	single := encodeUserRoles([]string{"admin"})
	if string(single) != "admin" {
		t.Fatalf("unexpected single encoded roles: %q", string(single))
	}
	if codes, ok := decodeUserRoles(single); !ok || !slices.Equal(codes, []string{"admin"}) {
		t.Fatalf("decode single failed: codes=%v ok=%v", codes, ok)
	}

	multi := encodeUserRoles([]string{"admin", "auditor", "ops:read"})
	if string(multi) != "admin,auditor,ops:read" {
		t.Fatalf("unexpected multi encoded roles: %q", string(multi))
	}
	if codes, ok := decodeUserRoles(multi); !ok || !slices.Equal(codes, []string{"admin", "auditor", "ops:read"}) {
		t.Fatalf("decode multi failed: codes=%v ok=%v", codes, ok)
	}

	if isLeaseToken(multi) || isLeaseToken(single) || isLeaseToken([]byte{}) {
		t.Fatal("encoded user roles must never match lease token")
	}
	if _, ok := decodeUserRoles(newLeaseToken()); ok {
		t.Fatal("lease token must not decode as valid user roles")
	}

	corruptCases := [][]byte{
		{0x01, 0x01, 0x02, 'r', '1'},
		[]byte(","),
		[]byte("r1,"),
		[]byte(",r1"),
		[]byte("r1,,r2"),
		[]byte(" r1"),
		[]byte("r1, r2"),
		[]byte("r1\nr2"),
		{0xff, 0xfe},
		bytes.Repeat([]byte("a"), 65),
	}
	for i, raw := range corruptCases {
		if codes, ok := decodeUserRoles(raw); ok {
			t.Fatalf("case %d (%q): expected corrupt, got %v", i, raw, codes)
		}
	}
}

func TestRuntimeLocalCacheLazyInitAndClose(t *testing.T) {
	ctx := context.Background()
	st := newStubStore()
	st.grants["ROLE:manager"] = []grantUID{{Subject: "ROLE:manager", PermUID: 0, Effect: Allow}}

	c, err := New(Options{store: st})
	if err != nil {
		t.Fatal(err)
	}

	if c.runtime.localCache.Load() != nil {
		t.Fatal("expected nil L1 cache before runtime reads")
	}
	if err := c.Admin().CreateApp(ctx, CreateAppInput{AppCode: "mall", AppName: "商城"}); err != nil {
		t.Fatal(err)
	}
	if c.runtime.localCache.Load() != nil {
		t.Fatal("expected nil L1 cache after admin writes")
	}

	ok, err := c.Runtime().CheckPermission(ctx, "mall", "order:view", User("u1"))
	if err != nil || !ok {
		t.Fatalf("CheckPermission got ok=%v err=%v", ok, err)
	}
	if c.runtime.localCache.Load() == nil {
		t.Fatal("expected initialized L1 cache after runtime read")
	}

	c.Close()
	c.Close()
	if c.runtime.localCache.Load() != nil {
		t.Fatal("expected nil L1 cache after Close")
	}

	ok, err = c.Runtime().CheckPermission(ctx, "mall", "order:view", User("u1"))
	if err != nil || !ok {
		t.Fatalf("CheckPermission after Close got ok=%v err=%v", ok, err)
	}
	if c.runtime.localCache.Load() != nil {
		t.Fatal("L1 cache must stay nil after Close")
	}
}

func TestRuntimeLocalCacheConcurrentLazyInitAndClose(t *testing.T) {
	ctx := context.Background()
	st := newStubStore()
	st.grants["USER:u1"] = []grantUID{{Subject: "USER:u1", PermUID: 0, Effect: Allow}}

	c, err := New(Options{store: st})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			allowed, callErr := c.Runtime().CheckPermission(ctx, "mall", "order:view", User("u1"))
			if callErr != nil || !allowed {
				t.Errorf("unexpected result allowed=%v err=%v", allowed, callErr)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		c.Close()
	}()
	wg.Wait()

	c.Close()
	if c.runtime.localCache.Load() != nil {
		t.Fatal("expected nil L1 cache after concurrent Close")
	}
}

func TestEventCallbackPanicSafety(t *testing.T) {
	st := newStubStore()
	called := 0
	c, err := New(Options{
		store: st,
		OnEvent: func(ev Event) {
			called++
			panic("boom")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	c.emitEvent(EventCacheCorrupt, "mall", errors.New("corrupt"))
	if called != 1 {
		t.Fatalf("expected OnEvent called once, got %d", called)
	}
}

func TestBuildMenuTreeEdgeCases(t *testing.T) {
	eval := &evaluation{
		core: &coreRuntimeMeta{
			app: appRuntimeMeta{status: Enabled},
			perms: &permRuntimeMeta{
				byCode: map[string]permEntry{
					"orders:view": {uid: 1, status: Enabled},
				},
			},
		},
		super: true,
	}
	meta := compileMenuRuntimeMeta(
		[]Menu{
			{MenuCode: "pub_dir", Status: Enabled, SortOrder: 1},
			{MenuCode: "pub_leaf", ParentCode: "pub_dir", Status: Enabled, IsPublic: true, SortOrder: 1},
			{MenuCode: "dis_dir", Status: Disabled},
			{MenuCode: "pub_under_dis", ParentCode: "dis_dir", Status: Enabled, IsPublic: true},
			{MenuCode: "empty_dir", Status: Enabled},
			{MenuCode: "empty_child", ParentCode: "empty_dir", Status: Enabled},
			{MenuCode: "biz_dir", Status: Enabled, SortOrder: 2},
			{MenuCode: "biz_orders", ParentCode: "biz_dir", Status: Enabled, SortOrder: 1},
			{MenuCode: "loop_a", ParentCode: "loop_b", Status: Enabled, IsPublic: true},
			{MenuCode: "loop_b", ParentCode: "loop_a", Status: Enabled},
			{MenuCode: "orphan_pub", ParentCode: "ghost_parent", Status: Enabled, IsPublic: true},
		},
		[]MenuPermission{
			{MenuCode: "biz_orders", PermissionCode: "orders:view"},
			{MenuCode: "missing_menu", PermissionCode: "orders:view"},
		},
	)

	roots := buildMenuTree(eval, meta)
	if len(roots) != 2 {
		t.Fatalf("expected 2 root menus, got %d", len(roots))
	}
	if roots[0].MenuCode != "pub_dir" || len(roots[0].Children) != 1 || roots[0].Children[0].MenuCode != "pub_leaf" {
		t.Fatalf("unexpected first branch: %+v", roots[0])
	}
	if roots[1].MenuCode != "biz_dir" || len(roots[1].Children) != 1 || roots[1].Children[0].MenuCode != "biz_orders" {
		t.Fatalf("unexpected second branch: %+v", roots[1])
	}
}

func TestUniqueSortedAndInPlace(t *testing.T) {
	if uniqueSorted(nil) != nil || uniqueSorted([]string{}) != nil {
		t.Fatal("expected nil for empty uniqueSorted")
	}
	if uniqueSortedInPlace(nil) != nil || uniqueSortedInPlace([]string{}) != nil {
		t.Fatal("expected nil for empty uniqueSortedInPlace")
	}

	orig := []string{"c", "a", "b", "a", "c"}
	got := uniqueSorted(orig)
	if !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Fatalf("unexpected got: %v", got)
	}
	if !slices.Equal(orig, []string{"c", "a", "b", "a", "c"}) {
		t.Fatalf("orig slice mutated: %v", orig)
	}

	inPlace := []string{"c", "a", "b", "a", "c"}
	gotInPlace := uniqueSortedInPlace(inPlace)
	if !slices.Equal(gotInPlace, []string{"a", "b", "c"}) {
		t.Fatalf("unexpected gotInPlace: %v", gotInPlace)
	}
	if &inPlace[0] != &gotInPlace[0] {
		t.Fatal("expected in-place slice reuse")
	}
}

func TestBuildExportYAMLHandlesOrphansAndCycles(t *testing.T) {
	perms := []Permission{
		{PermissionCode: "orphan", PermissionName: "孤儿", ParentCode: "missing", Status: Enabled, SortOrder: 1},
		{PermissionCode: "cyc_a", PermissionName: "环A", ParentCode: "cyc_b", Status: Enabled, SortOrder: 2},
		{PermissionCode: "cyc_b", PermissionName: "环B", ParentCode: "cyc_a", Status: Enabled, SortOrder: 3},
	}
	exportedPerms, err := buildExportPermissions(perms, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(exportedPerms) != 2 || exportedPerms[0].PermissionCode != "orphan" || exportedPerms[1].PermissionCode != "cyc_a" {
		t.Fatalf("unexpected exported perms: %+v", exportedPerms)
	}
	if len(exportedPerms[1].Children) != 1 || exportedPerms[1].Children[0].PermissionCode != "cyc_b" {
		t.Fatalf("unexpected cycle children: %+v", exportedPerms[1].Children)
	}

	menus := []Menu{
		{MenuCode: "m_orphan", MenuName: "孤儿菜单", ParentCode: "ghost", Status: Enabled, SortOrder: 1},
		{MenuCode: "m_a", MenuName: "环菜单A", ParentCode: "m_b", Status: Enabled, SortOrder: 2},
		{MenuCode: "m_b", MenuName: "环菜单B", ParentCode: "m_a", Status: Enabled, SortOrder: 3},
	}
	exportedMenus, err := buildExportMenus(menus, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(exportedMenus) != 2 || exportedMenus[0].MenuCode != "m_orphan" || exportedMenus[1].MenuCode != "m_a" {
		t.Fatalf("unexpected exported menus: %+v", exportedMenus)
	}
	if len(exportedMenus[1].Children) != 1 || exportedMenus[1].Children[0].MenuCode != "m_b" {
		t.Fatalf("unexpected cycle menu children: %+v", exportedMenus[1].Children)
	}
}

func TestSchemaSQLAndSplitStatements(t *testing.T) {
	for _, d := range []Dialect{MySQL, Postgres, SQLite} {
		raw, err := SchemaSQL(d)
		if err != nil {
			t.Fatalf("SchemaSQL(%s) failed: %v", d, err)
		}
		stmts := splitSQLStatements(raw)
		if len(stmts) < 13 {
			t.Fatalf("SchemaSQL(%s) expected >=13 statements, got %d", d, len(stmts))
		}
	}
	if _, err := SchemaSQL(Dialect("unknown")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for unknown dialect, got %v", err)
	}
	if err := Migrate(context.Background(), nil, SQLite); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for nil db, got %v", err)
	}
}

func TestSQLTimeLayoutsShortOffsets(t *testing.T) {
	samples := []any{
		"2026-12-01 14:06:27",
		[]byte("2026-12-01 14:06:27.123"),
		"2026-12-01 14:06:27.123456+00",
		"2026-12-01 22:06:27+08",
		"2026-12-01 22:06:27.5+0800",
		"2026-12-01T14:06:27.123-05",
		"2026-12-01T14:06:27+0000",
		"2026-12-01T14:06:27.123456789Z",
	}
	for _, sample := range samples {
		var st sqlTime
		if err := st.Scan(sample); err != nil {
			t.Fatalf("Scan(%v) failed: %v", sample, err)
		}
		if st.Time.IsZero() {
			t.Fatalf("Scan(%v) produced zero time", sample)
		}
	}

	cst := time.FixedZone("CST", 8*3600)
	stNoZone := sqlTime{loc: cst}
	if err := stNoZone.Scan("2026-12-03 15:30:00"); err != nil {
		t.Fatal(err)
	}
	if stNoZone.Time.Location() != cst || stNoZone.Time.Hour() != 15 || stNoZone.Time.Minute() != 30 {
		t.Fatalf("expected 15:30 CST for no-zone string, got %v", stNoZone.Time)
	}
	stUTC := sqlTime{loc: cst}
	if err := stUTC.Scan("2026-12-03T07:30:00Z"); err != nil {
		t.Fatal(err)
	}
	if stUTC.Time.Location() != cst || stUTC.Time.Hour() != 15 || stUTC.Time.Minute() != 30 {
		t.Fatalf("expected UTC converted to 15:30 CST, got %v", stUTC.Time)
	}
	stTimeVal := sqlTime{loc: cst}
	if err := stTimeVal.Scan(time.Date(2026, 12, 3, 7, 30, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if stTimeVal.Time.Location() != cst || stTimeVal.Time.Hour() != 15 {
		t.Fatalf("expected time.Time converted to 15:30 CST, got %v", stTimeVal.Time)
	}

	goStrSamples := []string{
		"2026-12-03 15:30:00.123 +0800 UTC+8",
		"2026-12-03 15:30:00.123 +0800 Asia/Shanghai",
		"2026-12-03 15:30:00.123 +0800 +0800",
		"2026-12-03 15:30:00.123 +0800 UTC+8 m=+0.001234567",
		"2026-12-03 07:30:00.123 +0000 UTC m=-1.5",
	}
	for _, sample := range goStrSamples {
		st := sqlTime{loc: cst}
		if err := st.Scan(sample); err != nil {
			t.Fatalf("Scan(%q) failed: %v", sample, err)
		}
		if st.Time.Location() != cst || st.Time.Hour() != 15 || st.Time.Minute() != 30 {
			t.Fatalf("Scan(%q) got %v, want 15:30 CST", sample, st.Time)
		}
	}
	for _, bad := range []string{
		"2026-12-03 15:30:00 +0800 UTC+8 trailing_junk",
		"not-a-timestamp",
	} {
		st := sqlTime{loc: cst}
		if err := st.Scan(bad); err == nil {
			t.Fatalf("expected error for invalid time %q", bad)
		}
	}
}

func TestDiffStringSetDeduplicatesTarget(t *testing.T) {
	del, ins := diffStringSet([]string{"a", "b"}, []string{"b", "c", "c", "d", "b"})
	if !slices.Equal(del, []string{"a"}) {
		t.Fatalf("unexpected toDelete: %v", del)
	}
	if !slices.Equal(ins, []string{"c", "d"}) {
		t.Fatalf("unexpected toInsert: %v", ins)
	}
}

type syncHookStore struct {
	*stubStore
	mu              sync.Mutex
	getRevCalls     int
	onAfterGetAppRv func(call int, rev uint64)
}

func (s *syncHookStore) GetAppRevision(ctx context.Context, appCode string) (uint64, error) {
	rev, err := s.stubStore.GetAppRevision(ctx, appCode)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	s.getRevCalls++
	call := s.getRevCalls
	cb := s.onAfterGetAppRv
	s.mu.Unlock()
	if cb != nil {
		cb(call, rev)
	}
	return rev, nil
}

type syncTestCache struct {
	mu          sync.Mutex
	vals        map[string][]byte
	casDelCalls int
}

func (m *syncTestCache) Get(_ context.Context, key string) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.vals[key]
	return append([]byte(nil), v...), ok, nil
}

func (m *syncTestCache) MGet(context.Context, []string) ([][]byte, []bool, error) {
	return nil, nil, nil
}

func (m *syncTestCache) Set(_ context.Context, key string, val []byte, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.vals[key] = append([]byte(nil), val...)
	return nil
}

func (m *syncTestCache) MSet(context.Context, map[string][]byte, time.Duration) error { return nil }

func (m *syncTestCache) Del(_ context.Context, keys ...string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, k := range keys {
		delete(m.vals, k)
	}
	return nil
}

func (m *syncTestCache) Publish(_ context.Context, key string, rev uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	old, _ := strconv.ParseUint(string(m.vals[key]), 10, 64)
	if rev >= old {
		m.vals[key] = []byte(strconv.FormatUint(rev, 10))
	}
	return nil
}

func (m *syncTestCache) MSetNX(context.Context, []string, []byte, time.Duration) ([]bool, error) {
	return nil, nil
}

func (m *syncTestCache) MCompareAndSet(context.Context, map[string][]byte, []byte, time.Duration) error {
	return nil
}

func (m *syncTestCache) MCompareAndDel(_ context.Context, keys []string, expected []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.casDelCalls++
	for _, k := range keys {
		if cur, ok := m.vals[k]; ok && bytes.Equal(cur, expected) {
			delete(m.vals, k)
		}
	}
	return nil
}

func TestSyncCacheConcurrentL1AndL2Safety(t *testing.T) {
	ctx := context.Background()

	t.Run("SyncCache evicts full app L1 and L2 ver key on ErrNotFound", func(t *testing.T) {
		st := newStubStore()
		cache := &syncTestCache{vals: map[string][]byte{cacheKeyVersion("shop"): []byte("2")}}
		nfClient, err := New(Options{store: notFoundRevStore{stubStore: st}, Cache: cache})
		if err != nil {
			t.Fatalf("New failed: %v", err)
		}
		defer nfClient.Close()

		nfL1, err := nfClient.runtime.getLocalCache()
		if err != nil {
			t.Fatalf("getLocalCache failed: %v", err)
		}
		kShop := localKey{kind: kindCore, app: "shop", rev: 2}
		kOther := localKey{kind: kindCore, app: "other", rev: 2}
		nfL1.Set(kShop, &coreRuntimeMeta{app: appRuntimeMeta{status: Enabled}})
		nfL1.Set(kOther, &coreRuntimeMeta{app: appRuntimeMeta{status: Enabled}})

		if err := nfClient.SyncCache(ctx, "shop"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected ErrNotFound, got %v", err)
		}
		if _, ok := nfL1.GetIfPresent(kShop); ok {
			t.Fatal("expected shop L1 entry to be evicted on ErrNotFound")
		}
		if _, ok := nfL1.GetIfPresent(kOther); !ok {
			t.Fatal("expected other app L1 entry to remain untouched")
		}
		if _, hit := cache.vals[cacheKeyVersion("shop")]; hit {
			t.Fatal("expected L2 ver:shop to be deleted on ErrNotFound")
		}
	})

	t.Run("L2 rollback cleans stale high rev and publishes concurrent DB advance", func(t *testing.T) {
		st := &syncHookStore{stubStore: newStubStore()}
		st.appRev = 2
		cache := &syncTestCache{vals: map[string][]byte{cacheKeyVersion("shop"): []byte("99")}}
		c, err := New(Options{store: st, Cache: cache})
		if err != nil {
			t.Fatalf("New failed: %v", err)
		}
		defer c.Close()

		st.onAfterGetAppRv = func(call int, _ uint64) {
			if call == 2 {
				// 模拟在回档二次确认返回 2 之后、删掉 Redis 99 之前并发写入将 DB 推进到 3。
				st.stubStore.mu.Lock()
				st.stubStore.appRev = 3
				st.stubStore.mu.Unlock()
			}
		}

		if err := c.SyncCache(ctx, "shop"); err != nil {
			t.Fatalf("SyncCache failed: %v", err)
		}
		if cache.casDelCalls != 1 {
			t.Fatalf("expected 1 CAS delete of stale high rev, got %d", cache.casDelCalls)
		}
		if got := string(cache.vals[cacheKeyVersion("shop")]); got != "3" {
			t.Fatalf("expected L2 ver:shop to be 3, got %q", got)
		}
	})
}

type notFoundRevStore struct {
	*stubStore
}

func (s notFoundRevStore) GetAppRevision(context.Context, string) (uint64, error) {
	return 0, ErrNotFound
}

func TestParseCacheRevisionEdgeCases(t *testing.T) {
	validCases := []struct {
		raw  string
		want uint64
	}{
		{"1", 1},
		{"42", 42},
		{"18446744073709551615", 18446744073709551615},
	}
	for _, tc := range validCases {
		got, ok := parseCacheRevision([]byte(tc.raw))
		if !ok || got != tc.want {
			t.Fatalf("parseCacheRevision(%q) = (%d, %v), want (%d, true)", tc.raw, got, ok, tc.want)
		}
	}
	invalidCases := []string{"", "0", "00", "000099", "01", "18446744073709551616", "999999999999999999999", "-1", "abc"}
	for _, raw := range invalidCases {
		if got, ok := parseCacheRevision([]byte(raw)); ok {
			t.Fatalf("parseCacheRevision(%q) = (%d, true), want false", raw, got)
		}
	}
}

type recordingSQLRunner struct {
	execQueries  []string
	execArgs     [][]any
	queryQueries []string
}

type dummySQLResult struct{}

func (dummySQLResult) LastInsertId() (int64, error) { return 0, nil }
func (dummySQLResult) RowsAffected() (int64, error) { return 1, nil }

func (r *recordingSQLRunner) ExecContext(_ context.Context, query string, args ...any) (sql.Result, error) {
	r.execQueries = append(r.execQueries, query)
	r.execArgs = append(r.execArgs, args)
	return dummySQLResult{}, nil
}

func (r *recordingSQLRunner) QueryContext(_ context.Context, query string, _ ...any) (*sql.Rows, error) {
	r.queryQueries = append(r.queryQueries, query)
	return nil, errors.New("stop-after-record")
}

func (r *recordingSQLRunner) QueryRowContext(context.Context, string, ...any) *sql.Row {
	panic("unexpected QueryRowContext")
}

func TestPostgresAdvisoryLockAndAtomicPurgeSQL(t *testing.T) {
	ctx := context.Background()

	pgRunner := &recordingSQLRunner{}
	pgTx := &sqlTxStore{sqlRepo: &sqlRepo{runner: pgRunner, dialect: Postgres, loc: time.UTC}}

	_, _ = pgTx.ReplaceUserRoles(ctx, "shop", "u1", []string{"r1"})
	_ = pgTx.AddUserRoles(ctx, "shop", "u1", []string{"r1"})
	_ = pgTx.RemoveUserRoles(ctx, "shop", "u1", []string{"r1"})
	_, _ = pgTx.ReplacePermissionGrants(ctx, "shop", "USER:u1", nil)
	_ = pgTx.UpsertPermissionGrants(ctx, "shop", "USER:u1", []grantWrite{{PermissionCode: "p1", PermUID: 1, Effect: Allow}})
	_ = pgTx.RemovePermissionGrants(ctx, "shop", "USER:u1", []string{"p1"})
	_, _ = pgTx.ReplaceDataGrants(ctx, "shop", "USER:u1", "stores", []string{"s1"})
	_, _ = pgTx.ReplaceFieldGrants(ctx, "shop", "USER:u1", "p1", FieldAccess{"f1": Read})

	lockCount := 0
	for i, q := range pgRunner.execQueries {
		if q == "SELECT pg_advisory_xact_lock($1)" {
			lockCount++
			if len(pgRunner.execArgs[i]) != 1 {
				t.Fatalf("expected 1 lock arg, got %v", pgRunner.execArgs[i])
			}
		}
	}
	if lockCount != 8 {
		t.Fatalf("expected 8 pg_advisory_xact_lock calls across all 8 single-subject write methods, got %d (queries=%v)", lockCount, pgRunner.execQueries)
	}

	if advisoryLockKey("ur", "shop", "u1") == advisoryLockKey("gr", "shop", "u1") {
		t.Fatal("distinct scopes should hash differently")
	}
	if advisoryLockKey("dr", "shop", "USER:u1", "r1") == advisoryLockKey("dr", "shop", "USER:u1", "r2") {
		t.Fatal("distinct rule codes should hash differently")
	}

	for _, d := range []Dialect{MySQL, SQLite} {
		r := &recordingSQLRunner{}
		tx := &sqlTxStore{sqlRepo: &sqlRepo{runner: r, dialect: d, loc: time.UTC}}
		if err := tx.lockGrantSubject(ctx, "ur", "shop", "u1"); err != nil {
			t.Fatalf("dialect %s unexpected err: %v", d, err)
		}
		if len(r.execQueries) != 0 {
			t.Fatalf("dialect %s should not run pg_advisory_xact_lock, got %v", d, r.execQueries)
		}
	}

	purgeRunner := &recordingSQLRunner{}
	purgeTx := &sqlTxStore{sqlRepo: &sqlRepo{runner: purgeRunner, dialect: Postgres, loc: time.UTC}}
	_, _ = purgeTx.PurgeSubjectTypesFunctionalGrants(ctx, "shop", []string{"DEPT"}, true)
	if len(purgeRunner.queryQueries) != 1 ||
		!strings.Contains(purgeRunner.queryQueries[0], "WITH deleted AS (DELETE FROM auth_grant") ||
		!strings.Contains(purgeRunner.queryQueries[0], "RETURNING subject) SELECT DISTINCT subject FROM deleted") {
		t.Fatalf("unexpected Postgres purge SQL: %v", purgeRunner.queryQueries)
	}
}

type simpleMGetCache struct {
	*syncTestCache
}

func (m *simpleMGetCache) MGet(_ context.Context, keys []string) ([][]byte, []bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	vals := make([][]byte, len(keys))
	hits := make([]bool, len(keys))
	for i, k := range keys {
		if v, ok := m.vals[k]; ok {
			vals[i] = append([]byte(nil), v...)
			hits[i] = true
		}
	}
	return vals, hits, nil
}

func (m *simpleMGetCache) MSet(_ context.Context, items map[string][]byte, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, v := range items {
		m.vals[k] = append([]byte(nil), v...)
	}
	return nil
}

func TestSessionEnsureEvaluatedDiscardsStalePrefetchedRev(t *testing.T) {
	ctx := context.Background()
	st := newStubStore()
	st.grants["ROLE:manager"] = []grantUID{{Subject: "ROLE:manager", PermUID: 0, Effect: Allow}}
	st.userRoles = map[string][]string{"u1": {"manager"}}
	mc := &simpleMGetCache{syncTestCache: &syncTestCache{vals: make(map[string][]byte)}}

	c, err := New(Options{store: st, Cache: mc})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer c.Close()

	ok, err := c.Runtime().CheckPermission(ctx, "shop", "order:view", User("u1"))
	if err != nil || !ok {
		t.Fatalf("warmup CheckPermission = (%v, %v), want (true, nil)", ok, err)
	}

	sess := c.Runtime().NewSession("shop", User("u1"))
	rev1, _, err := sess.ensureCore(ctx)
	urKey := cacheKeyUserRoles("shop", "u1")
	if _, hasUR := sess.state.prefetched[urKey]; err != nil || rev1 != 1 || len(sess.state.prefetched) != 1 || !hasUR {
		t.Fatalf("ensureCore = (rev=%d, len(pf)=%d, hasUR=%v, err=%v), want rev=1 with ur:shop:u1 prefetched", rev1, len(sess.state.prefetched), hasUR, err)
	}

	st.mu.Lock()
	delete(st.userRoles, "u1")
	st.appRev = 2
	st.mu.Unlock()
	_ = mc.Del(ctx, urKey)
	if err := sess.refreshRevision(ctx, rev1); err != nil {
		t.Fatalf("refreshRevision failed: %v", err)
	}
	if sess.state.prefetched != nil {
		t.Fatal("refreshRevision must clear stale prefetched cache")
	}

	eval, err := sess.evalState(ctx)
	if err != nil {
		t.Fatalf("evalState failed: %v", err)
	}
	if eval.rev != 2 {
		t.Fatalf("expected eval.rev=2, got %d", eval.rev)
	}
	if eval.has("order:view") {
		t.Fatal("stale rev=1 prefetched ur: must not be reused after session refreshed to rev=2")
	}
}

func TestSessionViewMethodsReturnNilOnError(t *testing.T) {
	ctx := context.Background()
	c, err := New(Options{store: notFoundRevStore{stubStore: newStubStore()}})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer c.Close()

	sess := c.Runtime().NewSession("shop", User("u1"))
	dec := &APIDecision{
		session:     sess,
		method:      "GET",
		path:        "/orders",
		rev:         1,
		matched:     true,
		allowed:     true,
		permissions: []string{"order:view"},
	}

	if scopes, err := dec.DataScopes(ctx); !errors.Is(err, ErrNotFound) || scopes != nil {
		t.Fatalf("APIDecision.DataScopes = (%#v, %v), want (nil, ErrNotFound)", scopes, err)
	}
	if batch, err := dec.CheckDataBatch(ctx, "stores", []string{"s1", "s2"}); !errors.Is(err, ErrNotFound) || batch != nil {
		t.Fatalf("APIDecision.CheckDataBatch = (%#v, %v), want (nil, ErrNotFound)", batch, err)
	}
	if fa, err := dec.FieldAccess(ctx); !errors.Is(err, ErrNotFound) || fa != nil {
		t.Fatalf("APIDecision.FieldAccess = (%#v, %v), want (nil, ErrNotFound)", fa, err)
	}

	permScope := sess.Permission("order:view")
	if scopes, err := permScope.DataScopes(ctx); !errors.Is(err, ErrNotFound) || scopes != nil {
		t.Fatalf("PermissionScope.DataScopes = (%#v, %v), want (nil, ErrNotFound)", scopes, err)
	}
	if batch, err := permScope.CheckDataBatch(ctx, "stores", []string{"s1", "s2"}); !errors.Is(err, ErrNotFound) || batch != nil {
		t.Fatalf("PermissionScope.CheckDataBatch = (%#v, %v), want (nil, ErrNotFound)", batch, err)
	}
	if fa, err := permScope.FieldAccess(ctx); !errors.Is(err, ErrNotFound) || fa != nil {
		t.Fatalf("PermissionScope.FieldAccess = (%#v, %v), want (nil, ErrNotFound)", fa, err)
	}
}

type leaseObserveCache struct {
	*simpleMGetCache
	mgetCalls   [][]string
	msetNXCalls [][]string
	casSetCalls int
	setCalls    int
	msetCalls   int
}

func (c *leaseObserveCache) MGet(ctx context.Context, keys []string) ([][]byte, []bool, error) {
	c.mu.Lock()
	c.mgetCalls = append(c.mgetCalls, slices.Clone(keys))
	c.mu.Unlock()
	return c.simpleMGetCache.MGet(ctx, keys)
}

func (c *leaseObserveCache) Set(ctx context.Context, key string, val []byte, ttl time.Duration) error {
	c.mu.Lock()
	c.setCalls++
	c.mu.Unlock()
	return c.simpleMGetCache.Set(ctx, key, val, ttl)
}

func (c *leaseObserveCache) MSet(ctx context.Context, items map[string][]byte, ttl time.Duration) error {
	c.mu.Lock()
	c.msetCalls++
	c.mu.Unlock()
	return c.simpleMGetCache.MSet(ctx, items, ttl)
}

func (c *leaseObserveCache) MSetNX(_ context.Context, keys []string, val []byte, _ time.Duration) ([]bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.msetNXCalls = append(c.msetNXCalls, slices.Clone(keys))
	out := make([]bool, len(keys))
	for i, k := range keys {
		if _, exists := c.vals[k]; !exists {
			c.vals[k] = append([]byte(nil), val...)
			out[i] = true
		}
	}
	return out, nil
}

func (c *leaseObserveCache) MCompareAndSet(_ context.Context, items map[string][]byte, expected []byte, _ time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.casSetCalls++
	for k, v := range items {
		if cur, ok := c.vals[k]; ok && bytes.Equal(cur, expected) {
			c.vals[k] = append([]byte(nil), v...)
		}
	}
	return nil
}

func TestFetchRevisionWithPrefetchKeepsVerKeyFirstAndDedups(t *testing.T) {
	ctx := context.Background()
	st := newStubStore()
	obs := &leaseObserveCache{
		simpleMGetCache: &simpleMGetCache{syncTestCache: &syncTestCache{vals: map[string][]byte{
			cacheKeyVersion("shop"):         []byte("3"),
			cacheKeyUserRoles("shop", "u1"): []byte("manager"),
			cacheKeyRole("shop", "manager"): []byte("1"),
			cacheKeyUserRoles("shop", "u2"): {},
		}}},
	}
	c, err := New(Options{store: st, Cache: obs})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer c.Close()

	rev, pf, err := c.runtime.fetchRevisionWithPrefetch(ctx, "shop", []Subject{
		Sub("DEPT", "d1"),
		User("u1"),
		Role("manager"),
		User("u1"),
		Role("manager"),
		User("u2"),
	})
	if err != nil || rev != 3 {
		t.Fatalf("fetchRevisionWithPrefetch = (rev=%d, err=%v), want rev=3", rev, err)
	}
	if len(obs.mgetCalls) != 1 {
		t.Fatalf("expected 1 MGet call, got %d", len(obs.mgetCalls))
	}
	gotKeys := obs.mgetCalls[0]
	if len(gotKeys) != 4 || gotKeys[0] != cacheKeyVersion("shop") {
		t.Fatalf("expected ver:shop pinned at index 0 with 4 unique keys, got %v", gotKeys)
	}
	if len(pf) != 3 {
		t.Fatalf("expected 3 prefetched entries, got %d", len(pf))
	}
}

func TestL2SkipsMSetNXForAlreadyLeasedKeys(t *testing.T) {
	ctx := context.Background()
	st := newStubStore()
	st.grants["ROLE:manager"] = []grantUID{{Subject: "ROLE:manager", PermUID: 0, Effect: Allow}}
	st.userRoles = map[string][]string{
		"u1": {"manager"},
		"u2": {"manager"},
	}

	otherToken := newLeaseToken()
	urU1 := cacheKeyUserRoles("shop", "u1")
	urU2 := cacheKeyUserRoles("shop", "u2")
	roleMgr := cacheKeyRole("shop", "manager")
	grU1 := cacheKeySubjectGrants("shop", User("u1"))
	grMgr := cacheKeySubjectGrants("shop", Role("manager"))

	obs := &leaseObserveCache{
		simpleMGetCache: &simpleMGetCache{syncTestCache: &syncTestCache{vals: map[string][]byte{
			cacheKeyVersion("shop"): []byte("1"),
			urU1:                    append([]byte(nil), otherToken...),
			roleMgr:                 append([]byte(nil), otherToken...),
			grU1:                    append([]byte(nil), otherToken...),
			grMgr:                   append([]byte(nil), otherToken...),
		}}},
	}
	c, err := New(Options{store: st, Cache: obs})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer c.Close()

	// 场景 1：所需 L2 键均处于他人持租态，直接回源 DB，0 次 MSetNX、0 次写回且不破坏他人租约令牌。
	ok, err := c.Runtime().CheckPermission(ctx, "shop", "order:view", User("u1"))
	if err != nil || !ok {
		t.Fatalf("CheckPermission(u1) = (%v, %v), want (true, nil)", ok, err)
	}
	if len(obs.msetNXCalls) != 0 || obs.casSetCalls != 0 || obs.setCalls != 0 || obs.msetCalls != 0 {
		t.Fatalf("expected zero cache write/MSetNX calls when all keys leased, got msetNX=%v casSet=%d set=%d mset=%d",
			obs.msetNXCalls, obs.casSetCalls, obs.setCalls, obs.msetCalls)
	}
	for _, k := range []string{urU1, roleMgr, grU1, grMgr} {
		if !bytes.Equal(obs.vals[k], otherToken) {
			t.Fatalf("lease token on %s was unexpectedly modified", k)
		}
	}

	// 场景 2：混合场景（u1 已持租 + u2 未命中），仅对 u2 的 ur: 与 gr: 发送 MSetNX 并回填，u1 仍跳过 MSetNX。
	ok, err = c.Runtime().CheckPermission(ctx, "shop", "order:view", User("u1"), User("u2"))
	if err != nil || !ok {
		t.Fatalf("CheckPermission(u1,u2) = (%v, %v), want (true, nil)", ok, err)
	}
	grU2 := cacheKeySubjectGrants("shop", User("u2"))
	if len(obs.msetNXCalls) != 2 || !slices.Equal(obs.msetNXCalls[0], []string{urU2}) || !slices.Equal(obs.msetNXCalls[1], []string{grU2}) {
		t.Fatalf("expected MSetNX only for [%s] and [%s], got %v", urU2, grU2, obs.msetNXCalls)
	}
	if !bytes.Equal(obs.vals[urU1], otherToken) || !bytes.Equal(obs.vals[grU1], otherToken) {
		t.Fatal("u1 lease tokens must remain untouched")
	}
	if string(obs.vals[urU2]) != "manager" {
		t.Fatalf("expected u2 cache populated with 'manager', got %q", obs.vals[urU2])
	}
}

func TestCascadeDeleteGlobalTableOrder(t *testing.T) {
	ctx := context.Background()
	globalOrder := map[string]int{
		"auth_menu_permission":      1,
		"auth_menu":                 2,
		"auth_permission_data_rule": 3,
		"auth_permission_resource":  4,
		"auth_grant":                5,
		"auth_grant_data_scope":     6,
		"auth_data_rule":            7,
		"auth_grant_field_rule":     8,
		"auth_permission":           9,
		"auth_user_role":            10,
		"auth_role":                 11,
		"auth_subject_type":         12,
		"auth_app":                  13,
	}

	extractDeletedTables := func(queries []string) []string {
		var tables []string
		const prefix = "DELETE FROM "
		for _, q := range queries {
			idx := strings.Index(q, prefix)
			if idx < 0 {
				continue
			}
			rest := q[idx+len(prefix):]
			end := strings.IndexAny(rest, " (")
			if end < 0 {
				end = len(rest)
			}
			tables = append(tables, rest[:end])
		}
		return tables
	}

	cases := []struct {
		name string
		run  func(*sqlTxStore) error
	}{
		{"DeleteAppCascade", func(tx *sqlTxStore) error { return tx.DeleteAppCascade(ctx, "shop") }},
		{"DeleteRoleCascade", func(tx *sqlTxStore) error { return tx.DeleteRoleCascade(ctx, "shop", "r1") }},
		{"DeletePermissionsCascade", func(tx *sqlTxStore) error { return tx.DeletePermissionsCascade(ctx, "shop", []string{"p1"}) }},
		{"DeleteMenusCascade", func(tx *sqlTxStore) error { return tx.DeleteMenusCascade(ctx, "shop", []string{"m1"}) }},
		{"DeleteDataRulesCascade", func(tx *sqlTxStore) error { return tx.DeleteDataRulesCascade(ctx, "shop", []string{"dr1"}) }},
		{"DeleteResourcesCascade", func(tx *sqlTxStore) error {
			return tx.DeleteResourcesCascade(ctx, "shop", []ResourceKey{{PermissionCode: "p1", ResourceType: Field, ResourceKey: "f1"}})
		}},
		{"PurgeSubject", func(tx *sqlTxStore) error { return tx.PurgeSubject(ctx, "shop", User("u1")) }},
	}

	for _, tc := range cases {
		r := &recordingSQLRunner{}
		tx := &sqlTxStore{sqlRepo: &sqlRepo{runner: r, dialect: MySQL, loc: time.UTC}}
		if err := tc.run(tx); err != nil {
			t.Fatalf("%s failed: %v", tc.name, err)
		}
		tables := extractDeletedTables(r.execQueries)
		if len(tables) < 2 {
			t.Fatalf("%s expected >=2 deleted tables, got %v", tc.name, tables)
		}
		prevRank := 0
		for _, tbl := range tables {
			rank, ok := globalOrder[tbl]
			if !ok {
				t.Fatalf("%s deleted unknown table %q", tc.name, tbl)
			}
			if rank <= prevRank {
				t.Fatalf("%s violated global table delete order: %v", tc.name, tables)
			}
			prevRank = rank
		}
	}
}

type chunkRecordCache struct {
	*syncTestCache
	delSizes []int
}

func (c *chunkRecordCache) Del(ctx context.Context, keys ...string) error {
	c.mu.Lock()
	c.delSizes = append(c.delSizes, len(keys))
	c.mu.Unlock()
	return c.syncTestCache.Del(ctx, keys...)
}

func TestInvalidateCacheMethodsChunkBatches(t *testing.T) {
	ctx := context.Background()
	st := newStubStore()
	rec := &chunkRecordCache{syncTestCache: &syncTestCache{vals: make(map[string][]byte)}}
	c, err := New(Options{store: st, Cache: rec})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer c.Close()

	const total = 1205
	users := make([]string, total)
	roles := make([]string, total)
	subs := make([]Subject, total)
	for i := range total {
		s := strconv.Itoa(i)
		users[i] = "u" + s
		roles[i] = "r" + s
		subs[i] = User("u" + s)
	}

	wantBatches := []int{cacheDelBatchSize, cacheDelBatchSize, total - 2*cacheDelBatchSize}

	rec.delSizes = nil
	if err := c.InvalidateUserRolesCache(ctx, "shop", users...); err != nil {
		t.Fatalf("InvalidateUserRolesCache failed: %v", err)
	}
	if !slices.Equal(rec.delSizes, wantBatches) {
		t.Fatalf("InvalidateUserRolesCache batch sizes = %v, want %v", rec.delSizes, wantBatches)
	}

	rec.delSizes = nil
	if err := c.InvalidateSubjectGrantsCache(ctx, "shop", subs...); err != nil {
		t.Fatalf("InvalidateSubjectGrantsCache failed: %v", err)
	}
	if !slices.Equal(rec.delSizes, wantBatches) {
		t.Fatalf("InvalidateSubjectGrantsCache batch sizes = %v, want %v", rec.delSizes, wantBatches)
	}

	rec.delSizes = nil
	if err := c.InvalidateRolesCache(ctx, "shop", roles...); err != nil {
		t.Fatalf("InvalidateRolesCache failed: %v", err)
	}
	if !slices.Equal(rec.delSizes, wantBatches) {
		t.Fatalf("InvalidateRolesCache batch sizes = %v, want %v", rec.delSizes, wantBatches)
	}
}

func TestCompiledMenuTreeLargeAndIsolation(t *testing.T) {
	eval := &evaluation{
		core: &coreRuntimeMeta{
			app: appRuntimeMeta{status: Enabled},
			perms: &permRuntimeMeta{
				byCode: map[string]permEntry{
					"p_vis": {uid: 0, status: Enabled},
				},
			},
		},
		super: true,
	}

	// 构造 > 64 个可达菜单节点以覆盖堆切片回退分支，并校验 Children 3-index 切片容量隔离与 Meta 克隆隔离。
	menus := make([]Menu, 0, 75)
	links := make([]MenuPermission, 0, 70)
	for r := range 5 {
		rootCode := "root_" + strconv.Itoa(r)
		menus = append(menus, Menu{
			MenuCode:  rootCode,
			MenuName:  rootCode,
			SortOrder: 10 - r,
			Status:    Enabled,
			Meta:      MenuMetaJSON(`{"icon":"dir"}`),
		})
		for c := range 14 {
			childCode := rootCode + "_c_" + strconv.Itoa(c)
			menus = append(menus, Menu{
				MenuCode:   childCode,
				ParentCode: rootCode,
				MenuName:   childCode,
				SortOrder:  20 - c,
				Status:     Enabled,
			})
			links = append(links, MenuPermission{MenuCode: childCode, PermissionCode: "p_vis"})
		}
	}

	meta := compileMenuRuntimeMeta(menus, links)
	if len(meta.nodes) != 75 {
		t.Fatalf("expected 75 compiled nodes, got %d", len(meta.nodes))
	}

	roots1 := buildMenuTree(eval, meta)
	if len(roots1) != 5 || roots1[0].MenuCode != "root_4" || len(roots1[0].Children) != 14 {
		t.Fatalf("unexpected compiled tree structure: len(roots)=%d first=%+v", len(roots1), roots1[0])
	}
	secondRootFirstChild := roots1[1].Children[0].MenuCode
	// 向第一个根节点的 Children 追加元素，因三下标 cap 锁定，绝不能覆盖相邻节点在 ptrSlab 中的子切片。
	_ = append(roots1[0].Children, &MenuNode{MenuCode: "injected"})
	if roots1[1].Children[0].MenuCode != secondRootFirstChild {
		t.Fatalf("sibling Children slice corrupted by append: got %q, want %q", roots1[1].Children[0].MenuCode, secondRootFirstChild)
	}
	// 原地篡改返回节点的 Meta 字节，不得污染 L1 缓存中的预编译元数据。
	roots1[0].Meta[0] = 'X'
	roots2 := buildMenuTree(eval, meta)
	if string(roots2[0].Meta) != `{"icon":"dir"}` {
		t.Fatalf("L1 compiled MenuMetaJSON was mutated: got %q", roots2[0].Meta)
	}
}
