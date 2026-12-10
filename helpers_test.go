package perm

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestValidateHelpers(t *testing.T) {
	codeCases := []struct {
		name string
		val  string
		want bool
	}{
		{"single char", "a", true},
		{"typical code", "orders:view_1-2.3", true},
		{"internal space", "order view", true},
		{"max 64", strings.Repeat("a", 64), true},
		{"tilde", "a~b", true},
		{"utf8 63 bytes", strings.Repeat("权", 21), true},
		{"empty", "", false},
		{"65 bytes", strings.Repeat("a", 65), false},
		{"utf8 66 bytes", strings.Repeat("权", 22), false},
		{"leading space", " abc", false},
		{"trailing space", "abc ", false},
		{"only spaces", "   ", false},
		{"nul", "a\x00b", false},
		{"0x1f", "a\x1fb", false},
		{"0x7f", "a\x7fb", false},
		{"newline", "a\nb", false},
		{"tab", "a\tb", false},
		{"invalid utf8", "a\xffb", false},
	}
	for _, tc := range codeCases {
		if got := validateCode(tc.val); got != tc.want {
			t.Fatalf("validateCode(%s): got %v, want %v", tc.name, got, tc.want)
		}
	}
	for _, valid := range []string{"admin", "ops:read_1-2.3", "店长"} {
		if !validateRoleCode(valid) {
			t.Fatalf("expected valid role code %q", valid)
		}
	}
	for _, invalid := range []string{"", "a,b", ",a", "a,", " a", "a\nb", strings.Repeat("r", 65)} {
		if validateRoleCode(invalid) {
			t.Fatalf("expected invalid role code %q", invalid)
		}
	}

	userCases := []struct {
		val  string
		want bool
	}{
		{"10001", true},
		{"alice@example.com", true},
		{"user 1", true},
		{strings.Repeat("u", 128), true},
		{"", false},
		{strings.Repeat("u", 129), false},
		{" u1", false},
		{"u1 ", false},
		{"u\x001", false},
		{"u\x1f1", false},
		{"u\x7f1", false},
		{"u\r1", false},
		{"u\xfe1", false},
	}
	for _, tc := range userCases {
		if got := validateUserID(tc.val); got != tc.want {
			t.Fatalf("validateUserID(%q): got %v, want %v", tc.val, got, tc.want)
		}
	}

	if !validateName("管理员", 128) || validateName("", 128) || validateName("   ", 128) || validateName("a\nb", 128) || validateName(strings.Repeat("a", 129), 128) {
		t.Fatal("unexpected validateName behavior")
	}

	s := "  \u3000管理员\t "
	if !normalizeName(&s, 128) || s != "管理员" {
		t.Fatalf("normalizeName failed: %q", s)
	}
	for _, bad := range []string{"", "   ", "\u3000\t", "a\nb", "a\x00b", "a\xffb", strings.Repeat("a", 129)} {
		v := bad
		if normalizeName(&v, 128) || v != bad {
			t.Fatalf("expected normalizeName fail and preserve %q", bad)
		}
	}

	if !validateText("", 512) || !validateText("line1\nline2\tindented\r\n", 512) {
		t.Fatal("expected valid multiline text")
	}
	for _, bad := range []string{"bad\x00nul", "bad\x1fctl", "bad\x7fdel", "bad\xffutf8", strings.Repeat("a", 513)} {
		if validateText(bad, 512) {
			t.Fatalf("expected invalid text %q", bad)
		}
	}

	st := Status("")
	if err := defaultStatus(&st); err != nil || st != Enabled {
		t.Fatalf("defaultStatus failed: %q %v", st, err)
	}
	st = Status("ENABLED")
	if err := defaultStatus(&st); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid, got %v", err)
	}
	if err := optionalStatus(""); err != nil {
		t.Fatal(err)
	}
	if err := optionalStatus(Status("archived")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid, got %v", err)
	}

	sorted := sortedMapKeys(map[string]int{"z": 1, "a": 2, "m": 3, "b": 4})
	if !slices.Equal(sorted, []string{"a", "b", "m", "z"}) {
		t.Fatalf("unexpected sorted keys: %v", sorted)
	}
}

func TestCacheKeyFormattingAndWrapErr(t *testing.T) {
	if got := cacheKeyVersion("shop"); got != "ver:shop" {
		t.Fatalf("got %q", got)
	}
	if got := cacheKeyUserRoles("shop", "u:1"); got != "ur:shop:u:1" {
		t.Fatalf("unexpected user role key: %q", got)
	}
	if got := cacheKeySubjectGrants("shop", Sub("DEPT", "1:2")); got != "gr:shop:DEPT:1:2" {
		t.Fatalf("unexpected subject grant key: %q", got)
	}
	for _, valid := range []string{"shop", "mall-v2_prod.cn", "App123"} {
		if !validateAppCode(valid) {
			t.Fatalf("expected valid appCode %q", valid)
		}
	}
	for _, invalid := range []string{"", "a:b", ":shop", "shop:", "a b", "a\tb", "a\u3000b", strings.Repeat("a", 65)} {
		if validateAppCode(invalid) {
			t.Fatalf("expected invalid appCode %q", invalid)
		}
	}

	bg := context.Background()
	if wrapCacheErr(bg, nil) != nil {
		t.Fatal("expected nil")
	}
	baseErr := errors.New("connection reset")
	wrapped := wrapCacheErr(bg, baseErr)
	if !errors.Is(wrapped, ErrCacheUnavailable) || !errors.Is(wrapped, baseErr) {
		t.Fatalf("unexpected wrapCacheErr: %v", wrapped)
	}

	canceledCtx, cancel := context.WithCancel(bg)
	cancel()
	got := wrapCacheErr(canceledCtx, context.Canceled)
	if !errors.Is(got, context.Canceled) || errors.Is(got, ErrCacheUnavailable) {
		t.Fatalf("expected raw context.Canceled, got %v", got)
	}
	gotNonCtx := wrapCacheErr(canceledCtx, baseErr)
	if !errors.Is(gotNonCtx, ErrCacheUnavailable) || !errors.Is(gotNonCtx, baseErr) {
		t.Fatalf("expected ErrCacheUnavailable for non-context error, got %v", gotNonCtx)
	}
}

func TestMenuTreeHelpers(t *testing.T) {
	if cloneMenuMeta(nil) != nil || cloneMenuMeta(MenuMetaJSON{}) != nil {
		t.Fatal("expected nil clone")
	}
	orig := MenuMetaJSON(`{"path":"/orders","hidden":true}`)
	cloned := cloneMenuMeta(orig)
	cloned[0] = 'X'
	if string(orig) != `{"path":"/orders","hidden":true}` {
		t.Fatal("clone mutated orig")
	}

	menus := map[string]Menu{
		"sys":       {MenuCode: "sys", MenuName: "系统管理", SortOrder: 20, Meta: MenuMetaJSON(`{"group":"sys"}`), Status: Enabled},
		"dash":      {MenuCode: "dash", MenuName: "概览", SortOrder: 10, Status: Enabled},
		"sys:users": {MenuCode: "sys:users", ParentCode: "sys", SortOrder: 2, Status: Enabled},
		"sys:roles": {MenuCode: "sys:roles", ParentCode: "sys", SortOrder: 2, Status: Enabled},
		"sys:audit": {MenuCode: "sys:audit", ParentCode: "sys", SortOrder: 1, Status: Enabled},
		"dis_root":  {MenuCode: "dis_root", Status: Disabled},
		"dis_leaf":  {MenuCode: "dis_leaf", ParentCode: "dis_root", Status: Enabled},
		"self_loop": {MenuCode: "self_loop", ParentCode: "self_loop", Status: Enabled},
		"cyc_a":     {MenuCode: "cyc_a", ParentCode: "cyc_b", Status: Enabled},
		"cyc_b":     {MenuCode: "cyc_b", ParentCode: "cyc_a", Status: Enabled},
		"orphan":    {MenuCode: "orphan", ParentCode: "missing", Status: Enabled},
	}
	selected := map[string]bool{
		"sys": true, "dash": true, "sys:users": true, "sys:roles": true, "sys:audit": true,
		"dis_root": true, "dis_leaf": true, "self_loop": true, "cyc_a": true, "cyc_b": true, "orphan": true,
	}
	roots := buildMenuTreeNodes(menus, selected)
	if len(roots) != 2 || roots[0].MenuCode != "dash" || roots[1].MenuCode != "sys" {
		t.Fatalf("unexpected roots: %+v", roots)
	}
	if len(roots[1].Children) != 3 || roots[1].Children[0].MenuCode != "sys:audit" || roots[1].Children[1].MenuCode != "sys:roles" || roots[1].Children[2].MenuCode != "sys:users" {
		t.Fatalf("unexpected sys children: %+v", roots[1].Children)
	}
	roots[1].Meta[0] = 'Z'
	if string(menus["sys"].Meta) != `{"group":"sys"}` {
		t.Fatal("returned meta mutated source")
	}
}

func apiResForRouteTest(permCode, key string, status Status) Resource {
	if status == "" {
		status = Enabled
	}
	return Resource{
		PermissionCode: permCode,
		ResourceType:   API,
		ResourceKey:    key,
		Status:         status,
	}
}

func TestRouteMatcherBraceAndColon(t *testing.T) {
	m, err := buildRouteMatcher([]Resource{
		apiResForRouteTest("wild", "GET /orders/{path...}", Enabled),
		apiResForRouteTest("orders_slash", "GET /orders/", Enabled),
		apiResForRouteTest("detail", "GET /orders/{id}", Enabled),
		apiResForRouteTest("user_slash", "GET /users/{id}/", Enabled),
		apiResForRouteTest("static_b", "GET /orders/export", Enabled),
		apiResForRouteTest("static_a", "GET /orders/export", Enabled),
		apiResForRouteTest("static_a", "GET /orders/export", Enabled),
		apiResForRouteTest("disabled_leaf", "GET /orders/secret", Disabled),
		apiResForRouteTest("root_exact", "GET /", Enabled),
		apiResForRouteTest("slash_exact", "GET /reports/", Enabled),
		apiResForRouteTest("any_method", "/health", Enabled),
		apiResForRouteTest("any_brace", "/items/{id}", Enabled),
		apiResForRouteTest("custom_action", "POST /v1/orders:batchGet", Enabled),
		{PermissionCode: "btn", ResourceType: Button, ResourceKey: "ignore", Status: Enabled},
	})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		method, path string
		want         []string
		wantMatched  bool
	}{
		{"GET", "/orders/export", []string{"static_a", "static_b"}, true},
		{"HEAD", "/orders/export", []string{"static_a", "static_b"}, true},
		{"GET", "/orders/123", []string{"detail"}, true},
		{"GET", "/orders/a%2Fb", []string{"detail"}, true},
		{"GET", "/orders/a%20b", []string{"detail"}, true},
		{"GET", "/orders/a/b", []string{"wild"}, true},
		{"GET", "/orders/", []string{"orders_slash"}, true},
		{"GET", "/orders", nil, false},
		{"GET", "/orders/secret", nil, true},
		{"GET", "/users/7/", []string{"user_slash"}, true},
		{"GET", "/users/7", nil, false},
		{"GET", "/users/7/extra", nil, false},
		{"GET", "/", []string{"root_exact"}, true},
		{"GET", "/admin", nil, false},
		{"GET", "/reports/", []string{"slash_exact"}, true},
		{"GET", "/reports/1", nil, false},
		{"GET", "/reports", nil, false},
		{"POST", "/health", []string{"any_method"}, true},
		{"DELETE", "/items/99", []string{"any_brace"}, true},
		{"POST", "/v1/orders:batchGet", []string{"custom_action"}, true},
		{"POST", "/orders/123", nil, false},
		{"GET", "/orders//123", nil, false},
		{"GET", "//orders/export", nil, false},
		{"GET", "/orders/../orders/export", nil, false},
	}
	for _, tc := range cases {
		got, matched, err := m.Match(tc.method, tc.path)
		if err != nil || matched != tc.wantMatched || !slices.Equal(got, tc.want) {
			t.Fatalf("Brace Match(%s, %s): got=%v matched=%v err=%v, want=(%v, %v)", tc.method, tc.path, got, matched, err, tc.want, tc.wantMatched)
		}
	}

	cm, err := buildRouteMatcher([]Resource{
		apiResForRouteTest("wild", "GET /orders/*path", Enabled),
		apiResForRouteTest("detail", "GET /orders/:id", Enabled),
		apiResForRouteTest("static", "GET /orders/export", Enabled),
		apiResForRouteTest("disabled_static", "GET /orders/secret", Disabled),
		apiResForRouteTest("root_exact", "/", Enabled),
		apiResForRouteTest("slash_exact", "GET /reports/", Enabled),
		apiResForRouteTest("param_slash", "GET /users/:id/", Enabled),
		apiResForRouteTest("any_colon", "/items/:id", Enabled),
		apiResForRouteTest("custom_action", "POST /v1/orders:batchGet", Enabled),
	})
	if err != nil {
		t.Fatal(err)
	}
	colonCases := []struct {
		method, path string
		want         []string
		wantMatched  bool
	}{
		{"GET", "/orders/export", []string{"static"}, true},
		{"GET", "/orders/42", []string{"detail"}, true},
		{"GET", "/orders/a%2Fb", []string{"detail"}, true},
		{"GET", "/orders/secret", nil, true},
		{"GET", "/orders/a/b/c", []string{"wild"}, true},
		{"GET", "/orders/", []string{"wild"}, true},
		{"GET", "/", []string{"root_exact"}, true},
		{"POST", "/", []string{"root_exact"}, true},
		{"GET", "/admin", nil, false},
		{"GET", "/reports/", []string{"slash_exact"}, true},
		{"GET", "/reports/1", nil, false},
		{"GET", "/users/7/", []string{"param_slash"}, true},
		{"GET", "/users/7", nil, false},
		{"PATCH", "/items/88", []string{"any_colon"}, true},
		{"POST", "/v1/orders:batchGet", []string{"custom_action"}, true},
	}
	for _, tc := range colonCases {
		got, matched, err := cm.Match(tc.method, tc.path)
		if err != nil || matched != tc.wantMatched || !slices.Equal(got, tc.want) {
			t.Fatalf("Colon Match(%s, %s): got=%v matched=%v err=%v, want=(%v, %v)", tc.method, tc.path, got, matched, err, tc.want, tc.wantMatched)
		}
	}

	invalidSingle := []string{
		"",
		"GET /{$}",
		"GET /orders/{$}",
		"GET /orders/{id}/{$}",
		"/{$}",
		"GET /orders/{id",
		"GET /orders/id}",
		"GET /orders/{}",
		"GET /orders/{123}",
		"GET /orders/{...}",
		"GET /orders/{path...}/",
		"GET /orders/{path...}/more",
		"GET /orders/{id}/{id}",
		"GET /orders/a{id}",
		"GET /orders/{id}:cancel",
		"GET /orders/:",
		"GET /orders/:123",
		"GET /orders/:id/:id",
		"GET /files/*",
		"GET /files/*path/",
		"GET /files/*path/more",
		"GET /orders/file*",
		"GET /orders/a*.json",
		"GET /users/:uid/orders/{oid}",
		"GET /users/{uid}/orders/:oid",
		"GET /files/{id}/*path",
		"GET /orders/:{id}",
	}
	for _, key := range invalidSingle {
		if _, err := buildRouteMatcher([]Resource{apiResForRouteTest("p", key, Enabled)}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("expected ErrInvalid for %q, got %v", key, err)
		}
	}

	mixedSets := [][]Resource{
		{
			apiResForRouteTest("p1", "GET /orders/:id", Enabled),
			apiResForRouteTest("p2", "GET /users/{id}", Enabled),
		},
		{
			apiResForRouteTest("p1", "GET /orders/:id", Enabled),
			apiResForRouteTest("p2", "GET /orders/{id}", Enabled),
		},
		{
			apiResForRouteTest("p1", "GET /files/*path", Enabled),
			apiResForRouteTest("p2", "GET /users/{id}", Enabled),
		},
		{
			apiResForRouteTest("p1", "GET /orders/:id", Disabled),
			apiResForRouteTest("p2", "GET /users/{id}", Enabled),
		},
	}
	for i, set := range mixedSets {
		if _, err := buildRouteMatcher(set); !errors.Is(err, ErrInvalid) {
			t.Fatalf("mixed set %d: expected ErrInvalid, got %v", i, err)
		}
	}

	if _, _, err := m.Match("", "/orders/1"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for empty method, got %v", err)
	}
	if _, _, err := m.Match("GET", "/orders/1?a=1"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for query string, got %v", err)
	}
}

type stubSQLStateErr struct {
	state string
	msg   string
}

func (e stubSQLStateErr) Error() string    { return e.msg }
func (e stubSQLStateErr) SQLState() string { return e.state }

type stubMySQLErr struct {
	Number  uint16
	Message string
}

func (e *stubMySQLErr) Error() string { return e.Message }

type stubSQLiteErr struct {
	Code         int
	ExtendedCode int
}

func (e stubSQLiteErr) Error() string { return "constraint failed" }

func TestStoreErrTranslationAndIdempotency(t *testing.T) {
	if translateReadErr(sql.ErrNoRows) != ErrNotFound {
		t.Fatal("expected sql.ErrNoRows -> ErrNotFound")
	}
	if translateWriteErr(nil) != nil {
		t.Fatal("expected nil")
	}

	already := fmt.Errorf("create: %w", ErrAlreadyExists)
	if translateWriteErr(already) != already {
		t.Fatal("expected translateWriteErr to be idempotent for ErrAlreadyExists")
	}

	pgWrapped := fmt.Errorf("otelsql: %w", stubSQLStateErr{state: "23505", msg: "conflict"})
	if got := translateWriteErr(pgWrapped); !errors.Is(got, ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists for pg 23505, got %v", got)
	}
	pgJoined := errors.Join(errors.New("other"), stubSQLStateErr{state: "23505", msg: "conflict"})
	if got := translateWriteErr(pgJoined); !errors.Is(got, ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists for joined pg 23505, got %v", got)
	}
	fkErr := stubSQLStateErr{state: "23503", msg: "foreign key violation"}
	if got := translateWriteErr(fkErr); errors.Is(got, ErrAlreadyExists) || got != fkErr {
		t.Fatalf("expected untouched fkErr, got %v", got)
	}

	myErr := fmt.Errorf("wrap: %w", &stubMySQLErr{Number: 1062, Message: "dup"})
	if got := translateWriteErr(myErr); !errors.Is(got, ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists for mysql 1062, got %v", got)
	}
	sqErr := fmt.Errorf("wrap: %w", stubSQLiteErr{Code: 19, ExtendedCode: 2067})
	if got := translateWriteErr(sqErr); !errors.Is(got, ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists for sqlite 2067, got %v", got)
	}

	for _, msg := range []string{
		"Error 1062 (23000): Duplicate entry 'shop' for key 'PRIMARY'",
		`ERROR: duplicate key value violates unique constraint "uk_app_code" (SQLSTATE 23505)`,
		"UNIQUE constraint failed: auth_app.app_code",
		"PRIMARY KEY constraint failed: auth_app.app_code",
	} {
		raw := errors.New(msg)
		got := translateWriteErr(raw)
		if !errors.Is(got, ErrAlreadyExists) || !errors.Is(got, raw) {
			t.Fatalf("expected ErrAlreadyExists wrapping %q, got %v", msg, got)
		}
	}

	for _, msg := range []string{
		"FOREIGN KEY constraint failed",
		"Cannot add or update a child row: a foreign key constraint fails",
		"dial tcp 127.0.0.1:3306: connect: connection refused",
	} {
		raw := errors.New(msg)
		if got := translateWriteErr(raw); errors.Is(got, ErrAlreadyExists) || got != raw {
			t.Fatalf("expected untouched error for %q, got %v", msg, got)
		}
	}
}

func TestDialectRebindAndSQLTime(t *testing.T) {
	q := "SELECT * FROM t WHERE a = ? AND b = '?' AND c = 'it''s ?' AND d = ?"
	if got := Postgres.rebind(q); got != "SELECT * FROM t WHERE a = $1 AND b = '?' AND c = 'it''s ?' AND d = $2" {
		t.Fatalf("unexpected postgres rebind: %s", got)
	}
	if got := MySQL.rebind(q); got != q {
		t.Fatalf("mysql rebind should be noop: %s", got)
	}

	var tm sqlTime
	for _, sample := range []any{
		time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
		"2026-12-01T10:00:00Z",
		"2026-12-01 10:00:00.123456",
		[]byte("2026-12-01 10:00:00"),
		nil,
	} {
		if err := tm.Scan(sample); err != nil {
			t.Fatalf("sqlTime.Scan(%v) failed: %v", sample, err)
		}
	}
}

func TestRouteErrorSanitized(t *testing.T) {
	_, err := buildRouteEntries([]routeEntry{
		{PermissionCode: "p1", Key: "GET /orders/{id}", Status: Enabled},
		{PermissionCode: "p2", Key: "GET /orders/{name}", Status: Enabled},
	})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid on route conflict, got %v", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "conflicts with pattern") {
		t.Fatalf("expected conflict message, got %q", msg)
	}
	if strings.Contains(msg, "registered at") || strings.Contains(msg, ".go:") {
		t.Fatalf("expected sanitized error without source path, got %q", msg)
	}

	_, err = buildRouteEntries([]routeEntry{
		{PermissionCode: "p1", Key: "GET /orders/:id/tail", Status: Enabled},
		{PermissionCode: "p2", Key: "GET /orders/:name/tail", Status: Enabled},
	})
	if !errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), "registered at") || strings.Contains(err.Error(), ".go:") {
		t.Fatalf("expected sanitized ErrInvalid, got %v", err)
	}

	cleaned := stripRegisteredLocations("pattern `/a` (registered at /tmp/route.go:123) conflicts with pattern `/b` (registered at /tmp/route.go:124)")
	if cleaned != "pattern `/a` conflicts with pattern `/b`" {
		t.Fatalf("unexpected cleaned message: %q", cleaned)
	}
}

func TestSQLBuilderHelpers(t *testing.T) {
	gotInsert := buildInsertSQL("auth_user_role", []string{"app_code", "user_id", "role_code"}, 2)
	wantInsert := "INSERT INTO auth_user_role (app_code, user_id, role_code) VALUES (?, ?, ?), (?, ?, ?)"
	if gotInsert != wantInsert {
		t.Fatalf("buildInsertSQL: got %q, want %q", gotInsert, wantInsert)
	}

	emptyWB := newWhereBuilder(0)
	if emptyWB.clause() != "" || len(emptyWB.args) != 0 {
		t.Fatalf("expected empty whereBuilder, got clause=%q args=%v", emptyWB.clause(), emptyWB.args)
	}

	wb := newWhereBuilder(6)
	wb.eq("app_code", "shop").
		and("(role_code LIKE ? OR role_name LIKE ?)", "%mgr%", "%mgr%").
		inStrings("status", []string{"enabled", "disabled"})
	wantWhere := " WHERE app_code = ? AND (role_code LIKE ? OR role_name LIKE ?) AND status IN (?, ?)"
	if wb.clause() != wantWhere {
		t.Fatalf("whereBuilder.clause: got %q, want %q", wb.clause(), wantWhere)
	}
	if len(wb.args) != 5 || wb.args[0] != "shop" || wb.args[1] != "%mgr%" || wb.args[3] != "enabled" || wb.args[4] != "disabled" {
		t.Fatalf("unexpected wb.args: %v", wb.args)
	}
	pagedArgs := wb.argsWith(20, 40)
	if len(pagedArgs) != 7 || pagedArgs[5] != 20 || pagedArgs[6] != 40 || len(wb.args) != 5 {
		t.Fatalf("unexpected argsWith result: paged=%v orig=%v", pagedArgs, wb.args)
	}

	gotTuple1 := buildTupleOrClause([]string{"permission_code", "field_code"}, 1)
	if gotTuple1 != "((permission_code = ? AND field_code = ?))" {
		t.Fatalf("unexpected single tuple OR clause: %q", gotTuple1)
	}
	gotTuple2 := buildTupleOrClause([]string{"permission_code", "resource_type", "resource_key"}, 2)
	wantTuple2 := "((permission_code = ? AND resource_type = ? AND resource_key = ?) OR (permission_code = ? AND resource_type = ? AND resource_key = ?))"
	if gotTuple2 != wantTuple2 {
		t.Fatalf("unexpected multi tuple OR clause: %q", gotTuple2)
	}

	cb := newCaseUpdateBuilder("auth_permission", "permission_code", []string{"permission_name", "sort_order", "status"}, 2)
	cb.addKey("p1")
	cb.whenVal(0, "p1", "订单查看")
	cb.whenExpr(1, "p1", Postgres.castIntExpr(), 10)
	cb.whenExpr(2, "p1", "status")

	cb.addKey("p2")
	cb.whenVal(0, "p2", "订单导出")
	cb.whenExpr(1, "p2", Postgres.castIntExpr(), 20)
	cb.whenVal(2, "p2", Disabled)

	uwb := newWhereBuilder(3)
	uwb.eq("app_code", "shop")
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	gotUpdate, gotArgs := cb.build("updated_at = ?", []any{now}, uwb)
	wantUpdate := "UPDATE auth_permission SET " +
		"permission_name = CASE permission_code WHEN ? THEN ? WHEN ? THEN ? END, " +
		"sort_order = CASE permission_code WHEN ? THEN CAST(? AS INTEGER) WHEN ? THEN CAST(? AS INTEGER) END, " +
		"status = CASE permission_code WHEN ? THEN status WHEN ? THEN ? END, " +
		"updated_at = ? WHERE app_code = ? AND permission_code IN (?, ?)"
	if gotUpdate != wantUpdate {
		t.Fatalf("caseUpdateBuilder SQL:\n got: %s\nwant: %s", gotUpdate, wantUpdate)
	}
	wantArgs := []any{
		"p1", "订单查看", "p2", "订单导出",
		"p1", 10, "p2", 20,
		"p1", "p2", Disabled,
		now, "shop", "p1", "p2",
	}
	if len(gotArgs) != len(wantArgs) {
		t.Fatalf("caseUpdateBuilder args len: got %d (%v), want %d (%v)", len(gotArgs), gotArgs, len(wantArgs), wantArgs)
	}
	for i := range wantArgs {
		if gotArgs[i] != wantArgs[i] {
			t.Fatalf("caseUpdateBuilder arg[%d]: got %v, want %v", i, gotArgs[i], wantArgs[i])
		}
	}

	upsertCols := []string{"app_code", "subject", "permission_code", "effect", "updated_at"}
	conflictCols := []string{"app_code", "subject", "permission_code"}
	updateCols := []string{"effect", "updated_at"}
	valuesPart := "INSERT INTO auth_grant (app_code, subject, permission_code, effect, updated_at) VALUES (?, ?, ?, ?, ?), (?, ?, ?, ?, ?)"
	wantMySQLUpsert := valuesPart + " ON DUPLICATE KEY UPDATE effect = VALUES(effect), updated_at = VALUES(updated_at)"
	if got := MySQL.buildUpsertSQL("auth_grant", upsertCols, conflictCols, updateCols, 2); got != wantMySQLUpsert {
		t.Fatalf("MySQL buildUpsertSQL:\n got: %s\nwant: %s", got, wantMySQLUpsert)
	}
	wantConflictUpsert := valuesPart + " ON CONFLICT (app_code, subject, permission_code) DO UPDATE SET effect = EXCLUDED.effect, updated_at = EXCLUDED.updated_at"
	for _, d := range []Dialect{Postgres, SQLite} {
		if got := d.buildUpsertSQL("auth_grant", upsertCols, conflictCols, updateCols, 2); got != wantConflictUpsert {
			t.Fatalf("%s buildUpsertSQL:\n got: %s\nwant: %s", d, got, wantConflictUpsert)
		}
	}
	if got, want := MySQL.buildInsertIgnoreSQL("auth_user_role", []string{"app_code", "user_id", "role_code"}, conflictCols, 1),
		"INSERT IGNORE INTO auth_user_role (app_code, user_id, role_code) VALUES (?, ?, ?)"; got != want {
		t.Fatalf("MySQL buildInsertIgnoreSQL: got %q, want %q", got, want)
	}
}
