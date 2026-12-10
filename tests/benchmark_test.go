package perm_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/welllog/perm"
)

func BenchmarkCachedAuthorization(b *testing.B) {
	f := newFixture(b, newCache())
	ps := make([]perm.CreatePermissionInput, 1000)
	for i := range ps {
		code := fmt.Sprint("p", i)
		ps[i] = perm.CreatePermissionInput{PermissionCode: code, PermissionName: code}
	}
	if err := f.a.CreatePermissions(ctx, "shop", ps); err != nil {
		b.Fatal(err)
	}
	f.role(b, "r")
	f.grant(b, perm.Role("r"), "p999", perm.Allow)
	if err := f.a.SetUserRoles(ctx, "shop", "5", []string{"r"}); err != nil {
		b.Fatal(err)
	}
	f.resource(b, "p999", perm.API, "GET /orders/{id}", "")
	if _, err := f.r.CheckPermission(ctx, "shop", "p999", perm.User("5")); err != nil {
		b.Fatal(err)
	}

	b.Run("permission", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			ok, err := f.r.CheckPermission(ctx, "shop", "p999", perm.User("5"))
			if err != nil || !ok {
				b.Fatal(ok, err)
			}
		}
	})
	b.Run("API", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			ok, err := f.r.CheckAPI(ctx, "shop", "GET", "/orders/5", perm.User("5"))
			if err != nil || !ok {
				b.Fatal(ok, err)
			}
		}
	})
}

func BenchmarkImportYAML(b *testing.B) {
	f := newFixture(b, nil)
	doc := buildLargeYAML("bench_app", "压测应用", 200, false, false)
	if err := f.a.ImportYAML(ctx, strings.NewReader(doc), perm.ImportOptions{}); err != nil {
		b.Fatal(err)
	}

	b.Run("idempotent_noop_200perms_600res", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if err := f.a.ImportYAML(ctx, strings.NewReader(doc), perm.ImportOptions{}); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("cold_import_200perms_600res", func(b *testing.B) {
		b.ReportAllocs()
		var idx int
		for b.Loop() {
			idx++
			coldDoc := buildLargeYAML(fmt.Sprintf("cold_%d", idx), "冷启动应用", 200, false, false)
			if err := f.a.ImportYAML(ctx, strings.NewReader(coldDoc), perm.ImportOptions{}); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkSingleDataScopeCheck_5000Scopes(b *testing.B) {
	f := newFixture(b, newCache())
	f.permission(b, "orders:view", "")
	f.rule(b, "stores", perm.In)
	if err := f.a.SetPermissionDataRules(ctx, "shop", "orders:view", []string{"stores"}); err != nil {
		b.Fatal(err)
	}
	f.role(b, "regional_mgr")
	f.grant(b, perm.Role("regional_mgr"), "orders:view", perm.Allow)
	if err := f.a.SetUserRoles(ctx, "shop", "u1", []string{"regional_mgr"}); err != nil {
		b.Fatal(err)
	}
	ids := make([]string, 5000)
	for i := range ids {
		ids[i] = fmt.Sprintf("store-%05d", i)
	}
	if err := f.a.SetDataScopes(ctx, "shop", perm.Role("regional_mgr"), "stores", perm.DataScopeIDs(ids...)); err != nil {
		b.Fatal(err)
	}

	sess := f.r.NewSession("shop", perm.User("u1"))
	if ok, err := sess.Permission("orders:view").CheckData(ctx, "stores", "store-04999"); err != nil || !ok {
		b.Fatal(ok, err)
	}
	f.resource(b, "orders:view", perm.API, "GET /orders", "")
	f.resource(b, "orders:view", perm.Field, "phone", "")
	_ = f.a.SetFieldGrants(ctx, "shop", perm.Role("regional_mgr"), "orders:view", perm.FieldAccess{"phone": perm.Read})

	b.Run("SessionPermissionCheckData", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			s := f.r.NewSession("shop", perm.User("u1"))
			ok, err := s.Permission("orders:view").CheckData(ctx, "stores", "store-04999")
			if err != nil || !ok {
				b.Fatal(ok, err)
			}
		}
	})

	b.Run("SessionPermissionCheckSingleInData", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			s := f.r.NewSession("shop", perm.User("u1"))
			ok, err := s.Permission("orders:view").CheckSingleInData(ctx, "store-04999")
			if err != nil || !ok {
				b.Fatal(ok, err)
			}
		}
	})

	b.Run("SessionMultiStepReuse", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			s := f.r.NewSession("shop", perm.User("u1"))
			dec, err := s.AuthorizeAPI(ctx, "GET", "/orders")
			if err != nil || !dec.Allowed() {
				b.Fatal(dec, err)
			}
			if _, err := dec.DataScopes(ctx); err != nil {
				b.Fatal(err)
			}
			if _, err := dec.FieldAccess(ctx); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkGetMenuTree(b *testing.B) {
	f := newFixture(b, newCache())
	f.role(b, "staff")
	for d := range 10 {
		dirCode := fmt.Sprintf("dir_%02d", d)
		if err := f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
			MenuCode:  dirCode,
			MenuName:  dirCode,
			SortOrder: 10 - d,
		}); err != nil {
			b.Fatal(err)
		}
		for c := range 4 {
			leafCode := fmt.Sprintf("dir_%02d_leaf_%02d", d, c)
			permCode := fmt.Sprintf("perm_%02d_%02d", d, c)
			f.permission(b, permCode, "")
			if err := f.a.CreateMenu(ctx, "shop", perm.CreateMenuInput{
				MenuCode:   leafCode,
				ParentCode: dirCode,
				MenuName:   leafCode,
				SortOrder:  4 - c,
			}); err != nil {
				b.Fatal(err)
			}
			if err := f.a.SetMenuPermissions(ctx, "shop", leafCode, []string{permCode}); err != nil {
				b.Fatal(err)
			}
			if c%2 == 0 {
				f.grant(b, perm.Role("staff"), permCode, perm.Allow)
			}
		}
	}
	if err := f.a.SetUserRoles(ctx, "shop", "u1", []string{"staff"}); err != nil {
		b.Fatal(err)
	}
	if _, err := f.r.GetMenuTree(ctx, "shop", perm.User("u1")); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	for b.Loop() {
		tree, err := f.r.GetMenuTree(ctx, "shop", perm.User("u1"))
		if err != nil || len(tree) != 10 {
			b.Fatal(len(tree), err)
		}
	}
}
