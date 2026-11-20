package perm_test

import (
	"fmt"
	"github.com/welllog/perm"
	"testing"
)

func BenchmarkCachedAuthorization(b *testing.B) {
	f := newFixture(b, newCache(), perm.Brace, perm.DualTrack)
	ps := make([]perm.Permission, 1000)
	for i := range ps {
		code := fmt.Sprint("p", i)
		ps[i] = perm.Permission{PermissionCode: code, PermissionName: code}
	}
	if e := f.a.CreatePermissions(ctx, "shop", ps); e != nil {
		b.Fatal(e)
	}
	f.role(b, "r")
	f.grant(b, perm.Role("r"), "p999", perm.Allow)
	if e := f.a.SetUserRoles(ctx, "shop", "5", []string{"r"}); e != nil {
		b.Fatal(e)
	}
	f.resource(b, "p999", perm.API, "GET /orders/{id}", "")
	if _, e := f.r.CheckPermission(ctx, "shop", "p999", perm.User("5")); e != nil {
		b.Fatal(e)
	}
	b.Run("permission", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			ok, e := f.r.CheckPermission(ctx, "shop", "p999", perm.User("5"))
			if e != nil || !ok {
				b.Fatal(ok, e)
			}
		}
	})
	b.Run("API", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			ok, e := f.r.CheckAPI(ctx, "shop", "GET", "/orders/5", perm.User("5"))
			if e != nil || !ok {
				b.Fatal(ok, e)
			}
		}
	})
}
