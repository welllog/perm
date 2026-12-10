package perm_test

import (
	"context"
	"testing"

	"github.com/welllog/perm"

	"github.com/stretchr/testify/require"
)

// 回归：路由匹配须与 http.ServeMux 的转义路径语义一致。/files/%2e%2e、/files/a%2F%2Fb 应命中单段模板 GET /files/{single}，
// 而不是因解码后的 ".." 或 "//" 被判为未匹配（接入方对未匹配请求透传时会绕过受控路由）。
func TestRouteMatchUsesEscapedPathLikeServeMux(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, nil)
	f.permission(t, "single_sec", "")
	f.resource(t, "single_sec", perm.API, "GET /files/{single}", "")
	f.grant(t, perm.User("u1"), "single_sec", perm.Allow)

	for _, p := range []string{"/files/%2e%2e", "/files/%2e", "/files/a%2F%2Fb", "/files/..%2Fadmin", "/files/a%2Fb"} {
		dec, err := f.r.AuthorizeAPI(ctx, "shop", "GET", p, perm.User("u1"))
		require.NoError(t, err, "path=%q", p)
		require.True(t, dec.Matched(), "path=%q should match GET /files/{single}", p)
		require.True(t, dec.Allowed(), "path=%q", p)
	}

	// 未编码的点段仍不算匹配。
	dec, err := f.r.AuthorizeAPI(ctx, "shop", "GET", "/files/..", perm.User("u1"))
	require.NoError(t, err)
	require.False(t, dec.Matched(), "unencoded dot segment must stay unmatched")

	// 模板被禁用时，转义路径同样 fail-closed：已匹配但不放行。
	require.NoError(t, f.a.SetResourceStatus(ctx, "shop", perm.ResourceKey{
		PermissionCode: "single_sec",
		ResourceType:   perm.API,
		ResourceKey:    "GET /files/{single}",
	}, perm.Disabled))
	dec, err = f.r.AuthorizeAPI(ctx, "shop", "GET", "/files/%2e%2e", perm.User("u1"))
	require.NoError(t, err)
	require.True(t, dec.Matched())
	require.False(t, dec.Allowed())
}
