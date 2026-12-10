package perm

import (
	"errors"
	"testing"
)

// 回归：数据范围 ID 与 API 资源键不得带首尾空白。MySQL 的 PAD SPACE 排序规则下 'x' 与 'x ' 相等，
// 不校验会导致单查与批查结果不一致，或资源编辑误命中其它资源键。
func TestScopeIDRejectsOuterWhitespaceOnSingleAndBatchPaths(t *testing.T) {
	for _, bad := range []string{"store_1 ", " store_1", "\tstore_1"} {
		if err := validateScopeID(bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("validateScopeID(%q) = %v, want ErrInvalid", bad, err)
		}
		if _, _, err := prepareScopeBatch([]string{"store_1", bad}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("prepareScopeBatch with %q = %v, want ErrInvalid", bad, err)
		}
	}
	if err := validateScopeID("store_1"); err != nil {
		t.Fatalf("validateScopeID(store_1) = %v, want nil", err)
	}
	if _, _, err := prepareScopeBatch([]string{"store_1", "store_2"}); err != nil {
		t.Fatalf("prepareScopeBatch(valid) = %v, want nil", err)
	}
	// 既有语义保持：空值与通配哨兵仍返回 ErrInvalid。
	for _, bad := range []string{"", allDataScopeSentinel} {
		if err := validateScopeID(bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("validateScopeID(%q) = %v, want ErrInvalid", bad, err)
		}
	}
}

func TestAPIResourceKeyRejectsOuterWhitespace(t *testing.T) {
	ok := ResourceKey{PermissionCode: "p1", ResourceType: API, ResourceKey: "GET /orders/{id}"}
	if err := validateResourceKey(ok); err != nil {
		t.Fatalf("valid API key rejected: %v", err)
	}
	for _, bad := range []string{"GET /orders ", " GET /orders"} {
		key := ResourceKey{PermissionCode: "p1", ResourceType: API, ResourceKey: bad}
		if err := validateResourceKey(key); !errors.Is(err, ErrInvalid) {
			t.Fatalf("validateResourceKey(%q) = %v, want ErrInvalid", bad, err)
		}
	}
}
