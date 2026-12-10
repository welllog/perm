package perm

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Cache 抽象分布式缓存基础原语（如 Redis），支持单机、哨兵及 Cluster 集群模式。
// 契约约定：
//   - Get 未命中时返回 (nil, false, nil)；
//   - MGet 返回的 values 与 hits 必须均与 keys 等长，未命中位对应 hits[i] == false；
//   - 空切片 []byte{}（长度 0）属于合法缓存值（如空角色负缓存），命中时必须返回 true，不得以 len(val) == 0 判未命中。
type Cache interface {
	Get(ctx context.Context, key string) ([]byte, bool, error)
	MGet(ctx context.Context, keys []string) ([][]byte, []bool, error)
	Set(ctx context.Context, key string, val []byte, ttl time.Duration) error
	MSet(ctx context.Context, items map[string][]byte, ttl time.Duration) error
	Del(ctx context.Context, keys ...string) error
}

// AtomicCache 为可选扩展缓存接口，提供单 Key 原子版本发布与原子租约/条件读写删原语（如 Redis Lua 脚本）。
// 所有操作均以单 Key 执行并支持批量 Pipeline，原生兼容 Redis Cluster。
// 未实现该接口的基础 Cache 自动进入安全降级模式：
//   - 版本变更或补偿时删除版本键（触发下次读取安全回源），绝不无条件覆盖旧值；
//   - L2 回源时跳过租约占位与释放，直接通过 Set/MSet 回填。
type AtomicCache interface {
	// Publish 单 Key 原子比较取最大版本持久化发布并设置兜底过期时间，避免并发乱序回退。
	Publish(ctx context.Context, key string, rev uint64) error
	// MSetNX 仅在键不存在时写入占位值并设置 TTL，返回与 keys 等长的成功标记切片。
	MSetNX(ctx context.Context, keys []string, val []byte, ttl time.Duration) ([]bool, error)
	// MCompareAndSet 仅当各键当前值等于 expected 时才原子替换为新值并设置 TTL。
	MCompareAndSet(ctx context.Context, items map[string][]byte, expected []byte, ttl time.Duration) error
	// MCompareAndDel 仅当各键当前值等于 expected 时才原子删除，用于回源失败退租及损坏/异常高版本键安全清理。
	MCompareAndDel(ctx context.Context, keys []string, expected []byte) error
}

func cacheKeyVersion(appCode string) string {
	return "ver:" + appCode
}

// 设计取舍（Intentional Trade-off）：ur:、gr: 与 role: 缓存键仅按 appCode 划分命名空间而不拼接 auth_app.id 纪元，
// 使得 InvalidateUserRolesCache / InvalidateSubjectGrantsCache / InvalidateRolesCache 及写路径无需为构造缓存键额外回表查询 app_id。
// 前置安全保障：validateAppCode 禁止 appCode 包含 ':' 与空白字符，Subject.Valid 保证 subject.Type() 不含 ':'，
// 因此 ur:{appCode}:{userID}、gr:{appCode}:{subject.Type()}:{subject.Key()} 与 role:{appCode}:{roleCode} 保持纯明文且数学上无跨应用碰撞。
// 适用前提：DeleteApp 后在单个 CacheTTL 窗口内立即以完全相同的 appCode 重建应用属于极低频运维操作；
// DeleteApp(Force) 已清理存量正授权与角色缓存，极端情况下残余的空/禁用负缓存最多在 CacheTTL 后自然过期（或通过 Invalidate* 手动刷新）。
func cacheKeyUserRolesPrefix(appCode string) string {
	return "ur:" + appCode + ":"
}

func cacheKeyUserRoles(appCode, userID string) string {
	return cacheKeyUserRolesPrefix(appCode) + userID
}

func cacheKeyRolePrefix(appCode string) string {
	return "role:" + appCode + ":"
}

func cacheKeyRole(appCode, roleCode string) string {
	return cacheKeyRolePrefix(appCode) + roleCode
}

func cacheKeySubjectGrantsPrefix(appCode string) string {
	return "gr:" + appCode + ":"
}

func cacheKeySubjectGrants(appCode string, sub Subject) string {
	return cacheKeySubjectGrantsPrefix(appCode) + sub.String()
}

func prefixedKeys(prefix string, items []string) []string {
	if len(items) == 0 {
		return nil
	}
	keys := make([]string, len(items))
	for i, item := range items {
		keys[i] = prefix + item
	}
	return keys
}

func cacheKeysUserRoles(appCode string, userIDs []string) []string {
	return prefixedKeys(cacheKeyUserRolesPrefix(appCode), userIDs)
}

func cacheKeysRoles(appCode string, roleCodes []string) []string {
	return prefixedKeys(cacheKeyRolePrefix(appCode), roleCodes)
}

func cacheKeysSubjectGrants(appCode string, subjects []string) []string {
	return prefixedKeys(cacheKeySubjectGrantsPrefix(appCode), subjects)
}

const cacheDelBatchSize = 500

func deleteCacheKeysChunked(ctx context.Context, c Cache, keys []string) ([]string, error) {
	for start := 0; start < len(keys); start += cacheDelBatchSize {
		end := min(start+cacheDelBatchSize, len(keys))
		if err := c.Del(ctx, keys[start:end]...); err != nil {
			return keys[start:], err
		}
	}
	return nil, nil
}

func wrapCacheErr(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrCacheUnavailable, err)
}
