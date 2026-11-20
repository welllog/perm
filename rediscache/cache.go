// Package rediscache 提供 Redis 缓存实现。
package rediscache

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

type Cache struct {
	client redis.UniversalClient
	prefix string
}

// New 使用独立命名空间；共享数据库中的不同部署应配置不同 prefix。
func New(client redis.UniversalClient, prefix string) *Cache {
	if prefix == "" {
		prefix = "perm:"
	}
	return &Cache{client, prefix}
}
func (c *Cache) Get(ctx context.Context, key string) ([]byte, bool, error) {
	b, e := c.client.Get(ctx, c.prefix+key).Bytes()
	if errors.Is(e, redis.Nil) {
		return nil, false, nil
	}
	return b, e == nil, e
}
func (c *Cache) Set(ctx context.Context, key string, b []byte, ttl time.Duration) error {
	return c.client.Set(ctx, c.prefix+key, b, ttl).Err()
}

var publish = redis.NewScript(`
local old = redis.call('GET', KEYS[1])
local new = ARGV[1]
if not old or #new > #old or (#new == #old and new > old) then
  redis.call('SET', KEYS[1], new)
end
return 1`)

// Publish 用十进制字符串比较 uint64，避免 Lua 浮点精度损失和乱序发布回退。
func (c *Cache) Publish(ctx context.Context, key string, rev uint64) error {
	return publish.Run(ctx, c.client, []string{c.prefix + key}, strconv.FormatUint(rev, 10)).Err()
}
