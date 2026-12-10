// Package rediscache 提供支持单机、哨兵与 Redis Cluster 集群模式的分布式缓存实现。
package rediscache

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/welllog/perm"

	"github.com/redis/go-redis/v9"
)

const (
	pipelineBatchSize = 500
	defaultVersionTTL = 24 * time.Hour
)

var (
	_ perm.Cache       = (*Cache)(nil)
	_ perm.AtomicCache = (*Cache)(nil)
)

// Cache 基于 go-redis UniversalClient 实现 perm.Cache 与 perm.AtomicCache 接口。
type Cache struct {
	client redis.UniversalClient
	prefix string
}

// New 使用独立命名空间创建 Redis 缓存；共享 Redis 实例的不同部署应配置不同 prefix。
// client 为 nil 时直接 panic，避免延迟至运行期首次请求才触发空指针异常。
func New(client redis.UniversalClient, prefix string) *Cache {
	if client == nil {
		panic("rediscache: nil redis client")
	}
	if prefix == "" {
		prefix = "perm:"
	}
	return &Cache{client: client, prefix: prefix}
}

// Get 获取单个缓存键；键不存在时返回 (nil, false, nil)。
func (c *Cache) Get(ctx context.Context, key string) ([]byte, bool, error) {
	val, err := c.client.Get(ctx, c.prefix+key).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return val, true, nil
}

// MGet 批量读取缓存键；单机/哨兵模式走原生 MGET，Redis Cluster 等分片模式走 Pipeline 避免 CROSSSLOT。
func (c *Cache) MGet(ctx context.Context, keys []string) ([][]byte, []bool, error) {
	if len(keys) == 0 {
		return nil, nil, nil
	}
	if len(keys) == 1 {
		val, ok, err := c.Get(ctx, keys[0])
		if err != nil {
			return nil, nil, err
		}
		return [][]byte{val}, []bool{ok}, nil
	}
	values := make([][]byte, len(keys))
	hits := make([]bool, len(keys))

	if c.supportsNativeMultiKey() {
		for start := 0; start < len(keys); start += pipelineBatchSize {
			end := min(start+pipelineBatchSize, len(keys))
			batch := keys[start:end]
			prefixed := make([]string, len(batch))
			for i, key := range batch {
				prefixed[i] = c.prefix + key
			}
			rawVals, err := c.client.MGet(ctx, prefixed...).Result()
			if err != nil {
				return nil, nil, err
			}
			if len(rawVals) != len(batch) {
				return nil, nil, fmt.Errorf("rediscache: MGET length mismatch: got %d, want %d", len(rawVals), len(batch))
			}
			for i, raw := range rawVals {
				if raw == nil {
					continue
				}
				switch v := raw.(type) {
				case string:
					values[start+i] = []byte(v)
					hits[start+i] = true
				case []byte:
					values[start+i] = v
					hits[start+i] = true
				default:
					return nil, nil, fmt.Errorf("rediscache: unexpected MGET value type %T", raw)
				}
			}
		}
		return values, hits, nil
	}

	for start := 0; start < len(keys); start += pipelineBatchSize {
		end := min(start+pipelineBatchSize, len(keys))
		batch := keys[start:end]
		pipe := c.client.Pipeline()
		cmds := make([]*redis.StringCmd, len(batch))
		for i, key := range batch {
			cmds[i] = pipe.Get(ctx, c.prefix+key)
		}
		_, execErr := pipe.Exec(ctx)
		if execErr != nil && !errors.Is(execErr, redis.Nil) {
			return nil, nil, execErr
		}
		for i, cmd := range cmds {
			val, err := cmd.Bytes()
			if errors.Is(err, redis.Nil) {
				continue
			}
			if err != nil {
				return nil, nil, err
			}
			values[start+i] = val
			hits[start+i] = true
		}
	}
	return values, hits, nil
}

// Set 写入缓存键并设置 TTL（0 表示不过期，(0, 1ms) 向上取整为 1ms，负数 TTL 直接返回错误）。
func (c *Cache) Set(ctx context.Context, key string, val []byte, ttl time.Duration) error {
	normTTL, err := normalizeTTL(ttl)
	if err != nil {
		return err
	}
	return c.client.Set(ctx, c.prefix+key, val, normTTL).Err()
}

// MSet 使用 Pipeline 分批写入多个缓存键并设置 TTL，原生兼容 Redis Cluster（避免 CROSSSLOT 错误）。
// 负数 TTL（含 redis.KeepTTL）在入口直接返回错误，即使 items 为空亦执行参数校验。
func (c *Cache) MSet(ctx context.Context, items map[string][]byte, ttl time.Duration) error {
	normTTL, err := normalizeTTL(ttl)
	if err != nil {
		return err
	}
	if len(items) == 0 {
		return nil
	}
	if len(items) == 1 {
		for key, val := range items {
			return c.client.Set(ctx, c.prefix+key, val, normTTL).Err()
		}
	}
	keys := make([]string, 0, len(items))
	for key := range items {
		keys = append(keys, key)
	}
	for start := 0; start < len(keys); start += pipelineBatchSize {
		end := min(start+pipelineBatchSize, len(keys))
		pipe := c.client.Pipeline()
		for _, key := range keys[start:end] {
			pipe.Set(ctx, c.prefix+key, items[key], normTTL)
		}
		if _, err := pipe.Exec(ctx); err != nil {
			return err
		}
	}
	return nil
}

// MSetNX 仅在键不存在时写入占位值并设置 TTL，通过 Pipeline 批量执行并原生兼容 Redis Cluster。
// 负数 TTL（含 redis.KeepTTL）在入口直接返回错误，即使 keys 为空亦执行参数校验。
// 设计取舍（Intentional Trade-off）：多批次（超过 pipelineBatchSize 个键）或 Cluster 跨槽位部分失败时，已成功写入的占位键无法被回收，
// 最多残留 LeaseTTL（默认 4s）后自动过期，期间仅可能多一次回源 DB，无数据一致性风险。
// 适用前提：占位值只用于防击穿与租约互斥，不承载授权结果。
func (c *Cache) MSetNX(ctx context.Context, keys []string, val []byte, ttl time.Duration) ([]bool, error) {
	normTTL, err := normalizeTTL(ttl)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, nil
	}
	acquired := make([]bool, len(keys))
	if len(keys) == 1 {
		ok, err := c.client.SetNX(ctx, c.prefix+keys[0], val, normTTL).Result()
		if err != nil {
			return nil, err
		}
		acquired[0] = ok
		return acquired, nil
	}
	for start := 0; start < len(keys); start += pipelineBatchSize {
		end := min(start+pipelineBatchSize, len(keys))
		batch := keys[start:end]
		pipe := c.client.Pipeline()
		cmds := make([]*redis.BoolCmd, len(batch))
		for i, key := range batch {
			cmds[i] = pipe.SetNX(ctx, c.prefix+key, val, normTTL)
		}
		if _, err := pipe.Exec(ctx); err != nil {
			return nil, err
		}
		for i, cmd := range cmds {
			ok, err := cmd.Result()
			if err != nil {
				return nil, err
			}
			acquired[start+i] = ok
		}
	}
	return acquired, nil
}

// MCompareAndSet 仅当各键当前值等于 expected 时原子替换为目标值并设置 TTL；单 Key Lua 批量执行，兼容 Redis Cluster。
// 负数 TTL（含 redis.KeepTTL）在入口直接返回错误，即使 items 为空亦执行参数校验。
func (c *Cache) MCompareAndSet(ctx context.Context, items map[string][]byte, expected []byte, ttl time.Duration) error {
	normTTL, err := normalizeTTL(ttl)
	if err != nil {
		return err
	}
	if len(items) == 0 {
		return nil
	}
	ttlMS := normTTL.Milliseconds()
	if len(items) == 1 {
		for key, val := range items {
			return compareAndSetScript.Run(ctx, c.client, []string{c.prefix + key}, expected, val, ttlMS).Err()
		}
	}
	keys := make([]string, 0, len(items))
	for key := range items {
		keys = append(keys, key)
	}
	for start := 0; start < len(keys); start += pipelineBatchSize {
		end := min(start+pipelineBatchSize, len(keys))
		batch := keys[start:end]
		if err := c.execCompareAndSetBatch(ctx, batch, items, expected, ttlMS, false); err != nil {
			if !isNoScriptErr(err) {
				return err
			}
			if err := c.execCompareAndSetBatch(ctx, batch, items, expected, ttlMS, true); err != nil {
				return err
			}
		}
	}
	return nil
}

// MCompareAndDel 仅当各键当前值等于 expected 时原子删除；单 Key Lua 批量执行，兼容 Redis Cluster。
func (c *Cache) MCompareAndDel(ctx context.Context, keys []string, expected []byte) error {
	if len(keys) == 0 {
		return nil
	}
	if len(keys) == 1 {
		return compareAndDelScript.Run(ctx, c.client, []string{c.prefix + keys[0]}, expected).Err()
	}
	for start := 0; start < len(keys); start += pipelineBatchSize {
		end := min(start+pipelineBatchSize, len(keys))
		batch := keys[start:end]
		if err := c.execCompareAndDelBatch(ctx, batch, expected, false); err != nil {
			if !isNoScriptErr(err) {
				return err
			}
			if err := c.execCompareAndDelBatch(ctx, batch, expected, true); err != nil {
				return err
			}
		}
	}
	return nil
}

// Del 删除一个或多个缓存键；单机/哨兵模式走原生批量 DEL，Redis Cluster 等分片模式走 Pipeline 逐键下发。
func (c *Cache) Del(ctx context.Context, keys ...string) error {
	if len(keys) == 0 {
		return nil
	}
	if len(keys) == 1 {
		return c.client.Del(ctx, c.prefix+keys[0]).Err()
	}
	if c.supportsNativeMultiKey() {
		for start := 0; start < len(keys); start += pipelineBatchSize {
			end := min(start+pipelineBatchSize, len(keys))
			batch := keys[start:end]
			prefixed := make([]string, len(batch))
			for i, key := range batch {
				prefixed[i] = c.prefix + key
			}
			if err := c.client.Del(ctx, prefixed...).Err(); err != nil {
				return err
			}
		}
		return nil
	}
	for start := 0; start < len(keys); start += pipelineBatchSize {
		end := min(start+pipelineBatchSize, len(keys))
		batch := keys[start:end]
		pipe := c.client.Pipeline()
		for _, key := range batch {
			pipe.Del(ctx, c.prefix+key)
		}
		if _, err := pipe.Exec(ctx); err != nil {
			return err
		}
	}
	return nil
}

// Publish 使用单 Key Lua 脚本比较十进制 uint64，原子取最大值发布并设置 24 小时兜底过期时间，避免乱序回退与僵尸键永久残留。
func (c *Cache) Publish(ctx context.Context, key string, rev uint64) error {
	return publishScript.Run(ctx, c.client, []string{c.prefix + key}, strconv.FormatUint(rev, 10), defaultVersionTTL.Milliseconds()).Err()
}

func (c *Cache) supportsNativeMultiKey() bool {
	_, ok := c.client.(*redis.Client)
	return ok
}

func (c *Cache) execCompareAndSetBatch(ctx context.Context, batch []string, items map[string][]byte, expected []byte, ttlMS int64, useEval bool) error {
	pipe := c.client.Pipeline()
	for _, key := range batch {
		if useEval {
			compareAndSetScript.Eval(ctx, pipe, []string{c.prefix + key}, expected, items[key], ttlMS)
		} else {
			compareAndSetScript.EvalSha(ctx, pipe, []string{c.prefix + key}, expected, items[key], ttlMS)
		}
	}
	_, err := pipe.Exec(ctx)
	return err
}

func (c *Cache) execCompareAndDelBatch(ctx context.Context, batch []string, expected []byte, useEval bool) error {
	pipe := c.client.Pipeline()
	for _, key := range batch {
		if useEval {
			compareAndDelScript.Eval(ctx, pipe, []string{c.prefix + key}, expected)
		} else {
			compareAndDelScript.EvalSha(ctx, pipe, []string{c.prefix + key}, expected)
		}
	}
	_, err := pipe.Exec(ctx)
	return err
}

func normalizeTTL(ttl time.Duration) (time.Duration, error) {
	if ttl < 0 {
		return 0, fmt.Errorf("%w: rediscache: negative ttl %v", perm.ErrInvalid, ttl)
	}
	if ttl > 0 && ttl < time.Millisecond {
		return time.Millisecond, nil
	}
	return ttl, nil
}

// isNoScriptErr 判断是否为“脚本未缓存”错误。除 go-redis 归一化的 ErrNoScript 外，还需识别原始 NOSCRIPT 前缀：
// 批量 Pipeline 不经 Script.Run 归一化，且 KVRocks 会在错误文本前加 "ERR " 前缀（redis.HasErrorPrefix 兼容该前缀）。
func isNoScriptErr(err error) bool {
	return err != nil && (errors.Is(err, redis.ErrNoScript) || redis.HasErrorPrefix(err, "NOSCRIPT"))
}

var publishScript = redis.NewScript(`
local old = redis.call('GET', KEYS[1])
local new = ARGV[1]
if not old or not string.match(old, '^%d+$') or string.sub(old, 1, 1) == '0' or #old > 20 or (#old == 20 and old > '18446744073709551615') or #new > #old or (#new == #old and new > old) then
  redis.call('SET', KEYS[1], new, 'PX', tonumber(ARGV[2]))
end
return 1`)

var compareAndSetScript = redis.NewScript(`
if redis.call('GET', KEYS[1]) == ARGV[1] then
  local ttl = tonumber(ARGV[3])
  if ttl and ttl > 0 then
    redis.call('SET', KEYS[1], ARGV[2], 'PX', ttl)
  else
    redis.call('SET', KEYS[1], ARGV[2])
  end
  return 1
end
return 0`)

var compareAndDelScript = redis.NewScript(`
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0`)
