package perm

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/maypok86/otter"
	"golang.org/x/sync/singleflight"
)

// Cache 保存版本和带 TTL 的二进制事实；Publish 必须原子取最大版本且版本键不可过期。
type Cache interface {
	Get(context.Context, string) ([]byte, bool, error)
	Set(context.Context, string, []byte, time.Duration) error
	Publish(context.Context, string, uint64) error
}
type RouteStyle string

const (
	Brace RouteStyle = "BRACE"
	Colon RouteStyle = "COLON"
)

// Options 指定依赖；Cache 为空时所有读取直接访问 Store。
type Options struct {
	Store            Store
	Cache            Cache
	RouteStyle       RouteStyle
	CacheTTL         time.Duration
	SnapshotCapacity int
}
type Client struct {
	store     Store
	cache     Cache
	style     RouteStyle
	ttl       time.Duration
	snapshots otter.Cache[string, *snapshot]
	flight    singleflight.Group
	admin     Admin
	runtime   Runtime
}

// New 创建可并发使用的门面；默认 BRACE、五分钟 TTL、128 个应用快照。
func New(o Options) (*Client, error) {
	if o.Store == nil {
		return nil, fmt.Errorf("%w: Store is required", ErrInvalid)
	}
	if o.RouteStyle == "" {
		o.RouteStyle = Brace
	}
	if o.RouteStyle != Brace && o.RouteStyle != Colon {
		return nil, fmt.Errorf("%w: route style", ErrInvalid)
	}
	if o.CacheTTL == 0 {
		o.CacheTTL = 5 * time.Minute
	}
	if o.SnapshotCapacity == 0 {
		o.SnapshotCapacity = 128
	}
	if o.CacheTTL < 0 || o.SnapshotCapacity < 1 {
		return nil, ErrInvalid
	}
	l1, e := otter.MustBuilder[string, *snapshot](o.SnapshotCapacity).WithTTL(o.CacheTTL).Build()
	if e != nil {
		return nil, e
	}
	c := &Client{store: o.Store, cache: o.Cache, style: o.RouteStyle, ttl: o.CacheTTL, snapshots: l1}
	c.admin.c = c
	c.runtime.c = c
	return c, nil
}
func (c *Client) Admin() *Admin     { return &c.admin }
func (c *Client) Runtime() *Runtime { return &c.runtime }

// Close 释放本地缓存；外部注入的数据库与 Redis 连接仍由调用方管理。
func (c *Client) Close() { c.snapshots.Close() }

// CacheSyncError 表示数据库已经提交；重试同步应调用 SyncCache，不能假定写入已回滚。
type CacheSyncError struct {
	AppCode  string
	Revision uint64
	Err      error
}

func (e *CacheSyncError) Error() string {
	return fmt.Sprintf("perm: database committed for %s at revision %d; cache sync failed: %v", e.AppCode, e.Revision, e.Err)
}
func (e *CacheSyncError) Unwrap() error { return e.Err }
func versionKey(app string) string      { return "version:" + app }

// v2 隔离升级前未校验 revision 的主体缓存。
func factKey(app string, rev uint64, kind, key string) string {
	return fmt.Sprintf("fact:v2:%s:%d:%s:%s", base64.RawURLEncoding.EncodeToString([]byte(app)), rev, kind, key)
}

// SyncCache 将数据库中的最新版本发布到缓存，用于恢复提交后的缓存同步失败。
func (c *Client) SyncCache(ctx context.Context, app string) error {
	a, e := one[App](ctx, c.store, where(app))
	if e != nil {
		return e
	}
	return c.publish(ctx, app, a.Revision)
}
func (c *Client) publish(ctx context.Context, app string, rev uint64) error {
	if c.cache == nil {
		return nil
	}
	if e := c.cache.Publish(ctx, versionKey(app), rev); e != nil {
		return &CacheSyncError{app, rev, e}
	}
	return nil
}

type pinnedKey struct {
	client *Client
	app    string
}

// Pin 在一次请求中复用版本查询；快照淘汰或回源发现版本变化时可升级版本。
// 上下文不得跨请求复用或用于要求立即看到新配置的操作。
func (c *Client) Pin(ctx context.Context, app string) (context.Context, error) {
	rev, e := c.version(ctx, app)
	if e != nil {
		return nil, e
	}
	return context.WithValue(ctx, pinnedKey{c, app}, rev), nil
}
func (c *Client) version(ctx context.Context, app string) (uint64, error) {
	if rev, ok := ctx.Value(pinnedKey{c, app}).(uint64); ok {
		return rev, nil
	}
	if c.cache != nil {
		b, ok, e := c.cache.Get(ctx, versionKey(app))
		if e != nil {
			return 0, e
		}
		if ok {
			n, e := strconv.ParseUint(string(b), 10, 64)
			if e != nil {
				return 0, fmt.Errorf("perm: corrupt cache version: %w", e)
			}
			return n, nil
		}
	}
	a, e := one[App](ctx, c.store, where(app))
	if e != nil {
		return 0, e
	}
	if e = c.publish(ctx, app, a.Revision); e != nil {
		return 0, e
	}
	return a.Revision, nil
}
func validCode(v string) bool { return len(v) > 0 && len(v) <= 64 && v == trim(v) }
func defaultStatus(s *Status) error {
	if *s == "" {
		*s = Enabled
	}
	if *s != Enabled && *s != Disabled {
		return fmt.Errorf("%w: status", ErrInvalid)
	}
	return nil
}
func validMode(m Mode) bool   { return m == DualTrack || m == PermissionDriven || m == UnifiedTree }
func isNotFound(e error) bool { return errors.Is(e, ErrNotFound) }
