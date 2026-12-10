package perm

import (
	"bytes"
	"context"
	"crypto/rand"
	"time"
)

// leaseTokenPrefix 对应 uvarint(4194303)，大于 bitmap.maxBitmapBytes 且非合法 UTF-8，
// 与任何合法的 ur:（逗号分隔 UTF-8 角色串）、role:（单字节 '0'/'1'/'2'）及 gr:（bitmap）缓存值数学互斥。
var leaseTokenPrefix = []byte{0xff, 0xff, 0xff, 0x01}

const (
	leaseNonceLen       = 16
	leaseReleaseTimeout = 200 * time.Millisecond
)

func isLeaseToken(raw []byte) bool {
	return len(raw) == len(leaseTokenPrefix)+leaseNonceLen && bytes.HasPrefix(raw, leaseTokenPrefix)
}

func newLeaseToken() []byte {
	token := make([]byte, len(leaseTokenPrefix)+leaseNonceLen)
	copy(token, leaseTokenPrefix)
	_, _ = rand.Read(token[len(leaseTokenPrefix):])
	return token
}

type cacheLease struct {
	ac       AtomicCache
	token    []byte
	heldKeys []string
	heldSet  map[string]bool
	client   *Client
	appCode  string
}

func acquireCacheLease(ctx context.Context, client *Client, appCode string, keys []string, ttl time.Duration) (cacheLease, error) {
	ac := client.atomicCache
	if ac == nil || len(keys) == 0 {
		return cacheLease{ac: ac}, nil
	}
	token := newLeaseToken()
	acquired, err := ac.MSetNX(ctx, keys, token, ttl)
	if err != nil {
		return cacheLease{}, wrapCacheErr(ctx, err)
	}
	heldKeys := make([]string, 0, len(keys))
	heldSet := make(map[string]bool, len(keys))
	for i, key := range keys {
		if i < len(acquired) && acquired[i] {
			heldKeys = append(heldKeys, key)
			heldSet[key] = true
		}
	}
	return cacheLease{
		ac:       ac,
		token:    token,
		heldKeys: heldKeys,
		heldSet:  heldSet,
		client:   client,
		appCode:  appCode,
	}, nil
}

func (l *cacheLease) shouldWrite(key string) bool {
	return l.ac == nil || l.heldSet[key]
}

func (l *cacheLease) commit(ctx context.Context, c Cache, items map[string][]byte, ttl time.Duration, allowSingleSet bool) error {
	if len(items) == 0 {
		return nil
	}
	if l.ac != nil {
		if err := l.ac.MCompareAndSet(ctx, items, l.token, ttl); err != nil {
			return wrapCacheErr(ctx, err)
		}
		l.heldKeys = nil
		return nil
	}
	if allowSingleSet && len(items) == 1 {
		for k, v := range items {
			return wrapCacheErr(ctx, c.Set(ctx, k, v, ttl))
		}
	}
	return wrapCacheErr(ctx, c.MSet(ctx, items, ttl))
}

// 设计取舍（Intentional Trade-off）：退租严格继承调用方 ctx 并收紧单次上限至 200ms，不派生脱离 ctx 的后台协程；
// 若调用方 ctx 已取消或超时则直接跳过退租，交由 LeaseTTL（默认 4s）自然过期兜底，保证绝不击穿调用方超时预算且保持绝对零后台 goroutine。
func (l *cacheLease) release(ctx context.Context) {
	if l.ac == nil || len(l.heldKeys) == 0 {
		return
	}
	toRelease := l.heldKeys
	l.heldKeys = nil
	if ctx.Err() != nil {
		return
	}
	relCtx, relCancel := context.WithTimeout(ctx, leaseReleaseTimeout)
	defer relCancel()
	if err := l.ac.MCompareAndDel(relCtx, toRelease, l.token); err != nil && l.client != nil {
		l.client.emitEvent(EventLeaseReleaseFail, l.appCode, err)
	}
}
