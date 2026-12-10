package perm

import (
	"errors"
	"fmt"
)

var (
	ErrNotFound         = errors.New("perm: record not found")
	ErrAlreadyExists    = errors.New("perm: record already exists")
	ErrCacheUnavailable = errors.New("perm: cache unavailable")
	ErrInvalid          = errors.New("perm: invalid argument")
	ErrProtected        = errors.New("perm: deletion protected")
	ErrNotSingleInRule  = errors.New("perm: expected exactly one enabled IN rule")
	ErrCustomRule       = errors.New("perm: CUSTOM rules require business evaluation")
	ErrConcurrentChange = errors.New("perm: application configuration changed concurrently; retry request")
)

// CacheSyncError 表示数据库事务已提交，但后续版本发布或缓存清理失败。
// 调用方不应重放数据库写入，而应调用 Client.RecoverCacheSync（或 AppClient.RecoverCacheSync）完成幂等补偿。
type CacheSyncError struct {
	AppCode  string
	revision uint64
	keys     []string
	Err      error
}

func (e *CacheSyncError) Error() string {
	return fmt.Sprintf(
		"perm: database committed for %s (revision_pending=%t, pending_keys=%d); cache sync failed: %v",
		e.AppCode,
		e.revision > 0,
		len(e.keys),
		e.Err,
	)
}

func (e *CacheSyncError) Unwrap() error { return e.Err }
