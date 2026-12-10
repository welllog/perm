package perm

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Admin 提供控制平面管理操作，并发安全；仅能通过 Client.Admin 或 AppClient.Admin 获取。
type Admin struct {
	client *Client
}

func (a *Admin) syncAfterCommit(ctx context.Context, appCode string, rev uint64, deleteKeys []string) error {
	c := a.client.cache
	if c == nil {
		return nil
	}

	syncCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), a.client.cacheSyncTimeout)
	defer cancel()

	needRev := rev > 0
	remainKeys := deleteKeys

	buildSyncErr := func(err error) *CacheSyncError {
		var pendingRev uint64
		if needRev {
			pendingRev = rev
		}
		return &CacheSyncError{
			AppCode:  appCode,
			revision: pendingRev,
			keys:     slices.Clone(remainKeys),
			Err:      err,
		}
	}

	const maxAttempts = 3
	backoffs := [maxAttempts]time.Duration{0, 10 * time.Millisecond, 30 * time.Millisecond}
	var lastErr error

	for attempt := range maxAttempts {
		if attempt > 0 {
			timer := time.NewTimer(backoffs[attempt])
			select {
			case <-syncCtx.Done():
				timer.Stop()
				return buildSyncErr(errors.Join(lastErr, wrapSyncErr(syncCtx.Err())))
			case <-timer.C:
			}
			a.client.emitEvent(EventCacheSyncRetry, appCode, lastErr)
		}

		var errs []error
		if needRev {
			if err := a.client.publishOrInvalidateVersionRaw(syncCtx, appCode, rev); err != nil {
				errs = append(errs, wrapSyncErr(err))
			} else {
				needRev = false
			}
		}
		if len(remainKeys) > 0 {
			if rem, err := deleteCacheKeysChunked(syncCtx, c, remainKeys); err != nil {
				remainKeys = rem
				errs = append(errs, wrapSyncErr(err))
			} else {
				remainKeys = nil
			}
		}
		if !needRev && len(remainKeys) == 0 {
			return nil
		}
		lastErr = errors.Join(errs...)
	}

	return buildSyncErr(lastErr)
}

func wrapSyncErr(err error) error {
	if err == nil || errors.Is(err, ErrCacheUnavailable) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrCacheUnavailable, err)
}

func (a *Admin) writeTx(ctx context.Context, appCode string, fn func(storeTx) (rev uint64, deleteKeys []string, err error)) error {
	if !validateAppCode(appCode) {
		return fmt.Errorf("%w: app_code", ErrInvalid)
	}
	var rev uint64
	var deleteKeys []string
	err := a.client.store.Transaction(ctx, func(tx storeTx) error {
		var txErr error
		rev, deleteKeys, txErr = fn(tx)
		return txErr
	})
	if err != nil {
		return err
	}
	return a.syncAfterCommit(ctx, appCode, rev, deleteKeys)
}

func (a *Admin) writeMetaIfChanged(ctx context.Context, appCode string, fn func(storeTx, appRuntime) (bumpRev bool, err error)) error {
	return a.writeTx(ctx, appCode, func(tx storeTx) (uint64, []string, error) {
		appMeta, err := tx.LockApp(ctx, appCode)
		if err != nil {
			return 0, nil, err
		}
		bumpRev, err := fn(tx, appMeta)
		if err != nil || !bumpRev {
			return 0, nil, err
		}
		if err := tx.IncrementAppRevision(ctx, appCode); err != nil {
			return 0, nil, err
		}
		return appMeta.Revision + 1, nil, nil
	})
}

func (a *Admin) writeMeta(ctx context.Context, appCode string, fn func(storeTx, appRuntime) error) error {
	return a.writeMetaIfChanged(ctx, appCode, func(tx storeTx, appMeta appRuntime) (bool, error) {
		return true, fn(tx, appMeta)
	})
}

func normalizePagination(offset, limit int) (int, int) {
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 1000 {
		limit = 1000
	}
	return offset, limit
}

func normalizePageOptions(opts PageOptions) PageOptions {
	opts.Offset, opts.Limit = normalizePagination(opts.Offset, opts.Limit)
	return opts
}

func normalizeRoleListOptions(opts RoleListOptions) RoleListOptions {
	opts.Offset, opts.Limit = normalizePagination(opts.Offset, opts.Limit)
	opts.Keyword = strings.TrimSpace(opts.Keyword)
	return opts
}

func uniqueSortedInPlace(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	slices.Sort(values)
	return slices.Compact(values)
}

func uniqueSorted(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	return uniqueSortedInPlace(slices.Clone(values))
}

func collectDescendants(rootCode string, parents map[string]string) []string {
	childrenByParent := make(map[string][]string, len(parents))
	for child, parent := range parents {
		if parent != "" {
			childrenByParent[parent] = append(childrenByParent[parent], child)
		}
	}
	selected := map[string]struct{}{rootCode: {}}
	queue := []string{rootCode}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, child := range childrenByParent[cur] {
			if _, seen := selected[child]; !seen {
				selected[child] = struct{}{}
				queue = append(queue, child)
			}
		}
	}
	return sortedMapKeys(selected)
}

func validateTreeParent(code, parent string, listParents func() (map[string]string, error)) error {
	if parent == "" {
		return nil
	}
	if parent == code {
		return fmt.Errorf("%w: tree cycle", ErrInvalid)
	}
	parents, err := listParents()
	if err != nil {
		return err
	}
	seen := map[string]bool{code: true}
	for parent != "" {
		if seen[parent] {
			return fmt.Errorf("%w: tree cycle", ErrInvalid)
		}
		seen[parent] = true
		nextParent, ok := parents[parent]
		if !ok {
			return fmt.Errorf("%w: parent %s", ErrNotFound, parent)
		}
		parent = nextParent
	}
	return nil
}

func deleteTreeNode(
	code string,
	force bool,
	checkExists func() error,
	hasChild func() (bool, error),
	listParents func() (map[string]string, error),
	deleteCascade func([]string) error,
) error {
	if err := checkExists(); err != nil {
		return err
	}
	if !force {
		has, err := hasChild()
		if err != nil {
			return err
		}
		if has {
			return ErrProtected
		}
		return deleteCascade([]string{code})
	}
	parents, err := listParents()
	if err != nil {
		return err
	}
	return deleteCascade(collectDescendants(code, parents))
}

func replaceEntityLinks(
	targetCodes []string,
	missingLabel string,
	checkOwner func() error,
	listExisting func([]string) (map[string]bool, error),
	listCurrent func() ([]string, error),
	replace func([]string) error,
) (bool, error) {
	if err := checkOwner(); err != nil {
		return false, err
	}
	targetCodes = uniqueSorted(targetCodes)
	if len(targetCodes) > 0 {
		existing, err := listExisting(targetCodes)
		if err != nil {
			return false, err
		}
		for _, code := range targetCodes {
			if !existing[code] {
				return false, fmt.Errorf("%w: %s %s", ErrNotFound, missingLabel, code)
			}
		}
	}
	current, err := listCurrent()
	if err != nil {
		return false, err
	}
	if slices.Equal(uniqueSortedInPlace(current), targetCodes) {
		return false, nil
	}
	if err := replace(targetCodes); err != nil {
		return false, err
	}
	return true, nil
}
