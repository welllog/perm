package perm

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/welllog/perm/internal/bitmap"

	"github.com/welllog/golib/slicez"
	"github.com/welllog/golib/strz"
	"golang.org/x/sync/singleflight"
)

type corruptCacheEntry struct {
	key string
	raw []byte
}

func deleteCorruptCacheEntries(ctx context.Context, client *Client, appCode string, entries []corruptCacheEntry) {
	if len(entries) == 0 {
		return
	}
	client.emitEvent(EventCacheCorrupt, appCode, nil)
	if client.atomicCache != nil {
		for _, entry := range entries {
			_ = client.atomicCache.MCompareAndDel(ctx, []string{entry.key}, entry.raw)
		}
		return
	}
	keys := make([]string, len(entries))
	for i, e := range entries {
		keys[i] = e.key
	}
	_ = client.cache.Del(ctx, keys...)
}

func wrapBackgroundCacheErr(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", ErrCacheUnavailable, err)
}

// 设计取舍（Intentional Trade-off）：ur: 缓存采用逗号分隔的纯明文 UTF-8 角色串（空角色列表存为 0 字节空切片），
// 相比二进制编码更省字节且在 Redis 中直接可读，同时 decode 阶段通过单次 string 拷贝 + strings.Split 保持低分配开销。
// 前置安全保障：validateRoleCode 严格禁止 role_code 包含 ',' 与控制字符并要求合法 UTF-8，既杜绝分隔符注入，
// 又与 0xff 开头的租约令牌数学互斥；虽然裸文本无法区分合法短 ASCII 脏串，但运行时受 L2 role: 启用态校验过滤，绝无越权风险。
func encodeUserRoles(codes []string) []byte {
	if len(codes) == 0 {
		return []byte{}
	}
	return []byte(strings.Join(codes, ","))
}

func decodeUserRoles(raw []byte) ([]string, bool) {
	if len(raw) == 0 {
		return nil, true
	}
	codes := strings.Split(string(raw), ",")
	for _, code := range codes {
		if !validateCode(code) {
			return nil, false
		}
	}
	return codes, true
}

func awaitSingleflight[T any](ctx context.Context, ch <-chan singleflight.Result) (T, error) {
	var zero T
	select {
	case <-ctx.Done():
		return zero, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			if ctx.Err() != nil {
				return zero, ctx.Err()
			}
			return zero, res.Err
		}
		return res.Val.(T), nil
	}
}

type l2Item struct {
	id       string
	cacheKey string
	leased   bool
}

// splitL2Items 拆分待回源 DB 的全部业务 ID 与真正需要申请防脏填租约（MSetNX）的缓存键。
// 设计取舍（Intentional Trade-off）：首包或补查 MGet 已观测到他人持有租约令牌（leased==true）的键不再重复发送必败的 MSetNX，
// 仅加入 ids 回源 DB 并跳过本次缓存回填；极端微秒级窗口内若前序持租方恰好退租而未回填，仅推迟至下一次未命中请求回填，无数据一致性风险。
func splitL2Items(items []l2Item) (leaseKeys, ids []string) {
	leaseKeys = make([]string, 0, len(items))
	ids = make([]string, len(items))
	for i, it := range items {
		if !it.leased {
			leaseKeys = append(leaseKeys, it.cacheKey)
		}
		ids[i] = it.id
	}
	return leaseKeys, ids
}

func (r *Runtime) mgetChecked(ctx context.Context, keys []string) ([][]byte, []bool, error) {
	values, hits, err := r.client.cache.MGet(ctx, keys)
	if err != nil {
		return nil, nil, wrapCacheErr(ctx, err)
	}
	if len(values) != len(keys) || len(hits) != len(keys) {
		return nil, nil, fmt.Errorf("%w: cache MGet length mismatch", ErrCacheUnavailable)
	}
	return values, hits, nil
}

type prefetchedVal struct {
	raw []byte
	hit bool
}

// prefetchedCache 记录首包 MGET 已查询过的 L2 键结果，区分三态：
// 键不存在（含 nil）表示尚未查缓存，需由 resolveL2Cache 补查；
// 键存在且 hit==false 表示首包已确认未命中，直接回源 DB 避免重复查缓存；
// 键存在且 hit==true 表示首包已命中，直接消费。
type prefetchedCache map[string]prefetchedVal

// parseCacheRevision 解析规范的正整数版本号（>= 1，禁止前导零与溢出），避免 "0" 或 "000099" 绕过损坏清理。
func parseCacheRevision(raw []byte) (uint64, bool) {
	if len(raw) == 0 || raw[0] == '0' {
		return 0, false
	}
	rev, err := strz.ParseUint(raw, 10, 64)
	return rev, err == nil && rev > 0
}

// 设计取舍（Intentional Trade-off）：首包仅合并预取 ver:、直传 USER 的 ur: 与直传 ROLE 的 role:，刻意不预取 gr:（不含 USER/ROLE 时退化为单键 GET ver:）。
// 原因：获取 rev 前尚无权威 core.subjectTypes，提前拉取 gr: 需额外维护非权威 hint 与跨阶段预取生命周期；
// 改为在拿到权威 core 并展开用户角色后，按 subjectTypes 过滤并在二阶段单次合包 MGET 统一查待解析的 role: 与 gr:，
// 接受极少数边缘场景（无角色 Qualified USER 或纯非 USER/ROLE 主体）多 1 次 RTT，以换取纯 RBAC 首包零多余 key 与更简短清晰的预取生命周期。
// 适用前提：绝大多数运行时鉴权请求均传入 USER 或 ROLE 主体。
func (r *Runtime) fetchRevisionWithPrefetch(
	ctx context.Context,
	appCode string,
	subjects []Subject,
) (uint64, prefetchedCache, error) {
	if r.client.cache == nil || len(subjects) == 0 {
		rev, err := r.fetchRevision(ctx, appCode)
		return rev, nil, err
	}

	var (
		verKey     string
		urPrefix   string
		rolePrefix string
		keys       []string
	)
	ensureVer := func(remain int) {
		if keys == nil {
			verKey = cacheKeyVersion(appCode)
			keys = make([]string, 1, 1+remain)
			keys[0] = verKey
		}
	}
	for i, sub := range subjects {
		switch sub.Type() {
		case "USER":
			ensureVer(len(subjects) - i)
			if urPrefix == "" {
				urPrefix = cacheKeyUserRolesPrefix(appCode)
			}
			keys = append(keys, urPrefix+sub.Key())
		case "ROLE":
			ensureVer(len(subjects) - i)
			if rolePrefix == "" {
				rolePrefix = cacheKeyRolePrefix(appCode)
			}
			keys = append(keys, rolePrefix+sub.Key())
		}
	}
	if len(keys) == 0 {
		rev, err := r.fetchRevision(ctx, appCode)
		return rev, nil, err
	}
	if len(keys) > 2 {
		// keys[0] 固定为 verKey（与 ur:/role: 前缀天然互斥），仅对 keys[1:] 去重以严格锁定索引 0 位置，不依赖 UniqueInPlace 内部元素顺序。
		keys = keys[:1+len(slicez.UniqueInPlace(keys[1:]))]
	}

	values, hits, err := r.mgetChecked(ctx, keys)
	if err != nil {
		return 0, nil, err
	}

	var (
		rev     uint64
		ok      bool
		corrupt bool
	)
	if hits[0] {
		rev, ok = parseCacheRevision(values[0])
		corrupt = !ok
	}
	if !ok {
		rev, err = r.loadRevisionFromStore(ctx, appCode, verKey, corrupt, values[0])
		if err != nil {
			return 0, nil, err
		}
	}
	prefetched := make(prefetchedCache, len(keys)-1)
	for i := 1; i < len(keys); i++ {
		prefetched[keys[i]] = prefetchedVal{raw: values[i], hit: hits[i]}
	}
	return rev, prefetched, nil
}

func (r *Runtime) fetchRevision(ctx context.Context, appCode string) (uint64, error) {
	if r.client.cache == nil {
		rev, err := r.client.store.GetAppRevision(ctx, appCode)
		if errors.Is(err, ErrNotFound) {
			r.evictLocalCache(appCode)
		}
		return rev, err
	}
	verKey := cacheKeyVersion(appCode)
	raw, ok, err := r.client.cache.Get(ctx, verKey)
	if err != nil {
		return 0, wrapCacheErr(ctx, err)
	}
	corrupt := false
	if ok {
		if rev, valid := parseCacheRevision(raw); valid {
			return rev, nil
		}
		corrupt = true
	}
	return r.loadRevisionFromStore(ctx, appCode, verKey, corrupt, raw)
}

func (r *Runtime) loadRevisionFromStore(ctx context.Context, appCode, verKey string, corrupt bool, corruptRaw []byte) (uint64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	ch := r.flight.DoChan("ver:"+appCode, func() (any, error) {
		loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.loadTimeout)
		defer cancel()

		if corrupt {
			deleteCorruptCacheEntries(loadCtx, r.client, appCode, []corruptCacheEntry{{key: verKey, raw: corruptRaw}})
		}

		rev, err := r.client.store.GetAppRevision(loadCtx, appCode)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				r.evictLocalCache(appCode)
			}
			return uint64(0), err
		}
		if r.client.atomicCache != nil {
			if err := r.client.atomicCache.Publish(loadCtx, verKey, rev); err != nil {
				return uint64(0), wrapBackgroundCacheErr(err)
			}
		} else {
			// 设计取舍（Intentional Trade-off）：未实现 AtomicCache 的基础缓存缺乏 Publish/CAS 原语，
			// 回源直接 Set 并受 r.cacheTTL 兜底（写路径走 Del 失效），并发写后极小窗口允许短期滞后以换取普通 KV 缓存零门槛接入。
			if err := r.client.cache.Set(loadCtx, verKey, []byte(strconv.FormatUint(rev, 10)), r.cacheTTL); err != nil {
				return uint64(0), wrapBackgroundCacheErr(err)
			}
		}
		return rev, nil
	})
	return awaitSingleflight[uint64](ctx, ch)
}

func (r *Runtime) resolveLatestRevision(ctx context.Context, appCode string, observedRev uint64) (uint64, error) {
	latestRev, revErr := r.client.store.GetAppRevision(ctx, appCode)
	if revErr != nil {
		if errors.Is(revErr, ErrNotFound) {
			r.evictLocalCache(appCode)
		}
		return 0, revErr
	}
	if latestRev < observedRev {
		// 缓存中版本高于数据库真实版本（常见于清库重建或回滚后未清理缓存）：
		// 先驱逐本机 L1，再按 CAS 原子删键或普通删键自愈；
		// 删键后直接返回而不回填旧 latestRev，避免与删键前的并发写竞态导致旧版本写入缓存。
		r.evictLocalCache(appCode)
		r.client.emitEvent(EventCacheVersionMismatch, appCode, nil)
		if r.client.cache != nil {
			verKey := cacheKeyVersion(appCode)
			if r.client.atomicCache != nil {
				if err := r.client.atomicCache.MCompareAndDel(ctx, []string{verKey}, []byte(strconv.FormatUint(observedRev, 10))); err != nil {
					return 0, wrapCacheErr(ctx, err)
				}
			} else if err := r.client.cache.Del(ctx, verKey); err != nil {
				return 0, wrapCacheErr(ctx, err)
			}
		}
		return latestRev, nil
	}
	if err := wrapCacheErr(ctx, r.client.publishOrInvalidateVersionRaw(ctx, appCode, latestRev)); err != nil {
		return 0, err
	}
	return latestRev, nil
}

// 设计取舍（Intentional Trade-off）：ur:（用户角色）、role:（角色状态）与 gr:（主体权限）未命中 L2 后直接按调用方 ctx 回源 DB，
// 不做进程内 singleflight 合并（仅应用级低基数的 ver: 与 L1 元数据保留 singleflight）。
// 原因：多应用下用户、角色与主体键基数高，单飞容易引入跨应用锁竞争、Go map 峰值后永不缩容以及脱钩 goroutine 堆积；
// 且三类回源均为索引点查/IN 查询，L2 回填并发一致性已由 acquireCacheLease（MSetNX + MCompareAndSet）独立保障。
// 适用前提：热点公共角色改权或启停失效瞬间允许极短窗口内单机少量并发直查 DB，换取无状态、零内存膨胀与严格跟随调用方 ctx 取消。

type roleState uint8

const (
	roleStateInactive roleState = iota
	roleStateEnabled
	roleStateSuper
)

// encodeRoleState 仅在缓存未命中回源 DB 的慢路径调用，每次返回独立新切片，
// 避免将共享可变底层数组传入外部公开的 Cache 接口引发数据污染或竞态。
func encodeRoleState(state roleState) []byte {
	switch state {
	case roleStateEnabled:
		return []byte{'1'}
	case roleStateSuper:
		return []byte{'2'}
	default:
		return []byte{'0'}
	}
}

func decodeRoleState(raw []byte) (roleState, bool) {
	if len(raw) != 1 {
		return roleStateInactive, false
	}
	switch raw[0] {
	case '0':
		return roleStateInactive, true
	case '1':
		return roleStateEnabled, true
	case '2':
		return roleStateSuper, true
	default:
		return roleStateInactive, false
	}
}

func (r *Runtime) resolveL2Cache(
	ctx context.Context,
	appCode string,
	items []l2Item,
	prefetched prefetchedCache,
	consume func(item l2Item, raw []byte) bool,
) ([]l2Item, error) {
	var (
		toFetch []l2Item
		missing []l2Item
		corrupt []corruptCacheEntry
	)
	hasAtomic := r.client.atomicCache != nil
	handleRaw := func(it l2Item, raw []byte, hit bool) {
		if hit {
			if isLeaseToken(raw) {
				it.leased = hasAtomic
			} else if consume(it, raw) {
				return
			} else {
				corrupt = append(corrupt, corruptCacheEntry{key: it.cacheKey, raw: raw})
			}
		}
		missing = append(missing, it)
	}

	if len(prefetched) == 0 {
		toFetch = items
	} else {
		for _, it := range items {
			if pv, ok := prefetched[it.cacheKey]; ok {
				// 首包已查询：hit==false 直接落入 missing 回源 DB，不会再发一次 MGET。
				handleRaw(it, pv.raw, pv.hit)
			} else {
				toFetch = append(toFetch, it)
			}
		}
	}
	if len(toFetch) > 0 {
		keys := make([]string, len(toFetch))
		for i, it := range toFetch {
			keys[i] = it.cacheKey
		}
		values, hits, err := r.mgetChecked(ctx, keys)
		if err != nil {
			return nil, err
		}
		for i, it := range toFetch {
			handleRaw(it, values[i], hits[i])
		}
	}
	deleteCorruptCacheEntries(ctx, r.client, appCode, corrupt)
	return missing, nil
}

func (r *Runtime) loadUsersRoles(
	ctx context.Context,
	appCode, urPrefix string,
	userIDs []string,
	prefetched prefetchedCache,
) (map[string][]string, error) {
	if len(userIDs) == 0 {
		return nil, nil
	}
	if r.client.cache == nil {
		return r.loadUsersRolesFromStore(ctx, appCode, userIDs)
	}

	items := make([]l2Item, len(userIDs))
	for i, uid := range userIDs {
		items[i] = l2Item{id: uid, cacheKey: urPrefix + uid}
	}
	result := make(map[string][]string, len(userIDs))
	missing, err := r.resolveL2Cache(ctx, appCode, items, prefetched, func(it l2Item, raw []byte) bool {
		codes, valid := decodeUserRoles(raw)
		if valid {
			result[it.id] = codes
		}
		return valid
	})
	if err != nil || len(missing) == 0 {
		return result, err
	}

	missingCacheKeys, missingIDs := splitL2Items(missing)
	lease, err := acquireCacheLease(ctx, r.client, appCode, missingCacheKeys, r.leaseTTL)
	if err != nil {
		return nil, err
	}
	defer lease.release(ctx)

	byUser, err := r.loadUsersRolesFromStore(ctx, appCode, missingIDs)
	if err != nil {
		return nil, err
	}
	var toSet map[string][]byte
	for _, it := range missing {
		if lease.shouldWrite(it.cacheKey) {
			if toSet == nil {
				toSet = make(map[string][]byte, len(missingCacheKeys))
			}
			toSet[it.cacheKey] = encodeUserRoles(byUser[it.id])
		}
	}
	if err := lease.commit(ctx, r.client.cache, toSet, r.cacheTTL, true); err != nil {
		return nil, err
	}
	maps.Copy(result, byUser)
	return result, nil
}

func (r *Runtime) loadUsersRolesFromStore(ctx context.Context, appCode string, userIDs []string) (map[string][]string, error) {
	if len(userIDs) == 1 {
		codes, err := r.client.store.ListUserRoleCodes(ctx, appCode, userIDs[0])
		if err != nil {
			return nil, err
		}
		return map[string][]string{userIDs[0]: codes}, nil
	}
	return r.client.store.ListUsersRoleCodes(ctx, appCode, userIDs)
}

func (r *Runtime) loadRoleStates(
	ctx context.Context,
	appCode, rolePrefix string,
	roleCodes []string,
	prefetched prefetchedCache,
) (map[string]roleState, error) {
	if len(roleCodes) == 0 {
		return nil, nil
	}
	if r.client.cache == nil {
		return r.loadRoleStatesFromStore(ctx, appCode, roleCodes)
	}

	items := make([]l2Item, len(roleCodes))
	for i, code := range roleCodes {
		items[i] = l2Item{id: code, cacheKey: rolePrefix + code}
	}
	result := make(map[string]roleState, len(roleCodes))
	missing, err := r.resolveL2Cache(ctx, appCode, items, prefetched, func(it l2Item, raw []byte) bool {
		state, valid := decodeRoleState(raw)
		if valid {
			result[it.id] = state
		}
		return valid
	})
	if err != nil || len(missing) == 0 {
		return result, err
	}

	missingCacheKeys, missingCodes := splitL2Items(missing)
	lease, err := acquireCacheLease(ctx, r.client, appCode, missingCacheKeys, r.leaseTTL)
	if err != nil {
		return nil, err
	}
	defer lease.release(ctx)

	byRole, err := r.loadRoleStatesFromStore(ctx, appCode, missingCodes)
	if err != nil {
		return nil, err
	}
	var toSet map[string][]byte
	for _, it := range missing {
		if lease.shouldWrite(it.cacheKey) {
			if toSet == nil {
				toSet = make(map[string][]byte, len(missingCacheKeys))
			}
			toSet[it.cacheKey] = encodeRoleState(byRole[it.id])
		}
	}
	if err := lease.commit(ctx, r.client.cache, toSet, r.cacheTTL, true); err != nil {
		return nil, err
	}
	maps.Copy(result, byRole)
	return result, nil
}

func (r *Runtime) loadRoleStatesFromStore(ctx context.Context, appCode string, roleCodes []string) (map[string]roleState, error) {
	rows, err := r.client.store.ListRolesByCodes(ctx, appCode, roleCodes)
	if err != nil {
		return nil, err
	}
	loaded := make(map[string]roleState, len(roleCodes))
	for _, code := range roleCodes {
		loaded[code] = roleStateInactive
	}
	for _, row := range rows {
		if row.Status != Enabled {
			continue
		}
		if row.IsSuper {
			loaded[row.RoleCode] = roleStateSuper
		} else {
			loaded[row.RoleCode] = roleStateEnabled
		}
	}
	return loaded, nil
}

// prefetchL2Keys 批量预取指定 L2 键并原地合并写入 base（调用方须独占 base 所有权）。
func (r *Runtime) prefetchL2Keys(ctx context.Context, keys []string, base prefetchedCache) (prefetchedCache, error) {
	if len(keys) == 0 {
		return base, nil
	}
	values, hits, err := r.mgetChecked(ctx, keys)
	if err != nil {
		return nil, err
	}
	if base == nil {
		base = make(prefetchedCache, len(keys))
	}
	for i, key := range keys {
		base[key] = prefetchedVal{raw: values[i], hit: hits[i]}
	}
	return base, nil
}

func (r *Runtime) loadSubjectsPerms(
	ctx context.Context,
	appCode, grPrefix string,
	subjects []resolvedSubject,
	active bitmap.Bitmap,
	prefetched prefetchedCache,
) (map[string]bitmap.SubjectPerms, error) {
	if len(subjects) == 0 {
		return nil, nil
	}
	if r.client.cache == nil {
		keys := resolvedSubjectKeys(subjects)
		result, err := r.loadSubjectsPermsFromStore(ctx, appCode, keys)
		if err != nil {
			return nil, err
		}
		for subStr, perms := range result {
			perms.Allow.Mask(active)
			result[subStr] = perms
		}
		return result, nil
	}

	items := make([]l2Item, len(subjects))
	for i, rs := range subjects {
		items[i] = l2Item{id: rs.key, cacheKey: grPrefix + rs.key}
	}
	result := make(map[string]bitmap.SubjectPerms, len(subjects))
	missing, err := r.resolveL2Cache(ctx, appCode, items, prefetched, func(it l2Item, raw []byte) bool {
		perms, err := bitmap.Decode(raw)
		if err != nil {
			return false
		}
		perms.Allow.Mask(active)
		result[it.id] = perms
		return true
	})
	if err != nil || len(missing) == 0 {
		return result, err
	}

	missingCacheKeys, missingKeys := splitL2Items(missing)
	lease, err := acquireCacheLease(ctx, r.client, appCode, missingCacheKeys, r.leaseTTL)
	if err != nil {
		return nil, err
	}
	defer lease.release(ctx)

	bySub, err := r.loadSubjectsPermsFromStore(ctx, appCode, missingKeys)
	if err != nil {
		return nil, err
	}
	var toSet map[string][]byte
	for _, it := range missing {
		perms := bySub[it.id]
		if len(perms.Deny) > 1 {
			slices.Sort(perms.Deny)
			bySub[it.id] = perms
		}
		if lease.shouldWrite(it.cacheKey) {
			if toSet == nil {
				toSet = make(map[string][]byte, len(missingCacheKeys))
			}
			toSet[it.cacheKey] = bitmap.Encode(perms)
		}
	}
	if err := lease.commit(ctx, r.client.cache, toSet, r.cacheTTL, false); err != nil {
		return nil, err
	}
	for subStr, perms := range bySub {
		perms.Allow.Mask(active)
		result[subStr] = perms
	}
	return result, nil
}

func (r *Runtime) loadSubjectsPermsFromStore(ctx context.Context, appCode string, subjectKeys []string) (map[string]bitmap.SubjectPerms, error) {
	rows, err := r.client.store.ListSubjectsGrantUIDs(ctx, appCode, subjectKeys)
	if err != nil {
		return nil, err
	}
	loaded := make(map[string]bitmap.SubjectPerms, len(subjectKeys))
	for _, row := range rows {
		if row.PermUID > bitmap.MaxPermUID {
			return nil, fmt.Errorf("%w: %w", ErrInvalid, bitmap.ErrUIDOutOfRange)
		}
		perms := loaded[row.Subject]
		switch row.Effect {
		case Allow:
			if err := perms.Allow.Set(row.PermUID); err != nil {
				return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
			}
		case Deny:
			perms.Deny = append(perms.Deny, row.PermUID)
		}
		loaded[row.Subject] = perms
	}
	return loaded, nil
}
