package rediscache_test

import (
	"context"
	"fmt"
	"math"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/welllog/perm"
	"github.com/welllog/perm/rediscache"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

var (
	_ perm.Cache       = (*rediscache.Cache)(nil)
	_ perm.AtomicCache = (*rediscache.Cache)(nil)
)

type pipelineOnlyClient struct {
	redis.UniversalClient
}

type failOnCommandHook struct {
	called int
}

func (h *failOnCommandHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h *failOnCommandHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		h.called++
		return fmt.Errorf("unexpected redis command executed: %s", cmd.FullName())
	}
}
func (h *failOnCommandHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		h.called += len(cmds)
		return fmt.Errorf("unexpected redis pipeline executed (%d cmds)", len(cmds))
	}
}

func TestNewPanicsOnNilClient(t *testing.T) {
	require.PanicsWithValue(t, "rediscache: nil redis client", func() {
		rediscache.New(nil, "perm:")
	})
}

func TestNegativeTTLValidation(t *testing.T) {
	ctx := context.Background()
	rdb := redis.NewClient(&redis.Options{Addr: "127.0.0.1:0"})
	t.Cleanup(func() { _ = rdb.Close() })
	hook := &failOnCommandHook{}
	rdb.AddHook(hook)

	cache := rediscache.New(rdb, "test:neg:")
	negTTLs := []time.Duration{
		redis.KeepTTL, // -1 (time.Duration(-1))
		-100 * time.Microsecond,
		-time.Second,
	}

	for _, badTTL := range negTTLs {
		err := cache.Set(ctx, "k1", []byte("v1"), badTTL)
		require.ErrorIs(t, err, perm.ErrInvalid, "Set ttl=%v", badTTL)
		require.Contains(t, err.Error(), "negative ttl")

		err = cache.MSet(ctx, nil, badTTL)
		require.ErrorIs(t, err, perm.ErrInvalid, "MSet(nil) ttl=%v", badTTL)
		err = cache.MSet(ctx, map[string][]byte{}, badTTL)
		require.ErrorIs(t, err, perm.ErrInvalid, "MSet(empty) ttl=%v", badTTL)
		err = cache.MSet(ctx, map[string][]byte{"k1": []byte("v1"), "k2": []byte("v2")}, badTTL)
		require.ErrorIs(t, err, perm.ErrInvalid, "MSet(items) ttl=%v", badTTL)

		acq, err := cache.MSetNX(ctx, nil, []byte("tok"), badTTL)
		require.ErrorIs(t, err, perm.ErrInvalid, "MSetNX(nil) ttl=%v", badTTL)
		require.Nil(t, acq)
		acq, err = cache.MSetNX(ctx, []string{}, []byte("tok"), badTTL)
		require.ErrorIs(t, err, perm.ErrInvalid, "MSetNX(empty) ttl=%v", badTTL)
		require.Nil(t, acq)
		acq, err = cache.MSetNX(ctx, []string{"k1", "k2"}, []byte("tok"), badTTL)
		require.ErrorIs(t, err, perm.ErrInvalid, "MSetNX(keys) ttl=%v", badTTL)
		require.Nil(t, acq)

		err = cache.MCompareAndSet(ctx, nil, []byte("tok"), badTTL)
		require.ErrorIs(t, err, perm.ErrInvalid, "MCompareAndSet(nil) ttl=%v", badTTL)
		err = cache.MCompareAndSet(ctx, map[string][]byte{}, []byte("tok"), badTTL)
		require.ErrorIs(t, err, perm.ErrInvalid, "MCompareAndSet(empty) ttl=%v", badTTL)
		err = cache.MCompareAndSet(ctx, map[string][]byte{"k1": []byte("v1")}, []byte("tok"), badTTL)
		require.ErrorIs(t, err, perm.ErrInvalid, "MCompareAndSet(items) ttl=%v", badTTL)
	}

	require.NoError(t, cache.MSet(ctx, nil, 0))
	require.NoError(t, cache.MSet(ctx, nil, 100*time.Microsecond))
	acq, err := cache.MSetNX(ctx, nil, []byte("tok"), 0)
	require.NoError(t, err)
	require.Nil(t, acq)
	require.NoError(t, cache.MCompareAndSet(ctx, nil, []byte("tok"), 0))
	require.Zero(t, hook.called, "fail-fast validation and empty no-ops must not send Redis commands")
}

func TestRedisContract(t *testing.T) {
	binary, err := exec.LookPath("redis-server")
	if err != nil {
		t.Skip("redis-server is not installed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	sock := filepath.Join(t.TempDir(), "redis.sock")
	cmd := exec.CommandContext(ctx, binary, "--port", "0", "--unixsocket", sock, "--save", "", "--appendonly", "no")
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { cancel(); _ = cmd.Wait() })

	rdb := redis.NewClient(&redis.Options{Network: "unix", Addr: sock, DialTimeout: time.Second})
	t.Cleanup(func() { _ = rdb.Close() })
	deadline := time.Now().Add(5 * time.Second)
	for {
		err = rdb.Ping(ctx).Err()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	modes := []struct {
		name   string
		client redis.UniversalClient
		prefix string
	}{
		{name: "native_multi_key", client: rdb, prefix: "test:native:"},
		{name: "pipeline_fallback", client: pipelineOnlyClient{UniversalClient: rdb}, prefix: "test:pipe:"},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			runRedisContract(t, ctx, rdb, rediscache.New(mode.client, mode.prefix), mode.prefix)
		})
	}
}

func runRedisContract(t *testing.T, ctx context.Context, rdb *redis.Client, cache *rediscache.Cache, prefix string) {
	t.Helper()

	_, ok, err := cache.Get(ctx, "missing")
	require.NoError(t, err)
	require.False(t, ok)

	require.NoError(t, cache.Set(ctx, "empty", []byte{}, time.Minute))
	b, ok, err := cache.Get(ctx, "empty")
	require.NoError(t, err)
	require.True(t, ok)
	require.Empty(t, b)

	vals, hits, err := cache.MGet(ctx, nil)
	require.NoError(t, err)
	require.Empty(t, vals)
	require.Empty(t, hits)

	require.NoError(t, cache.Set(ctx, "k1", []byte("v1"), time.Minute))
	vals, hits, err = cache.MGet(ctx, []string{"k1", "empty", "missing"})
	require.NoError(t, err)
	require.Equal(t, []bool{true, true, false}, hits)
	require.Equal(t, []byte("v1"), vals[0])
	require.Empty(t, vals[1])
	require.Nil(t, vals[2])

	manyKeys := make([]string, 550)
	for i := range manyKeys {
		manyKeys[i] = fmt.Sprintf("bulk:%d", i)
		if i%2 == 0 {
			require.NoError(t, cache.Set(ctx, manyKeys[i], fmt.Appendf(nil, "val-%d", i), time.Minute))
		}
	}
	vals, hits, err = cache.MGet(ctx, manyKeys)
	require.NoError(t, err)
	require.Len(t, vals, 550)
	require.True(t, hits[0])
	require.Equal(t, []byte("val-0"), vals[0])
	require.False(t, hits[1])
	require.True(t, hits[548])
	require.Equal(t, []byte("val-548"), vals[548])

	require.NoError(t, cache.Del(ctx))
	require.NoError(t, cache.Del(ctx, "k1"))
	_, ok, err = cache.Get(ctx, "k1")
	require.NoError(t, err)
	require.False(t, ok)

	require.NoError(t, cache.Del(ctx, manyKeys...))
	vals, hits, err = cache.MGet(ctx, manyKeys)
	require.NoError(t, err)
	for _, hit := range hits {
		require.False(t, hit)
	}
	_ = vals

	require.NoError(t, cache.MSet(ctx, nil, time.Minute))
	require.NoError(t, cache.MSet(ctx, map[string][]byte{"ms1": []byte("mv1")}, time.Minute))
	b, ok, err = cache.Get(ctx, "ms1")
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, []byte("mv1"), b)

	bulkItems := make(map[string][]byte, 550)
	bulkKeys := make([]string, 550)
	for i := range bulkKeys {
		k := fmt.Sprintf("mset:%d", i)
		bulkKeys[i] = k
		bulkItems[k] = fmt.Appendf(nil, "mval-%d", i)
	}
	require.NoError(t, cache.MSet(ctx, bulkItems, time.Minute))
	vals, hits, err = cache.MGet(ctx, bulkKeys)
	require.NoError(t, err)
	require.True(t, hits[0])
	require.Equal(t, []byte("mval-0"), vals[0])
	require.True(t, hits[549])
	require.Equal(t, []byte("mval-549"), vals[549])

	require.NoError(t, rdb.Set(ctx, prefix+"version", "corrupt-very-long-string", 0).Err())
	require.NoError(t, cache.Publish(ctx, "version", 2))
	b, ok, err = cache.Get(ctx, "version")
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, "2", string(b))

	require.NoError(t, rdb.Set(ctx, prefix+"version", "00009", 0).Err())
	require.NoError(t, cache.Publish(ctx, "version", 3))
	b, ok, err = cache.Get(ctx, "version")
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, "3", string(b))

	for _, corrupt := range []string{"0", "18446744073709551616", "999999999999999999999"} {
		require.NoError(t, rdb.Set(ctx, prefix+"version", corrupt, 0).Err())
		require.NoError(t, cache.Publish(ctx, "version", 4))
		b, ok, err = cache.Get(ctx, "version")
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, "4", string(b), "corrupt=%s", corrupt)
	}

	for _, rev := range []uint64{10, 1, 9, 11, math.MaxUint64, math.MaxUint64 - 1} {
		require.NoError(t, cache.Publish(ctx, "version", rev))
	}
	b, ok, err = cache.Get(ctx, "version")
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, strconv.FormatUint(math.MaxUint64, 10), string(b))
	ttl, err := rdb.TTL(ctx, prefix+"version").Result()
	require.NoError(t, err)
	require.Greater(t, ttl, 23*time.Hour)
	require.LessOrEqual(t, ttl, 24*time.Hour)

	require.NoError(t, cache.Set(ctx, "noexpire", []byte("forever"), 0))
	noExpTTL, err := rdb.TTL(ctx, prefix+"noexpire").Result()
	require.NoError(t, err)
	require.Equal(t, time.Duration(-1), noExpTTL)

	for _, badTTL := range []time.Duration{redis.KeepTTL, -100 * time.Microsecond, -time.Second} {
		require.ErrorIs(t, cache.Set(ctx, "neg_key", []byte("bad"), badTTL), perm.ErrInvalid)
		require.ErrorIs(t, cache.MSet(ctx, nil, badTTL), perm.ErrInvalid)
		require.ErrorIs(t, cache.MSet(ctx, map[string][]byte{"neg_key": []byte("bad")}, badTTL), perm.ErrInvalid)
		_, nxErr := cache.MSetNX(ctx, nil, []byte("bad"), badTTL)
		require.ErrorIs(t, nxErr, perm.ErrInvalid)
		_, nxErr = cache.MSetNX(ctx, []string{"neg_key"}, []byte("bad"), badTTL)
		require.ErrorIs(t, nxErr, perm.ErrInvalid)
		require.ErrorIs(t, cache.MCompareAndSet(ctx, nil, []byte("forever"), badTTL), perm.ErrInvalid)
		require.ErrorIs(t, cache.MCompareAndSet(ctx, map[string][]byte{"noexpire": []byte("bad")}, []byte("forever"), badTTL), perm.ErrInvalid)
	}
	_, negHit, err := cache.Get(ctx, "neg_key")
	require.NoError(t, err)
	require.False(t, negHit)
	b, ok, err = cache.Get(ctx, "noexpire")
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, []byte("forever"), b)

	require.NoError(t, cache.Set(ctx, "subms", []byte("ok"), 100*time.Microsecond))
	require.NoError(t, cache.Set(ctx, "expiring", []byte("x"), time.Minute))
	require.NoError(t, rdb.PExpire(ctx, prefix+"expiring", time.Millisecond).Err())
	require.Eventually(t, func() bool {
		_, hit, getErr := cache.Get(ctx, "expiring")
		return getErr == nil && !hit
	}, time.Second, 5*time.Millisecond)

	token1 := []byte("lease-token-1")
	token2 := []byte("lease-token-2")
	acq, err := cache.MSetNX(ctx, []string{"l1"}, token1, time.Minute)
	require.NoError(t, err)
	require.Equal(t, []bool{true}, acq)
	acq, err = cache.MSetNX(ctx, []string{"l1"}, token2, time.Minute)
	require.NoError(t, err)
	require.Equal(t, []bool{false}, acq)

	require.NoError(t, cache.MCompareAndSet(ctx, map[string][]byte{"l1": []byte("wrong")}, token2, time.Minute))
	b, ok, err = cache.Get(ctx, "l1")
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, token1, b)

	require.NoError(t, cache.MCompareAndSet(ctx, map[string][]byte{"l1": []byte("real-val")}, token1, time.Minute))
	b, ok, err = cache.Get(ctx, "l1")
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, []byte("real-val"), b)

	acq, err = cache.MSetNX(ctx, []string{"l2"}, token1, time.Minute)
	require.NoError(t, err)
	require.Equal(t, []bool{true}, acq)
	require.NoError(t, cache.MCompareAndDel(ctx, []string{"l2"}, token2))
	_, ok, err = cache.Get(ctx, "l2")
	require.NoError(t, err)
	require.True(t, ok)
	require.NoError(t, cache.MCompareAndDel(ctx, []string{"l2"}, token1))
	_, ok, err = cache.Get(ctx, "l2")
	require.NoError(t, err)
	require.False(t, ok)

	acq, err = cache.MSetNX(ctx, []string{"l_empty"}, token1, time.Minute)
	require.NoError(t, err)
	require.Equal(t, []bool{true}, acq)
	require.NoError(t, cache.MCompareAndSet(ctx, map[string][]byte{"l_empty": {}}, token1, time.Minute))
	b, ok, err = cache.Get(ctx, "l_empty")
	require.NoError(t, err)
	require.True(t, ok)
	require.Empty(t, b)
	vals, hits, err = cache.MGet(ctx, []string{"l_empty", "l_empty_missing"})
	require.NoError(t, err)
	require.Equal(t, []bool{true, false}, hits)
	require.Empty(t, vals[0])
	require.Nil(t, vals[1])
	require.NoError(t, cache.MCompareAndDel(ctx, []string{"l_empty"}, []byte("not-empty")))
	_, ok, err = cache.Get(ctx, "l_empty")
	require.NoError(t, err)
	require.True(t, ok)
	require.NoError(t, cache.MCompareAndDel(ctx, []string{"l_empty"}, []byte{}))
	_, ok, err = cache.Get(ctx, "l_empty")
	require.NoError(t, err)
	require.False(t, ok)

	leaseKeys := make([]string, 550)
	leaseVals := make(map[string][]byte, 550)
	for i := range leaseKeys {
		k := fmt.Sprintf("lease-bulk:%d", i)
		leaseKeys[i] = k
		leaseVals[k] = fmt.Appendf(nil, "lv-%d", i)
	}
	require.NoError(t, cache.Set(ctx, leaseKeys[0], []byte("preexisting"), time.Minute))
	acq, err = cache.MSetNX(ctx, leaseKeys, token1, time.Minute)
	require.NoError(t, err)
	require.Len(t, acq, 550)
	require.False(t, acq[0])
	require.True(t, acq[1])
	require.True(t, acq[549])

	require.NoError(t, rdb.ScriptFlush(ctx).Err())
	require.NoError(t, cache.MCompareAndSet(ctx, leaseVals, token1, time.Minute))
	vals, hits, err = cache.MGet(ctx, []string{leaseKeys[0], leaseKeys[1], leaseKeys[549]})
	require.NoError(t, err)
	require.Equal(t, []bool{true, true, true}, hits)
	require.Equal(t, []byte("preexisting"), vals[0])
	require.Equal(t, []byte("lv-1"), vals[1])
	require.Equal(t, []byte("lv-549"), vals[2])

	delBulkKeys := make([]string, 550)
	for i := range delBulkKeys {
		delBulkKeys[i] = fmt.Sprintf("lease-del:%d", i)
	}
	acq, err = cache.MSetNX(ctx, delBulkKeys, token2, time.Minute)
	require.NoError(t, err)
	require.True(t, acq[0])
	require.True(t, acq[549])
	require.NoError(t, rdb.ScriptFlush(ctx).Err())
	require.NoError(t, cache.MCompareAndDel(ctx, delBulkKeys, token2))
	_, hits, err = cache.MGet(ctx, []string{delBulkKeys[0], delBulkKeys[549]})
	require.NoError(t, err)
	require.Equal(t, []bool{false, false}, hits)
}
