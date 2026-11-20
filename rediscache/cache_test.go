package rediscache_test

import (
	"context"
	"math"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/welllog/perm/rediscache"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestRedisContract(t *testing.T) {
	binary, e := exec.LookPath("redis-server")
	if e != nil {
		t.Skip("redis-server is not installed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	sock := filepath.Join(t.TempDir(), "redis.sock")
	cmd := exec.CommandContext(ctx, binary, "--port", "0", "--unixsocket", sock, "--save", "", "--appendonly", "no")
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { cancel(); cmd.Wait() })
	rdb := redis.NewClient(&redis.Options{Network: "unix", Addr: sock, DialTimeout: time.Second})
	t.Cleanup(func() { rdb.Close() })
	deadline := time.Now().Add(5 * time.Second)
	for {
		e = rdb.Ping(ctx).Err()
		if e == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(e)
		}
		time.Sleep(10 * time.Millisecond)
	}
	cache := rediscache.New(rdb, "test:")
	_, ok, e := cache.Get(ctx, "missing")
	require.NoError(t, e)
	require.False(t, ok)
	require.NoError(t, cache.Set(ctx, "empty", []byte{}, time.Minute))
	b, ok, e := cache.Get(ctx, "empty")
	require.NoError(t, e)
	require.True(t, ok)
	require.Empty(t, b)
	for _, rev := range []uint64{10, 1, 9, 11, math.MaxUint64, math.MaxUint64 - 1} {
		require.NoError(t, cache.Publish(ctx, "version", rev))
	}
	b, ok, e = cache.Get(ctx, "version")
	require.NoError(t, e)
	require.True(t, ok)
	require.Equal(t, strconv.FormatUint(math.MaxUint64, 10), string(b))
	ttl, e := rdb.TTL(ctx, "test:version").Result()
	require.NoError(t, e)
	require.Equal(t, time.Duration(-1), ttl)
	require.NoError(t, cache.Set(ctx, "expiring", []byte("x"), time.Minute))
	require.NoError(t, rdb.PExpire(ctx, "test:expiring", time.Millisecond).Err())
	require.Eventually(t, func() bool { _, ok, e := cache.Get(ctx, "expiring"); return e == nil && !ok }, time.Second, 5*time.Millisecond)
}
