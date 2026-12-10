package rediscache

import (
	"errors"
	"testing"

	"github.com/redis/go-redis/v9"
)

// fakeRedisError 模拟服务端返回的 Redis 错误（实现 redis.Error），用于覆盖原始 NOSCRIPT 文本分支。
type fakeRedisError string

func (e fakeRedisError) Error() string { return string(e) }
func (fakeRedisError) RedisError()     {}

// 回归：批量 Pipeline 返回的原始 NOSCRIPT（含 KVRocks 的 "ERR " 前缀）也必须回退到 EVAL，而非直接报错。
func TestIsNoScriptErrRecognizesRawAndPrefixedNoScript(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"go-redis normalized", redis.ErrNoScript, true},
		{"raw server NOSCRIPT", fakeRedisError("NOSCRIPT No matching script. Please use EVAL."), true},
		{"KVRocks ERR-prefixed NOSCRIPT", fakeRedisError("ERR NOSCRIPT No matching script. Please use EVAL."), true},
		{"other redis error", fakeRedisError("ERR unknown command"), false},
		{"non-redis error with same text", errors.New("NOSCRIPT No matching script. Please use EVAL."), false},
	}
	for _, tc := range cases {
		if got := isNoScriptErr(tc.err); got != tc.want {
			t.Errorf("%s: isNoScriptErr(%v) = %v, want %v", tc.name, tc.err, got, tc.want)
		}
	}
}
