package perm

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestBitmapRoundtrip(t *testing.T) {
	p := subjectPerms{deny: []uint64{1, 128, 1000}}
	for _, uid := range []uint64{0, 7, 8, 127, 999} {
		p.allow.set(uid)
	}
	b := encodePerms(p)
	q, e := decodePerms(b, 1001)
	require.NoError(t, e)
	require.Equal(t, p, q)
	for _, uid := range []uint64{0, 7, 8, 127, 999} {
		require.True(t, q.allow.has(uid))
	}
	for _, uid := range []uint64{1, 1000, 9000} {
		require.False(t, q.allow.has(uid))
	}
	q.allow[0] = 0
	require.False(t, bytes.Equal(q.allow, p.allow))
	empty, e := decodePerms(encodePerms(subjectPerms{}), 0)
	require.NoError(t, e)
	require.Empty(t, empty.allow)
	require.Empty(t, empty.deny)
}
func TestCorruptBitmap(t *testing.T) {
	for _, b := range [][]byte{nil, {255}, {2, 0}, {0, 1}, {0, 0, 1}, {0, 1, 200, 1}, {255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255}} {
		_, e := decodePerms(b, 128)
		require.Error(t, e)
	}
}
func FuzzDecodePerms(f *testing.F) {
	f.Add([]byte{0, 0})
	f.Add([]byte{1, 255, 0})
	f.Add([]byte{0, 1, 127})
	f.Fuzz(func(t *testing.T, b []byte) {
		p, e := decodePerms(b, 4096)
		if e != nil {
			return
		}
		q, e := decodePerms(encodePerms(p), 4096)
		if e != nil || !bytes.Equal(p.allow, q.allow) {
			t.Fatal("roundtrip failed")
		}
	})
}
