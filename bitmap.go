package perm

import (
	"encoding/binary"
	"fmt"
	"sort"
)

type bitmap []byte

func (b bitmap) has(uid uint64) bool { return uid/8 < uint64(len(b)) && b[uid/8]&(1<<(uid%8)) != 0 }
func (b *bitmap) set(uid uint64) {
	n := int(uid/8) + 1
	if n > len(*b) {
		*b = append(*b, make([]byte, n-len(*b))...)
	}
	(*b)[uid/8] |= 1 << (uid % 8)
}

type subjectPerms struct {
	allow bitmap
	deny  []uint64
}

func encodePerms(p subjectPerms) []byte {
	b := binary.AppendUvarint(nil, uint64(len(p.allow)))
	b = append(b, p.allow...)
	b = binary.AppendUvarint(b, uint64(len(p.deny)))
	for _, id := range p.deny {
		b = binary.AppendUvarint(b, id)
	}
	return b
}
func decodePerms(b []byte, maxUID uint64) (subjectPerms, error) {
	bad := fmt.Errorf("perm: corrupt permission bitmap")
	read := func() (uint64, bool) {
		n, k := binary.Uvarint(b)
		if k <= 0 {
			return 0, false
		}
		b = b[k:]
		return n, true
	}
	n, ok := read()
	if !ok || n > uint64(len(b)) || n > maxUID/8+1 {
		return subjectPerms{}, bad
	}
	p := subjectPerms{allow: append(bitmap(nil), b[:int(n)]...)}
	b = b[int(n):]
	n, ok = read()
	if !ok || n > uint64(len(b)) {
		return subjectPerms{}, bad
	}
	for range n {
		id, ok := read()
		if !ok || id >= maxUID {
			return subjectPerms{}, bad
		}
		p.deny = append(p.deny, id)
	}
	if len(b) > 0 {
		return subjectPerms{}, bad
	}
	return p, nil
}
func sortedKeys[V any](m map[string]V) []string {
	a := make([]string, 0, len(m))
	for k := range m {
		a = append(a, k)
	}
	sort.Strings(a)
	return a
}
