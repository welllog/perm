// Package bitmap 实现主体权限位图与 varint 编解码。
package bitmap

import (
	"encoding/binary"
	"errors"
)

const (
	maxBitmapBytes = 1 << 20
	// MaxPermUID 表示位图支持的最大紧凑权限 UID（与 maxBitmapBytes = 1 MiB 严格对齐）。
	MaxPermUID uint64 = maxBitmapBytes*8 - 1
)

// ErrCorrupt 表示位图或反序列化数据损坏。
var ErrCorrupt = errors.New("perm: corrupt permission bitmap")

// ErrUIDOutOfRange 表示权限 UID 超出位图支持上限。
var ErrUIDOutOfRange = errors.New("perm: perm_uid out of range")

// Bitmap 以紧凑位数组记录权限 UID 授权集合。
type Bitmap []byte

// Has 判断指定权限 UID 是否置位。
func (b Bitmap) Has(uid uint64) bool {
	byteIdx := uid / 8
	return byteIdx < uint64(len(b)) && b[byteIdx]&(1<<(uid%8)) != 0
}

// Set 将指定权限 UID 置位，按需扩容；若 uid 超出 MaxPermUID 则返回 ErrUIDOutOfRange。
func (b *Bitmap) Set(uid uint64) error {
	if uid > MaxPermUID {
		return ErrUIDOutOfRange
	}
	needed := int(uid/8) + 1
	if needed > len(*b) {
		*b = append(*b, make([]byte, needed-len(*b))...)
	}
	(*b)[uid/8] |= 1 << (uid % 8)
	return nil
}

// Unset 将指定权限 UID 清零；若 uid 超出当前位图长度则无操作。
func (b Bitmap) Unset(uid uint64) {
	byteIdx := uid / 8
	if byteIdx < uint64(len(b)) {
		b[byteIdx] &^= 1 << (uid % 8)
	}
}

// Clear 批量将指定权限 UID 列表清零；超出当前位图长度的 UID 自动忽略。
func (b Bitmap) Clear(uids ...uint64) {
	for _, uid := range uids {
		b.Unset(uid)
	}
}

// Or 将 other 位图按位或合并到当前位图，按需扩容。
func (b *Bitmap) Or(other Bitmap) {
	if len(other) > len(*b) {
		*b = append(*b, make([]byte, len(other)-len(*b))...)
	}
	dst := *b
	for i, v := range other {
		dst[i] |= v
	}
}

// Mask 按 active 位图原地过滤当前位图，未启用或超出范围的位一律清零。
func (b Bitmap) Mask(active Bitmap) {
	n := min(len(b), len(active))
	for i := range n {
		b[i] &= active[i]
	}
	clear(b[n:])
}

// SubjectPerms 表示单个主体编码后的允许位图与拒绝 UID 列表。
type SubjectPerms struct {
	Allow Bitmap
	Deny  []uint64
}

// Encode 将 SubjectPerms 序列化为紧凑二进制切片，并裁剪 Allow 尾部全 0 字节。
func Encode(perms SubjectPerms) []byte {
	allow := perms.Allow
	for len(allow) > 0 && allow[len(allow)-1] == 0 {
		allow = allow[:len(allow)-1]
	}
	buf := make([]byte, 0, 2*binary.MaxVarintLen64+len(allow)+len(perms.Deny)*binary.MaxVarintLen64)
	buf = binary.AppendUvarint(buf, uint64(len(allow)))
	buf = append(buf, allow...)
	buf = binary.AppendUvarint(buf, uint64(len(perms.Deny)))
	for _, uid := range perms.Deny {
		buf = binary.AppendUvarint(buf, uid)
	}
	return buf
}

// Decode 从二进制切片还原 SubjectPerms，并校验长度与尾部完整性。
func Decode(raw []byte) (SubjectPerms, error) {
	readUvarint := func() (uint64, bool) {
		val, width := binary.Uvarint(raw)
		if width <= 0 {
			return 0, false
		}
		raw = raw[width:]
		return val, true
	}

	allowLen, ok := readUvarint()
	if !ok || allowLen > maxBitmapBytes || allowLen > uint64(len(raw)) {
		return SubjectPerms{}, ErrCorrupt
	}
	perms := SubjectPerms{
		Allow: append(Bitmap(nil), raw[:int(allowLen)]...),
	}
	raw = raw[int(allowLen):]

	denyCount, ok := readUvarint()
	if !ok || denyCount > uint64(len(raw)) {
		return SubjectPerms{}, ErrCorrupt
	}
	if denyCount > 0 {
		perms.Deny = make([]uint64, 0, denyCount)
	}
	for range denyCount {
		uid, ok := readUvarint()
		if !ok || uid > MaxPermUID {
			return SubjectPerms{}, ErrCorrupt
		}
		perms.Deny = append(perms.Deny, uid)
	}
	if len(raw) > 0 {
		return SubjectPerms{}, ErrCorrupt
	}
	return perms, nil
}

// DecodeMerge 校验二进制载荷完整性后直接将 Allow 位图原地按位或合并进 dstAllow、将 Deny UID 追加到 dstDeny，
// 避免热路径为每个主体额外拷贝独立 Allow 切片；若 raw 损坏则不修改目标切片并返回 ErrCorrupt。
func DecodeMerge(raw []byte, dstAllow *Bitmap, dstDeny *[]uint64) error {
	allowLen, width := binary.Uvarint(raw)
	if width <= 0 || allowLen > maxBitmapBytes {
		return ErrCorrupt
	}
	raw = raw[width:]
	if allowLen > uint64(len(raw)) {
		return ErrCorrupt
	}
	allowBytes := raw[:int(allowLen)]
	raw = raw[int(allowLen):]

	denyCount, width := binary.Uvarint(raw)
	if width <= 0 || denyCount > uint64(len(raw)) {
		return ErrCorrupt
	}
	raw = raw[width:]

	scan := raw
	for range denyCount {
		uid, w := binary.Uvarint(scan)
		if w <= 0 || uid > MaxPermUID {
			return ErrCorrupt
		}
		scan = scan[w:]
	}
	if len(scan) > 0 {
		return ErrCorrupt
	}

	dstAllow.Or(Bitmap(allowBytes))
	if denyCount > 0 {
		for range denyCount {
			uid, w := binary.Uvarint(raw)
			raw = raw[w:]
			*dstDeny = append(*dstDeny, uid)
		}
	}
	return nil
}
