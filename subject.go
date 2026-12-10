package perm

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Subject 是不可变的 TYPE:KEY 主体标识；USER 在运行时自动展开关联角色，也可直接构造 Role(...) 参与鉴权与授权（仅 PurgeSubject 拒绝 ROLE）。
type Subject struct {
	kind string
	key  string
}

// User 构造内置用户主体。
func User(key string) Subject { return Sub("USER", key) }

// Role 构造内置角色主体。
func Role(key string) Subject { return Sub("ROLE", key) }

// Sub 构造业务自定义主体，参数在调用接口时校验。
func Sub(kind, key string) Subject { return Subject{kind: kind, key: key} }

// String 返回 TYPE:KEY 格式的字符串表示。
func (s Subject) String() string { return s.kind + ":" + s.key }

// Type 返回主体类型。
func (s Subject) Type() string { return s.kind }

// Key 返回主体业务键。
func (s Subject) Key() string { return s.key }

// Valid 校验主体类型与业务键格式是否合法（subject_type 不超过 32 字节且不含空白、冒号或控制字符，整体不超过 255 字节）。
func (s Subject) Valid() bool {
	if s.kind == "" || len(s.kind) > 32 || s.key == "" || len(s.kind)+1+len(s.key) > 255 {
		return false
	}
	if s.key != strings.TrimSpace(s.key) || !utf8.ValidString(s.kind) || !utf8.ValidString(s.key) {
		return false
	}
	for _, r := range s.kind {
		if r == ':' || r <= 0x20 || r == 0x7f || (r >= 0x80 && unicode.IsSpace(r)) {
			return false
		}
	}
	for i := 0; i < len(s.key); i++ {
		b := s.key[i]
		if b < 0x20 || b == 0x7f {
			return false
		}
	}
	return true
}

// ParseSubject 解析 TYPE:KEY 格式的主体字符串。
func ParseSubject(raw string) (Subject, error) {
	kind, key, ok := strings.Cut(raw, ":")
	sub := Sub(kind, key)
	if !ok || !sub.Valid() {
		return Subject{}, fmt.Errorf("%w: subject %q", ErrInvalid, raw)
	}
	return sub, nil
}

// MarshalText 实现 encoding.TextMarshaler。
func (s Subject) MarshalText() ([]byte, error) {
	if !s.Valid() {
		return nil, ErrInvalid
	}
	return []byte(s.String()), nil
}

// UnmarshalText 实现 encoding.TextUnmarshaler。
func (s *Subject) UnmarshalText(raw []byte) error {
	parsed, err := ParseSubject(string(raw))
	if err != nil {
		return err
	}
	*s = parsed
	return nil
}
