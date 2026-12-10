package perm

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// MaxMenuMetaBytes 限制单个菜单节点 Meta JSON 对象的最大字节数（32 KiB）。
const MaxMenuMetaBytes = 32 << 10

// MenuMetaJSON 表示 JSON 对象格式的菜单元数据，兼容标准 JSON/YAML 零二次编码透传。
// 推荐使用标准基座 [MenuMeta]（或匿名嵌入 [MenuMeta] 的业务扩展结构体），
// 写入时通过 [EncodeMenuMeta] 构造，读取时通过 [MenuMetaJSON.Standard]、[MenuMetaJSON.Decode]、
// [DecodeMenuMeta] 或整树函数 [DecodeMenuTree] 解码。
type MenuMetaJSON json.RawMessage

// IsEmpty 判断当前菜单元数据是否为空或 JSON null。
func (m MenuMetaJSON) IsEmpty() bool {
	trimmed := bytes.TrimSpace(m)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}

// IsZero 供 YAML omitempty 与 JSON omitzero 判断零值。
func (m MenuMetaJSON) IsZero() bool { return m.IsEmpty() }

// Standard 将当前菜单元数据解码为库内置的标准基座 [MenuMeta]；为空时返回零值。
func (m MenuMetaJSON) Standard() (MenuMeta, error) {
	return DecodeMenuMeta[MenuMeta](m)
}

// Decode 将当前菜单元数据解码到目标指针 dst（如自定义扩展结构体或 map）；为空或 null 时不做修改并返回 nil。
func (m MenuMetaJSON) Decode(dst any) error {
	if dst == nil {
		return fmt.Errorf("%w: decode menu meta: nil destination", ErrInvalid)
	}
	if m.IsEmpty() {
		return nil
	}
	if err := json.Unmarshal(bytes.TrimSpace(m), dst); err != nil {
		return fmt.Errorf("%w: decode menu meta: %v", ErrInvalid, err)
	}
	return nil
}

// MarshalJSON 原样输出底层 JSON 字节，避免新定义字节切片类型退化为 Base64 编码。
func (m MenuMetaJSON) MarshalJSON() ([]byte, error) {
	if m.IsEmpty() {
		return []byte("null"), nil
	}
	return json.RawMessage(m).MarshalJSON()
}

// UnmarshalJSON 将 JSON 对象字节保存到 MenuMetaJSON；空值或 null 归一化为 nil，非 JSON 对象或非法 JSON 返回 [ErrInvalid]。
func (m *MenuMetaJSON) UnmarshalJSON(data []byte) error {
	if m == nil {
		return errors.New("perm: MenuMetaJSON: UnmarshalJSON on nil pointer")
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*m = nil
		return nil
	}
	if trimmed[0] != '{' || !utf8.Valid(trimmed) || !json.Valid(trimmed) {
		return fmt.Errorf("%w: menu meta must be a JSON object", ErrInvalid)
	}
	*m = append((*m)[:0], trimmed...)
	return nil
}

// MarshalYAML 将菜单元数据转为原生 YAML 映射节点，便于 [AppConfig] 导出可读 YAML。
func (m MenuMetaJSON) MarshalYAML() (any, error) {
	if m.IsEmpty() {
		return nil, nil
	}
	val, err := decodeJSONValueForYAML(json.RawMessage(m))
	if err != nil {
		return nil, fmt.Errorf("%w: menu meta: %v", ErrInvalid, err)
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: menu meta must be a JSON object", ErrInvalid)
	}
	return obj, nil
}

// UnmarshalYAML 从 YAML 映射节点解码菜单元数据为规范 JSON 对象字节。
func (m *MenuMetaJSON) UnmarshalYAML(value *yaml.Node) error {
	value = unwrapYAMLAlias(value)
	if value == nil || (value.Kind == yaml.ScalarNode && value.Tag == "!!null") {
		*m = nil
		return nil
	}
	if value.Kind != yaml.MappingNode {
		return fmt.Errorf("%w: menu meta must be a JSON object", ErrInvalid)
	}
	var obj map[string]any
	if err := value.Decode(&obj); err != nil {
		return fmt.Errorf("%w: menu meta: %v", ErrInvalid, err)
	}
	if obj == nil {
		*m = nil
		return nil
	}
	encoded, err := json.Marshal(obj)
	if err != nil {
		return fmt.Errorf("%w: menu meta: %v", ErrInvalid, err)
	}
	*m = MenuMetaJSON(encoded)
	return nil
}

// EncodeMenuMeta 将菜单元数据（如 [MenuMeta]、匿名嵌入 [MenuMeta] 的业务结构体或 map）编码为 [MenuMetaJSON]；
// v 为 nil 或序列化结果为 null 时返回 nil。编码结果必须为合法 JSON 对象且不超过 [MaxMenuMetaBytes]，否则返回 [ErrInvalid]。
func EncodeMenuMeta(v any) (MenuMetaJSON, error) {
	if v == nil {
		return nil, nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("%w: menu meta: %v", ErrInvalid, err)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if len(trimmed) > MaxMenuMetaBytes {
		return nil, fmt.Errorf("%w: menu meta exceeds %d bytes", ErrInvalid, MaxMenuMetaBytes)
	}
	if trimmed[0] != '{' || !utf8.Valid(trimmed) {
		return nil, fmt.Errorf("%w: menu meta must be a JSON object", ErrInvalid)
	}
	return MenuMetaJSON(trimmed), nil
}

// DecodeMenuMeta 将菜单节点的 Meta JSON 解码为目标类型 M（如 [MenuMeta] 或自定义扩展结构体）；raw 为空或 null 时返回 M 的零值。
func DecodeMenuMeta[M any](raw MenuMetaJSON) (M, error) {
	var zero M
	if raw.IsEmpty() {
		return zero, nil
	}
	var out M
	if err := json.Unmarshal(bytes.TrimSpace(raw), &out); err != nil {
		return zero, fmt.Errorf("%w: decode menu meta: %v", ErrInvalid, err)
	}
	return out, nil
}

// DecodeMenuTree 递归将树形菜单节点的 Meta 解码为目标类型 M（如 [MenuMeta] 或自定义扩展结构体）。
func DecodeMenuTree[M any](nodes []*MenuNode) ([]*TypedMenuNode[M], error) {
	if len(nodes) == 0 {
		return []*TypedMenuNode[M]{}, nil
	}
	res := make([]*TypedMenuNode[M], len(nodes))
	for i, node := range nodes {
		if node == nil {
			return nil, fmt.Errorf("%w: nil menu node", ErrInvalid)
		}
		meta, err := DecodeMenuMeta[M](node.Meta)
		if err != nil {
			return nil, fmt.Errorf("menu %s: %w", node.MenuCode, err)
		}
		var children []*TypedMenuNode[M]
		if len(node.Children) > 0 {
			children, err = DecodeMenuTree[M](node.Children)
			if err != nil {
				return nil, err
			}
		}
		res[i] = &TypedMenuNode[M]{
			MenuCode:  node.MenuCode,
			MenuName:  node.MenuName,
			SortOrder: node.SortOrder,
			IsPublic:  node.IsPublic,
			Meta:      meta,
			Children:  children,
		}
	}
	return res, nil
}
