package perm

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// ResourceMetaJSON 表示权限附属资源（API / BUTTON / FIELD）的 JSON 元数据，兼容任意合法 JSON 值并支持 JSON/YAML 零二次编码透传。
// 对于 FIELD 资源，推荐使用标准基座 [FieldMeta]（或匿名嵌入 [FieldMeta] 的业务扩展结构体），
// 写入时通过 [EncodeResourceMeta] 构造，读取时通过 [ResourceMetaJSON.FieldMeta]、[ResourceMetaJSON.Decode] 或 [DecodeResourceMeta] 解码。
type ResourceMetaJSON json.RawMessage

// IsEmpty 判断当前资源元数据是否为空或 JSON null。
func (m ResourceMetaJSON) IsEmpty() bool {
	trimmed := bytes.TrimSpace(m)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}

// IsZero 供 YAML omitempty 与 JSON omitzero 判断零值；显式配置的 false、0、""、[]、{} 均视为非零值并保留。
func (m ResourceMetaJSON) IsZero() bool { return m.IsEmpty() }

// FieldMeta 将当前资源元数据解码为库内置的字段标准基座 [FieldMeta]；为空时返回零值。
func (m ResourceMetaJSON) FieldMeta() (FieldMeta, error) {
	return DecodeResourceMeta[FieldMeta](m)
}

// Decode 将当前资源元数据解码到目标指针 dst；为空或 null 时不做修改并返回 nil。
func (m ResourceMetaJSON) Decode(dst any) error {
	if dst == nil {
		return fmt.Errorf("%w: decode resource meta: nil destination", ErrInvalid)
	}
	if m.IsEmpty() {
		return nil
	}
	if err := json.Unmarshal(bytes.TrimSpace(m), dst); err != nil {
		return fmt.Errorf("%w: decode resource meta: %v", ErrInvalid, err)
	}
	return nil
}

// MarshalJSON 原样输出底层 JSON 字节，避免新定义字节切片类型退化为 Base64 编码。
func (m ResourceMetaJSON) MarshalJSON() ([]byte, error) {
	if m.IsEmpty() {
		return []byte("null"), nil
	}
	return json.RawMessage(m).MarshalJSON()
}

// UnmarshalJSON 将合法 JSON 字节保存到 ResourceMetaJSON；空值或 null 归一化为 nil，非法 JSON 返回 [ErrInvalid]。
func (m *ResourceMetaJSON) UnmarshalJSON(data []byte) error {
	if m == nil {
		return errors.New("perm: ResourceMetaJSON: UnmarshalJSON on nil pointer")
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*m = nil
		return nil
	}
	if !utf8.Valid(trimmed) || !json.Valid(trimmed) {
		return fmt.Errorf("%w: resource metadata JSON", ErrInvalid)
	}
	*m = append((*m)[:0], trimmed...)
	return nil
}

// MarshalYAML 将资源元数据转为原生 YAML 值，便于 [AppConfig] 导出可读 YAML。
func (m ResourceMetaJSON) MarshalYAML() (any, error) {
	if m.IsEmpty() {
		return nil, nil
	}
	val, err := decodeJSONValueForYAML(json.RawMessage(m))
	if err != nil {
		return nil, fmt.Errorf("%w: resource meta: %v", ErrInvalid, err)
	}
	return val, nil
}

// UnmarshalYAML 从任意合法 YAML 节点解码资源元数据为 JSON 字节。
func (m *ResourceMetaJSON) UnmarshalYAML(value *yaml.Node) error {
	value = unwrapYAMLAlias(value)
	if value == nil || (value.Kind == yaml.ScalarNode && value.Tag == "!!null") {
		*m = nil
		return nil
	}
	var v any
	if err := value.Decode(&v); err != nil {
		return fmt.Errorf("%w: resource meta: %v", ErrInvalid, err)
	}
	if v == nil {
		*m = nil
		return nil
	}
	encoded, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("%w: resource meta: %v", ErrInvalid, err)
	}
	*m = ResourceMetaJSON(encoded)
	return nil
}

// EncodeResourceMeta 将附属资源元数据（如 [FieldMeta]、匿名嵌入 [FieldMeta] 的业务结构体或任意 JSON 值）编码为 [ResourceMetaJSON]；
// v 为 nil 或序列化结果为 null 时返回 nil。编码结果不得超过 [MaxResourceMetaBytes]，否则返回 [ErrInvalid]。
func EncodeResourceMeta(v any) (ResourceMetaJSON, error) {
	if v == nil {
		return nil, nil
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("%w: resource meta: %v", ErrInvalid, err)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if len(trimmed) > MaxResourceMetaBytes {
		return nil, fmt.Errorf("%w: resource metadata exceeds %d bytes", ErrInvalid, MaxResourceMetaBytes)
	}
	if !utf8.Valid(trimmed) {
		return nil, fmt.Errorf("%w: resource metadata JSON", ErrInvalid)
	}
	return ResourceMetaJSON(trimmed), nil
}

// DecodeResourceMeta 将附属资源元数据解码为目标类型 M（如 [FieldMeta] 或自定义扩展结构体）；raw 为空或 null 时返回 M 的零值。
func DecodeResourceMeta[M any](raw ResourceMetaJSON) (M, error) {
	var zero M
	if raw.IsEmpty() {
		return zero, nil
	}
	var out M
	if err := json.Unmarshal(bytes.TrimSpace(raw), &out); err != nil {
		return zero, fmt.Errorf("%w: decode resource meta: %v", ErrInvalid, err)
	}
	return out, nil
}

func unwrapYAMLAlias(node *yaml.Node) *yaml.Node {
	for node != nil && node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	return node
}

func decodeSingleJSON(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var trailing any
	if !errors.Is(dec.Decode(&trailing), io.EOF) {
		return nil, errors.New("trailing JSON data")
	}
	return v, nil
}

func decodeJSONValueForYAML(raw json.RawMessage) (any, error) {
	v, err := decodeSingleJSON(raw)
	if err != nil {
		return nil, err
	}
	return convertJSONNumbersForYAML(v)
}

func convertJSONNumbersForYAML(v any) (any, error) {
	switch x := v.(type) {
	case json.Number:
		s := x.String()
		if !strings.ContainsAny(s, ".eE") {
			if i, err := strconv.ParseInt(s, 10, 64); err == nil {
				return i, nil
			}
			if u, err := strconv.ParseUint(s, 10, 64); err == nil {
				return u, nil
			}
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return nil, err
		}
		return f, nil
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			conv, err := convertJSONNumbersForYAML(val)
			if err != nil {
				return nil, err
			}
			out[k] = conv
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			conv, err := convertJSONNumbersForYAML(val)
			if err != nil {
				return nil, err
			}
			out[i] = conv
		}
		return out, nil
	default:
		return v, nil
	}
}
