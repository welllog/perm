package perm

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestSubjectValidConstraints(t *testing.T) {
	validCases := []Subject{
		User("u1"),
		Role("admin"),
		Sub("DEPT", "d:1"),
		Sub(strings.Repeat("T", 32), "ok"),
		Sub("ORG", strings.Repeat("k", 255-4)),
		Sub("中文类型", "键 值"),
	}
	for _, sub := range validCases {
		if !sub.Valid() {
			t.Fatalf("expected valid: %q", sub.String())
		}
	}

	invalidCases := []Subject{
		{},
		Sub("", "1"),
		Sub("USER", ""),
		Sub("USER", " 1"),
		Sub("USER", "1 "),
		Sub("USER", "\u30001"),
		Sub("A:B", "1"),
		Sub("A B", "1"),
		Sub("DEPT\t", "1"),
		Sub("\u3000DEPT", "1"),
		Sub("DEPT\u3000", "1"),
		Sub("DE\u00a0PT", "1"),
		Sub(strings.Repeat("T", 33), "1"),
		Sub("ORG", strings.Repeat("k", 255-3)),
		Sub("DEPT\x00", "1"),
		Sub("DEPT\x7f", "1"),
		Sub("DEPT", "k\x00v"),
		Sub("DEPT", "k\x7fv"),
		Sub(string([]byte{0xff}), "1"),
		Sub("DEPT", string([]byte{0xff})),
	}
	for _, sub := range invalidCases {
		if sub.Valid() {
			t.Fatalf("expected invalid: %q", sub.String())
		}
	}
}

func TestParseSubjectAndTextCodec(t *testing.T) {
	parsed, err := ParseSubject("DEPT:store:100")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Type() != "DEPT" || parsed.Key() != "store:100" || parsed.String() != "DEPT:store:100" {
		t.Fatalf("unexpected parsed subject: %+v", parsed)
	}

	for _, raw := range []string{"", "USER", "USER:", ":1", "USER: 1", "\u3000DEPT:1", strings.Repeat("T", 33) + ":1"} {
		if _, parseErr := ParseSubject(raw); !errors.Is(parseErr, ErrInvalid) {
			t.Fatalf("expected ErrInvalid for raw=%q, got %v", raw, parseErr)
		}
	}

	text, err := parsed.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	if string(text) != "DEPT:store:100" {
		t.Fatalf("unexpected MarshalText: %q", string(text))
	}

	var decoded Subject
	if err := decoded.UnmarshalText(text); err != nil {
		t.Fatal(err)
	}
	if parsed != decoded {
		t.Fatalf("decoded mismatch: got %v, want %v", decoded, parsed)
	}

	if _, err := Sub(strings.Repeat("A", 33), "1").MarshalText(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid on invalid MarshalText, got %v", err)
	}
	if err := decoded.UnmarshalText([]byte("BAD")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid on BAD UnmarshalText, got %v", err)
	}

	type wrapper struct {
		Owner  Subject            `json:"owner"`
		Labels map[Subject]string `json:"labels"`
	}
	in := wrapper{
		Owner:  User("u1"),
		Labels: map[Subject]string{Role("mgr"): "manager"},
	}
	encoded, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out wrapper
	if err := json.Unmarshal(encoded, &out); err != nil {
		t.Fatal(err)
	}
	if out.Owner != in.Owner || len(out.Labels) != 1 || out.Labels[Role("mgr")] != "manager" {
		t.Fatalf("json roundtrip mismatch: %+v", out)
	}
}

func TestFieldAccessAndDataScopeHelpers(t *testing.T) {
	access := FieldAccess{
		"w": Write,
		"r": Read,
		"m": Mask,
		"d": FieldDeny,
	}
	if !access.IsVisible("w") || !access.IsVisible("r") || !access.IsVisible("m") {
		t.Fatal("expected w/r/m visible")
	}
	if access.IsVisible("d") || access.IsVisible("missing") {
		t.Fatal("expected d/missing hidden")
	}
	if !access.NeedMask("m") || access.NeedMask("r") || access.NeedMask("w") || access.NeedMask("missing") {
		t.Fatal("unexpected NeedMask result")
	}
	if !access.CanRead("w") || !access.CanRead("r") || access.CanRead("m") || access.CanRead("d") {
		t.Fatal("unexpected CanRead result")
	}
	if !access.CanWrite("w") || access.CanWrite("r") || access.CanWrite("m") {
		t.Fatal("unexpected CanWrite result")
	}

	emptyScope := DataScope{IDs: []string{}}
	if !emptyScope.IsEmpty() || emptyScope.Contains("s1") {
		t.Fatal("unexpected emptyScope behavior")
	}

	allScope := DataScope{All: true, IDs: []string{}}
	if allScope.IsEmpty() || !allScope.Contains("any-store") || allScope.Contains("") || allScope.Contains("*") {
		t.Fatal("unexpected allScope behavior")
	}

	concreteScope := DataScope{IDs: []string{"s2", "s1", "s3"}}
	if concreteScope.IsEmpty() || !concreteScope.Contains("s1") || !concreteScope.Contains("s3") || concreteScope.Contains("s4") || concreteScope.Contains("") || concreteScope.Contains("*") {
		t.Fatal("unexpected concreteScope behavior")
	}
}

type bizMenuMeta struct {
	MenuMeta
	KeepAlive bool   `json:"keep_alive,omitempty"`
	Badge     string `json:"badge,omitempty"`
}

func TestEncodeAndDecodeMenuMetaEmbeddedExtension(t *testing.T) {
	raw, err := EncodeMenuMeta(MenuMeta{
		Path:      "/orders",
		Component: "views/order/index.vue",
		Icon:      "shopping-cart",
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != `{"path":"/orders","component":"views/order/index.vue","icon":"shopping-cart"}` {
		t.Fatalf("unexpected encoded raw: %s", string(raw))
	}

	decodedBase, err := DecodeMenuMeta[MenuMeta](raw)
	if err != nil {
		t.Fatal(err)
	}
	if decodedBase != (MenuMeta{Path: "/orders", Component: "views/order/index.vue", Icon: "shopping-cart"}) {
		t.Fatalf("unexpected decodedBase: %+v", decodedBase)
	}

	ext := bizMenuMeta{
		MenuMeta: MenuMeta{
			Path:      "/orders/:id",
			Component: "views/order/detail.vue",
			Redirect:  "/orders",
			Hidden:    true,
		},
		KeepAlive: true,
		Badge:     "new",
	}
	extRaw, err := EncodeMenuMeta(ext)
	if err != nil {
		t.Fatal(err)
	}
	decodedExt, err := DecodeMenuMeta[bizMenuMeta](extRaw)
	if err != nil {
		t.Fatal(err)
	}
	if decodedExt != ext {
		t.Fatalf("decodedExt mismatch: got %+v, want %+v", decodedExt, ext)
	}

	nilRaw, err := EncodeMenuMeta(nil)
	if err != nil || nilRaw != nil {
		t.Fatalf("expected nil, got %v err=%v", nilRaw, err)
	}

	var nilPtr *bizMenuMeta
	nilPtrRaw, err := EncodeMenuMeta(nilPtr)
	if err != nil || nilPtrRaw != nil {
		t.Fatalf("expected nil for nil ptr, got %v err=%v", nilPtrRaw, err)
	}

	for _, empty := range []MenuMetaJSON{nil, {}, MenuMetaJSON("   "), MenuMetaJSON("null")} {
		got, decErr := DecodeMenuMeta[bizMenuMeta](empty)
		if decErr != nil || got != (bizMenuMeta{}) {
			t.Fatalf("expected zero value for %q, got %+v err=%v", string(empty), got, decErr)
		}
		if !empty.IsEmpty() || !empty.IsZero() {
			t.Fatalf("expected IsEmpty/IsZero true for %q", string(empty))
		}
	}

	for _, bad := range []any{[]string{"a"}, "text", 123, true, json.RawMessage(`[1,2]`)} {
		if _, encErr := EncodeMenuMeta(bad); !errors.Is(encErr, ErrInvalid) {
			t.Fatalf("expected ErrInvalid for %#v, got %v", bad, encErr)
		}
	}
	if _, encErr := EncodeMenuMeta(MenuMeta{Path: strings.Repeat("a", MaxMenuMetaBytes)}); !errors.Is(encErr, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for oversize menu meta, got %v", encErr)
	}
	if _, decErr := DecodeMenuMeta[bizMenuMeta](MenuMetaJSON(`{"hidden":"not-bool"}`)); !errors.Is(decErr, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for bad JSON field type, got %v", decErr)
	}

	std, err := raw.Standard()
	if err != nil || std.Path != "/orders" || std.Icon != "shopping-cart" {
		t.Fatalf("MenuMetaJSON.Standard failed: %+v err=%v", std, err)
	}
	var dstExt bizMenuMeta
	if err := extRaw.Decode(&dstExt); err != nil || dstExt != ext {
		t.Fatalf("MenuMetaJSON.Decode failed: %+v err=%v", dstExt, err)
	}
	if err := extRaw.Decode(nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid on nil dst, got %v", err)
	}
	nodeVal := MenuNode{MenuCode: "orders", MenuName: "订单", Meta: raw}
	nodeJSON, err := json.Marshal(nodeVal)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(nodeJSON), `"meta":{"path":"/orders","component":"views/order/index.vue","icon":"shopping-cart"}`) {
		t.Fatalf("MenuMetaJSON marshaled unexpectedly: %s", string(nodeJSON))
	}
	emptyNodeJSON, err := json.Marshal(MenuNode{MenuCode: "plain", MenuName: "空"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(emptyNodeJSON), `"meta"`) {
		t.Fatalf("expected empty MenuMetaJSON omitted, got %s", string(emptyNodeJSON))
	}
	var roundNode MenuNode
	if err := json.Unmarshal(nodeJSON, &roundNode); err != nil {
		t.Fatal(err)
	}
	roundStd, err := roundNode.Meta.Standard()
	if err != nil || roundStd != std {
		t.Fatalf("JSON roundtrip MenuMeta mismatch: %+v err=%v", roundStd, err)
	}

	wsJSON, err := json.Marshal(MenuMetaJSON("   "))
	if err != nil || string(wsJSON) != "null" {
		t.Fatalf("expected null for whitespace MenuMetaJSON, got %q err=%v", string(wsJSON), err)
	}
	for _, emptyMeta := range []MenuMetaJSON{MenuMetaJSON("null"), MenuMetaJSON("   ")} {
		b, err := json.Marshal(MenuNode{MenuCode: "m", MenuName: "m", Meta: emptyMeta})
		if err != nil || strings.Contains(string(b), `"meta"`) {
			t.Fatalf("expected omitzero to omit %q in MenuNode JSON, got %s err=%v", string(emptyMeta), string(b), err)
		}
		b, err = json.Marshal(MenuConfig{MenuCode: "m", MenuName: "m", Meta: emptyMeta})
		if err != nil || strings.Contains(string(b), `"meta"`) {
			t.Fatalf("expected omitzero to omit %q in MenuConfig JSON, got %s err=%v", string(emptyMeta), string(b), err)
		}
	}
	for _, badJSON := range []string{`{"menu_code":"m","menu_name":"m","meta":[1,2]}`, `{"menu_code":"m","menu_name":"m","meta":"str"}`, `{"menu_code":"m","menu_name":"m","meta":123}`} {
		var badNode MenuNode
		if err := json.Unmarshal([]byte(badJSON), &badNode); !errors.Is(err, ErrInvalid) {
			t.Fatalf("expected ErrInvalid unmarshaling %s, got %v", badJSON, err)
		}
	}
	var directMenuMeta MenuMetaJSON
	if err := directMenuMeta.UnmarshalJSON([]byte("{broken")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for invalid JSON in MenuMetaJSON.UnmarshalJSON, got %v", err)
	}
}

type bizFieldMeta struct {
	FieldMeta
	Regex string `json:"regex,omitempty" yaml:"regex,omitempty"`
}

func TestResourceMetaJSONAndFieldMetaCodec(t *testing.T) {
	raw, err := EncodeResourceMeta(FieldMeta{Label: "手机号", MaskRule: "phone"})
	if err != nil {
		t.Fatal(err)
	}
	fm, err := raw.FieldMeta()
	if err != nil || fm != (FieldMeta{Label: "手机号", MaskRule: "phone"}) {
		t.Fatalf("FieldMeta decode failed: %+v err=%v", fm, err)
	}

	ext := bizFieldMeta{
		FieldMeta: FieldMeta{Label: "身份证号", MaskRule: "id_card"},
		Regex:     `^\d{18}$`,
	}
	extRaw, err := EncodeResourceMeta(ext)
	if err != nil {
		t.Fatal(err)
	}
	decodedExt, err := DecodeResourceMeta[bizFieldMeta](extRaw)
	if err != nil || decodedExt != ext {
		t.Fatalf("DecodeResourceMeta mismatch: got %+v want %+v err=%v", decodedExt, ext, err)
	}
	var dst bizFieldMeta
	if err := extRaw.Decode(&dst); err != nil || dst != ext {
		t.Fatalf("ResourceMetaJSON.Decode mismatch: %+v err=%v", dst, err)
	}
	if err := extRaw.Decode(nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid on nil dst, got %v", err)
	}

	for _, sample := range []any{false, 0, "", []string{}, map[string]any{}} {
		enc, encErr := EncodeResourceMeta(sample)
		if encErr != nil || enc.IsEmpty() || enc.IsZero() {
			t.Fatalf("expected non-zero ResourceMetaJSON for %#v, got %q err=%v", sample, string(enc), encErr)
		}
		rc := ResourceConfig{Type: Button, Key: "k", Meta: enc}
		jBytes, err := json.Marshal(rc)
		if err != nil || !strings.Contains(string(jBytes), `"meta":`) {
			t.Fatalf("expected meta preserved in JSON for %#v: %s err=%v", sample, string(jBytes), err)
		}
		yBytes, err := yaml.Marshal(rc)
		if err != nil || !strings.Contains(string(yBytes), "meta:") {
			t.Fatalf("expected meta preserved in YAML for %#v: %s err=%v", sample, string(yBytes), err)
		}
		var rcOut ResourceConfig
		if err := yaml.Unmarshal(yBytes, &rcOut); err != nil {
			t.Fatalf("yaml unmarshal failed for %#v: %v", sample, err)
		}
		if !jsonEqual(rc.Meta, rcOut.Meta) {
			t.Fatalf("YAML roundtrip mismatch for %#v: got %q want %q", sample, string(rcOut.Meta), string(rc.Meta))
		}
	}

	if nilRaw, err := EncodeResourceMeta(nil); err != nil || nilRaw != nil {
		t.Fatalf("expected nil, got %q err=%v", string(nilRaw), err)
	}
	emptyRC := ResourceConfig{Type: Field, Key: "phone"}
	emptyJSON, err := json.Marshal(emptyRC)
	if err != nil || strings.Contains(string(emptyJSON), `"meta"`) {
		t.Fatalf("expected empty meta omitted in JSON, got %s err=%v", string(emptyJSON), err)
	}
	emptyYAML, err := yaml.Marshal(emptyRC)
	if err != nil || strings.Contains(string(emptyYAML), "meta:") {
		t.Fatalf("expected empty meta omitted in YAML, got %s err=%v", string(emptyYAML), err)
	}
	if _, err := EncodeResourceMeta(strings.Repeat("a", MaxResourceMetaBytes)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for oversize resource meta, got %v", err)
	}

	wsResJSON, err := json.Marshal(ResourceMetaJSON("   "))
	if err != nil || string(wsResJSON) != "null" {
		t.Fatalf("expected null for whitespace ResourceMetaJSON, got %q err=%v", string(wsResJSON), err)
	}
	for _, emptyMeta := range []ResourceMetaJSON{ResourceMetaJSON("null"), ResourceMetaJSON("   ")} {
		b, err := json.Marshal(ResourceConfig{Type: Field, Key: "phone", Meta: emptyMeta})
		if err != nil || strings.Contains(string(b), `"meta"`) {
			t.Fatalf("expected omitzero to omit %q in ResourceConfig JSON, got %s err=%v", string(emptyMeta), string(b), err)
		}
		b, err = json.Marshal(Resource{ResourceType: Field, ResourceKey: "phone", MetaInfo: emptyMeta})
		if err != nil || strings.Contains(string(b), `"meta_info"`) {
			t.Fatalf("expected omitzero to omit %q in Resource JSON, got %s err=%v", string(emptyMeta), string(b), err)
		}
	}
	var directResMeta ResourceMetaJSON
	if err := directResMeta.UnmarshalJSON([]byte("{broken")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for invalid JSON in ResourceMetaJSON.UnmarshalJSON, got %v", err)
	}
}

func TestDecodeMenuTree(t *testing.T) {
	emptyTree, err := DecodeMenuTree[bizMenuMeta](nil)
	if err != nil || emptyTree == nil || len(emptyTree) != 0 {
		t.Fatalf("expected non-nil empty slice, got %v err=%v", emptyTree, err)
	}

	leafMeta, err := EncodeMenuMeta(bizMenuMeta{
		MenuMeta:  MenuMeta{Path: "/orders/:id", Hidden: true},
		KeepAlive: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	nodes := []*MenuNode{
		{
			MenuCode:  "order_dir",
			MenuName:  "订单管理",
			SortOrder: 1,
			Meta:      MenuMetaJSON(`{"icon":"order"}`),
			Children: []*MenuNode{
				{
					MenuCode:  "order_detail",
					MenuName:  "订单详情",
					SortOrder: 2,
					IsPublic:  true,
					Meta:      leafMeta,
				},
			},
		},
		{
			MenuCode:  "plain",
			MenuName:  "无元数据",
			SortOrder: 2,
		},
	}

	typed, err := DecodeMenuTree[bizMenuMeta](nodes)
	if err != nil || len(typed) != 2 {
		t.Fatalf("DecodeMenuTree failed: len=%d err=%v", len(typed), err)
	}
	if typed[0].Meta.Icon != "order" || len(typed[0].Children) != 1 || typed[0].Children[0].Meta.Path != "/orders/:id" || !typed[0].Children[0].Meta.Hidden || !typed[0].Children[0].Meta.KeepAlive || !typed[0].Children[0].IsPublic {
		t.Fatalf("unexpected decoded tree: %+v", typed[0])
	}
	if typed[1].Meta != (bizMenuMeta{}) {
		t.Fatalf("expected zero meta for plain node, got %+v", typed[1].Meta)
	}

	marshaled, err := json.Marshal(typed[1])
	if err != nil {
		t.Fatal(err)
	}
	if string(marshaled) != `{"menu_code":"plain","menu_name":"无元数据","sort_order":2}` {
		t.Fatalf("unexpected marshaled TypedMenuNode: %s", string(marshaled))
	}

	if _, err := DecodeMenuTree[bizMenuMeta]([]*MenuNode{nil}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for nil node, got %v", err)
	}
	if _, err := DecodeMenuTree[bizMenuMeta]([]*MenuNode{{MenuCode: "bad", Meta: MenuMetaJSON(`{"keep_alive":123}`)}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for invalid node meta, got %v", err)
	}
}
