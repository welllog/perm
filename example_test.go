package perm_test

import (
	"fmt"

	"github.com/welllog/perm"
)

func ExampleEncodeMenuMeta() {
	type AppMenuMeta struct {
		perm.MenuMeta
		KeepAlive bool `json:"keep_alive,omitempty"`
	}

	raw, err := perm.EncodeMenuMeta(AppMenuMeta{
		MenuMeta:  perm.MenuMeta{Path: "/orders", Icon: "shopping-cart"},
		KeepAlive: true,
	})
	if err != nil {
		panic(err)
	}

	std, err := raw.Standard()
	if err != nil {
		panic(err)
	}
	var full AppMenuMeta
	if err := raw.Decode(&full); err != nil {
		panic(err)
	}
	fmt.Println(std.Path, full.KeepAlive)
	// Output: /orders true
}

func ExampleEncodeResourceMeta() {
	raw, err := perm.EncodeResourceMeta(perm.FieldMeta{
		Label:    "手机号",
		MaskRule: "phone",
	})
	if err != nil {
		panic(err)
	}

	meta, err := raw.FieldMeta()
	if err != nil {
		panic(err)
	}
	fmt.Println(meta.Label, meta.MaskRule)
	// Output: 手机号 phone
}
