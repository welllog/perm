package perm

import (
	"cmp"
	"slices"
)

func nonEmptyMenuMeta(meta MenuMetaJSON) MenuMetaJSON {
	if len(meta) == 0 {
		return nil
	}
	return meta
}

func cloneMenuMeta(meta MenuMetaJSON) MenuMetaJSON {
	if len(meta) == 0 {
		return nil
	}
	return append(MenuMetaJSON(nil), meta...)
}

func sortMenuNodes(nodes []*MenuNode) {
	slices.SortFunc(nodes, func(a, b *MenuNode) int {
		return cmp.Or(cmp.Compare(a.SortOrder, b.SortOrder), cmp.Compare(a.MenuCode, b.MenuCode))
	})
	for _, node := range nodes {
		sortMenuNodes(node.Children)
	}
}

func buildMenuTreeNodes(menus map[string]Menu, selected map[string]bool) []*MenuNode {
	const (
		menuUnvisited uint8 = 0
		menuVisiting  uint8 = 1
		menuVisible   uint8 = 2
	)
	state := make(map[string]uint8, len(menus))
	var isVisible func(string) bool
	isVisible = func(code string) bool {
		if state[code] != menuUnvisited {
			return state[code] == menuVisible
		}
		state[code] = menuVisiting
		menu, ok := menus[code]
		if !ok || menu.Status != Enabled || !selected[code] {
			return false
		}
		if menu.ParentCode != "" && !isVisible(menu.ParentCode) {
			return false
		}
		state[code] = menuVisible
		return true
	}

	nodes := make(map[string]*MenuNode)
	for code, menu := range menus {
		if isVisible(code) {
			nodes[code] = &MenuNode{
				MenuCode:  code,
				MenuName:  menu.MenuName,
				SortOrder: menu.SortOrder,
				IsPublic:  menu.IsPublic,
				Meta:      nonEmptyMenuMeta(menu.Meta),
			}
		}
	}

	roots := make([]*MenuNode, 0)
	for code, node := range nodes {
		if parent := nodes[menus[code].ParentCode]; parent != nil {
			parent.Children = append(parent.Children, node)
		} else {
			roots = append(roots, node)
		}
	}
	sortMenuNodes(roots)
	return roots
}

func cmpMenuOrder(a, b Menu) int {
	return cmp.Or(cmp.Compare(a.SortOrder, b.SortOrder), cmp.Compare(a.MenuCode, b.MenuCode))
}

// compileMenuRuntimeMeta 在 L1 构建期一次性完成禁用/断链/成环菜单剔除、同级 (SortOrder, MenuCode) 预排序，
// 并按先序遍历展平为紧凑数组（保证任意子节点的 parentIdx 恒小于自身下标，且兄弟节点严格有序）。
func compileMenuRuntimeMeta(menus []Menu, links []MenuPermission) *menuRuntimeMeta {
	if len(menus) == 0 {
		return &menuRuntimeMeta{}
	}
	byCode := make(map[string]Menu, len(menus))
	for _, m := range menus {
		if m.Status == Enabled {
			byCode[m.MenuCode] = m
		} else {
			delete(byCode, m.MenuCode)
		}
	}
	if len(byCode) == 0 {
		return &menuRuntimeMeta{}
	}

	const (
		menuUnvisited uint8 = 0
		menuVisiting  uint8 = 1
		menuReachable uint8 = 2
	)
	state := make(map[string]uint8, len(byCode))
	var isReachable func(string) bool
	isReachable = func(code string) bool {
		if state[code] != menuUnvisited {
			return state[code] == menuReachable
		}
		state[code] = menuVisiting
		menu, ok := byCode[code]
		if !ok {
			return false
		}
		if menu.ParentCode != "" && !isReachable(menu.ParentCode) {
			return false
		}
		state[code] = menuReachable
		return true
	}

	var roots []Menu
	childrenByParent := make(map[string][]Menu)
	reachableCount := 0
	for code, menu := range byCode {
		if !isReachable(code) {
			continue
		}
		reachableCount++
		if menu.ParentCode == "" {
			roots = append(roots, menu)
		} else {
			childrenByParent[menu.ParentCode] = append(childrenByParent[menu.ParentCode], menu)
		}
	}
	if reachableCount == 0 {
		return &menuRuntimeMeta{}
	}

	slices.SortFunc(roots, cmpMenuOrder)
	for parent, children := range childrenByParent {
		slices.SortFunc(children, cmpMenuOrder)
		childrenByParent[parent] = children
	}

	permsByMenu := make(map[string][]string)
	for _, link := range links {
		if state[link.MenuCode] == menuReachable {
			permsByMenu[link.MenuCode] = append(permsByMenu[link.MenuCode], link.PermissionCode)
		}
	}

	nodes := make([]compiledMenuNode, 0, reachableCount)
	var emit func(menu Menu, parentIdx int)
	emit = func(menu Menu, parentIdx int) {
		idx := len(nodes)
		nodes = append(nodes, compiledMenuNode{
			parentIdx: parentIdx,
			menuCode:  menu.MenuCode,
			menuName:  menu.MenuName,
			sortOrder: menu.SortOrder,
			isPublic:  menu.IsPublic,
			meta:      nonEmptyMenuMeta(menu.Meta),
			permCodes: permsByMenu[menu.MenuCode],
		})
		for _, child := range childrenByParent[menu.MenuCode] {
			emit(child, idx)
		}
	}
	for _, root := range roots {
		emit(root, -1)
	}
	return &menuRuntimeMeta{nodes: nodes}
}

func buildMenuTree(eval *evaluation, menusMeta *menuRuntimeMeta) []*MenuNode {
	if menusMeta == nil || len(menusMeta.nodes) == 0 {
		return []*MenuNode{}
	}
	nodes := menusMeta.nodes
	n := len(nodes)

	// state[i] == 0 表示节点不可见；state[i] >= 1 表示节点可见，且可见直接子节点数为 state[i]-1。
	var stateBuf [64]int
	var state []int
	if n <= len(stateBuf) {
		state = stateBuf[:n]
	} else {
		state = make([]int, n)
	}

	visCount := 0
	rootCount := 0
	for i := n - 1; i >= 0; i-- {
		item := &nodes[i]
		vis := state[i] > 0 || item.isPublic
		if !vis {
			for _, permCode := range item.permCodes {
				if eval.has(permCode) {
					vis = true
					break
				}
			}
		}
		if !vis {
			continue
		}
		state[i]++
		visCount++
		if item.parentIdx >= 0 {
			state[item.parentIdx]++
		} else {
			rootCount++
		}
	}
	if visCount == 0 {
		return []*MenuNode{}
	}

	arena := make([]MenuNode, visCount)
	ptrSlab := make([]*MenuNode, visCount)
	var ptrsBuf [64]*MenuNode
	var ptrs []*MenuNode
	if n <= len(ptrsBuf) {
		ptrs = ptrsBuf[:n]
	} else {
		ptrs = make([]*MenuNode, n)
	}

	roots := ptrSlab[:0:rootCount]
	slabOff := rootCount
	cursor := 0
	for i := range n {
		if state[i] == 0 {
			continue
		}
		item := &nodes[i]
		node := &arena[cursor]
		cursor++
		*node = MenuNode{
			MenuCode:  item.menuCode,
			MenuName:  item.menuName,
			SortOrder: item.sortOrder,
			IsPublic:  item.isPublic,
			Meta:      cloneMenuMeta(item.meta),
		}
		if childCount := state[i] - 1; childCount > 0 {
			node.Children = ptrSlab[slabOff : slabOff : slabOff+childCount]
			slabOff += childCount
		}
		ptrs[i] = node
		if item.parentIdx < 0 {
			roots = append(roots, node)
		} else {
			parent := ptrs[item.parentIdx]
			parent.Children = append(parent.Children, node)
		}
	}
	return roots
}
