package perm

import "context"

// Filter 只支持等值与 IN 条件；各条件之间为 AND，空 IN 必须匹配零行。
type Filter struct {
	Equal         map[string]any
	In            map[string][]string
	Order         []string
	Offset, Limit int
}

// Reader 是方言无关的读取接口，out 为模型指针或模型切片指针。
type Reader interface {
	Find(context.Context, Filter, any) error
	Count(context.Context, Filter, any) (int64, error)
}

// Tx 由 Store.Transaction 提供，所有修改必须处于同一数据库事务中。
type Tx interface {
	Reader
	Insert(context.Context, any) error
	Update(context.Context, any, Filter, map[string]any) error
	Delete(context.Context, any, Filter) error
	// LockApp 原子递增 revision 并返回锁定的应用；应先取得写锁再读取。
	LockApp(context.Context, string) (App, error)
	// ReserveUIDs 须在 LockApp 后调用，从应用序列分配一段并返回首个 UID。
	ReserveUIDs(context.Context, string, uint64) (uint64, error)
}

// Store 抽象持久化，Transaction 必须提供原子提交与回滚。
type Store interface {
	Reader
	Transaction(context.Context, func(Tx) error) error
}

func where(app string) Filter                 { return Filter{Equal: map[string]any{"app_code": app}} }
func eq(app, column string, value any) Filter { f := where(app); f.Equal[column] = value; return f }
func in(app, column string, values []string) Filter {
	f := where(app)
	f.In = map[string][]string{column: values}
	return f
}
func one[T any](ctx context.Context, r Reader, f Filter) (T, error) {
	var v T
	err := r.Find(ctx, f, &v)
	return v, err
}
func many[T any](ctx context.Context, r Reader, f Filter) ([]T, error) {
	v := []T{}
	err := r.Find(ctx, f, &v)
	return v, err
}
