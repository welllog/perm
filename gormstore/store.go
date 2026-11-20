// Package gormstore 提供 MySQL、PostgreSQL 与 SQLite 存储适配器。
package gormstore

import (
	"context"
	"errors"
	"fmt"
	"math"
	"reflect"
	"regexp"

	"github.com/welllog/perm"

	"gorm.io/gorm"
)

type Store struct{ db *gorm.DB }

// New 使用现有 GORM 连接；不会自动修改数据库结构。
func New(db *gorm.DB) *Store { return &Store{db: db} }

// Migrate 为新库创建表；生产环境应使用经过审核的迁移。
func (s *Store) Migrate(ctx context.Context) error {
	return s.db.WithContext(ctx).AutoMigrate(&perm.App{}, &perm.SubjectType{}, &perm.Permission{}, &perm.Resource{}, &perm.Grant{}, &perm.DataRule{}, &perm.PermissionDataRule{}, &perm.DataGrant{}, &perm.FieldGrant{}, &perm.RoleInfo{}, &perm.UserRole{}, &perm.Menu{}, &perm.MenuGrant{}, &perm.MenuPermission{})
}

var identifier = regexp.MustCompile(`^[a-z_]+( (ASC|DESC))?$`)

func query(db *gorm.DB, f perm.Filter) *gorm.DB {
	if len(f.Equal) > 0 {
		db = db.Where(f.Equal)
	}
	for k, v := range f.In {
		if !identifier.MatchString(k) {
			db.AddError(perm.ErrInvalid)
			continue
		}
		db = db.Where(k+" IN ?", v)
	}
	for _, v := range f.Order {
		if !identifier.MatchString(v) {
			db.AddError(perm.ErrInvalid)
			continue
		}
		db = db.Order(v)
	}
	if f.Offset > 0 {
		db = db.Offset(f.Offset)
	}
	if f.Limit > 0 {
		db = db.Limit(f.Limit)
	}
	return db
}
func (s *Store) Find(ctx context.Context, f perm.Filter, out any) error {
	db := query(s.db.WithContext(ctx), f)
	var err error
	if reflect.TypeOf(out).Elem().Kind() == reflect.Slice {
		err = db.Find(out).Error
	} else {
		err = db.Take(out).Error
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return perm.ErrNotFound
	}
	return err
}
func (s *Store) Count(ctx context.Context, f perm.Filter, model any) (int64, error) {
	var n int64
	f.Offset = 0
	f.Limit = 0
	f.Order = nil
	e := query(s.db.WithContext(ctx).Model(model), f).Count(&n).Error
	return n, e
}
func (s *Store) Transaction(ctx context.Context, fn func(perm.Tx) error) error {
	return s.db.WithContext(ctx).Transaction(func(db *gorm.DB) error { return fn(&transaction{Store: &Store{db: db}}) })
}

type transaction struct{ *Store }

func (t *transaction) Insert(ctx context.Context, v any) error {
	return t.db.WithContext(ctx).CreateInBatches(v, 200).Error
}
func (t *transaction) Update(ctx context.Context, v any, f perm.Filter, values map[string]any) error {
	return query(t.db.WithContext(ctx).Model(v), f).Updates(values).Error
}
func (t *transaction) Delete(ctx context.Context, v any, f perm.Filter) error {
	return query(t.db.WithContext(ctx), f).Delete(v).Error
}
func (t *transaction) LockApp(ctx context.Context, app string) (perm.App, error) {
	r := t.db.WithContext(ctx).Model(&perm.App{}).Where("app_code = ?", app).UpdateColumn("revision", gorm.Expr("revision + 1"))
	if r.Error != nil {
		return perm.App{}, r.Error
	}
	if r.RowsAffected == 0 {
		return perm.App{}, perm.ErrNotFound
	}
	var a perm.App
	e := t.db.WithContext(ctx).Where("app_code = ?", app).Take(&a).Error
	return a, e
}
func (t *transaction) ReserveUIDs(ctx context.Context, app string, n uint64) (uint64, error) {
	var a perm.App
	if e := t.db.WithContext(ctx).Where("app_code = ?", app).Take(&a).Error; e != nil {
		return 0, e
	}
	if n > math.MaxInt64-a.PermUIDSeq {
		return 0, fmt.Errorf("%w: UID exhausted", perm.ErrInvalid)
	}
	e := t.db.WithContext(ctx).Model(&perm.App{}).Where("app_code = ?", app).UpdateColumn("perm_uid_seq", a.PermUIDSeq+n).Error
	return a.PermUIDSeq, e
}
