package perm

import (
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"
)

type sqlTime struct {
	Time time.Time
	loc  *time.Location
}

var sqlTimeLayoutsWithZone = []string{
	time.RFC3339Nano,
	"2006-01-02 15:04:05.999999999Z07:00",
	"2006-01-02 15:04:05.999999999Z07",
	"2006-01-02 15:04:05.999999999Z0700",
	"2006-01-02 15:04:05.999999999 -0700 MST",
	"2006-01-02T15:04:05.999999999Z07",
	"2006-01-02T15:04:05.999999999Z0700",
}

var sqlTimeLayoutsNoZone = []string{
	"2006-01-02 15:04:05.999999999",
	"2006-01-02T15:04:05.999999999",
}

func (t *sqlTime) location() *time.Location {
	if t.loc != nil {
		return t.loc
	}
	return time.Local
}

func (t *sqlTime) Scan(src any) error {
	switch v := src.(type) {
	case nil:
		t.Time = time.Time{}
		return nil
	case time.Time:
		t.Time = v.In(t.location())
		return nil
	case []byte:
		return t.parseString(string(v))
	case string:
		return t.parseString(v)
	default:
		return fmt.Errorf("perm: unsupported time scan type %T", src)
	}
}

func (t *sqlTime) parseString(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		t.Time = time.Time{}
		return nil
	}
	loc := t.location()
	for _, layout := range sqlTimeLayoutsNoZone {
		if parsed, err := time.ParseInLocation(layout, s, loc); err == nil {
			t.Time = parsed
			return nil
		}
	}
	for _, layout := range sqlTimeLayoutsWithZone {
		if parsed, err := time.Parse(layout, s); err == nil {
			t.Time = parsed.In(loc)
			return nil
		}
	}
	if parsed, ok := parseGoTimeString(s, loc); ok {
		t.Time = parsed
		return nil
	}
	return fmt.Errorf("perm: cannot parse time %q", raw)
}

func parseGoTimeString(s string, loc *time.Location) (time.Time, bool) {
	// 兼容 time.Time.String() 格式："2006-01-02 15:04:05.999999999 -0700 <zone>[ m=±...]"。
	// 使用 time.FixedZone("UTC+8", ...)、time.FixedZone("Asia/Shanghai", ...) 或空名时，
	// zone 名无法被标准 layout "MST" 解析，依据前置数字偏移 ±HHMM 即可准确还原时刻。
	parts := strings.Fields(s)
	if len(parts) < 3 || len(parts) > 5 {
		return time.Time{}, false
	}
	if len(parts) == 5 && !strings.HasPrefix(parts[4], "m=+") && !strings.HasPrefix(parts[4], "m=-") {
		return time.Time{}, false
	}
	parsed, err := time.Parse("2006-01-02 15:04:05.999999999 -0700", parts[0]+" "+parts[1]+" "+parts[2])
	if err != nil {
		return time.Time{}, false
	}
	return parsed.In(loc), true
}

func translateReadErr(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func translateWriteErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrAlreadyExists) {
		return err
	}
	if isUniqueViolationErr(err) {
		return fmt.Errorf("%w: %w", ErrAlreadyExists, err)
	}
	return err
}

func isUniqueViolationErr(err error) bool {
	if err == nil {
		return false
	}
	if matchDirectUniqueErr(err) {
		return true
	}
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		for _, sub := range multi.Unwrap() {
			if isUniqueViolationErr(sub) {
				return true
			}
		}
		return false
	}
	if next := errors.Unwrap(err); next != nil {
		return isUniqueViolationErr(next)
	}
	return false
}

func matchDirectUniqueErr(err error) bool {
	if sqlStateErr, ok := err.(interface{ SQLState() string }); ok && sqlStateErr.SQLState() == "23505" {
		return true
	}
	if matchDriverStructCode(err) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "duplicate entry") ||
		strings.Contains(msg, "error 1062") ||
		strings.Contains(msg, "duplicate key value violates unique constraint") ||
		strings.Contains(msg, "unique constraint failed") ||
		strings.Contains(msg, "primary key constraint failed")
}

func matchDriverStructCode(err error) bool {
	v := reflect.ValueOf(err)
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return false
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return false
	}
	// MySQL: Number uint16 == 1062
	if f := v.FieldByName("Number"); f.IsValid() && f.CanUint() && f.Uint() == 1062 {
		return true
	}
	// SQLite (mattn/go-sqlite3): ExtendedCode int == 1555 (PRIMARYKEY) or 2067 (UNIQUE)
	if f := v.FieldByName("ExtendedCode"); f.IsValid() && f.CanInt() {
		code := f.Int()
		if code == 1555 || code == 2067 {
			return true
		}
	}
	return false
}
