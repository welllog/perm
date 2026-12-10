package perm

import (
	"context"
	"database/sql"
	_ "embed"
	"fmt"
	"strings"
)

//go:embed schema/mysql/0001_init.sql
var mysqlInitSQL string

//go:embed schema/postgres/0001_init.sql
var postgresInitSQL string

//go:embed schema/sqlite/0001_init.sql
var sqliteInitSQL string

// SchemaSQL 返回指定数据库方言的内置建表 DDL 脚本，便于接入业务自己的数据库迁移工具。
func SchemaSQL(dialect Dialect) (string, error) {
	switch dialect {
	case MySQL:
		return mysqlInitSQL, nil
	case Postgres:
		return postgresInitSQL, nil
	case SQLite:
		return sqliteInitSQL, nil
	default:
		return "", fmt.Errorf("%w: unsupported dialect %q", ErrInvalid, dialect)
	}
}

// Migrate 使用内置建表 DDL 初始化数据库表结构与索引（幂等执行 CREATE TABLE/INDEX IF NOT EXISTS）。
// 生产环境建议审阅 SchemaSQL 输出后纳入业务自身的迁移流水线执行。
func Migrate(ctx context.Context, db *sql.DB, dialect Dialect) error {
	if db == nil {
		return fmt.Errorf("%w: DB is required", ErrInvalid)
	}
	raw, err := SchemaSQL(dialect)
	if err != nil {
		return err
	}
	stmts := splitSQLStatements(raw)
	for _, stmt := range stmts {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

func splitSQLStatements(raw string) []string {
	lines := strings.Split(raw, "\n")
	var cleaned strings.Builder
	cleaned.Grow(len(raw))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "--") || trimmed == "" {
			continue
		}
		cleaned.WriteString(line)
		cleaned.WriteByte('\n')
	}

	parts := strings.Split(cleaned.String(), ";")
	stmts := make([]string, 0, len(parts))
	for _, part := range parts {
		stmt := strings.TrimSpace(part)
		if stmt != "" {
			stmts = append(stmts, stmt)
		}
	}
	return stmts
}
