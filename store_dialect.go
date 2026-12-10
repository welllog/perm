package perm

import (
	"strconv"
	"strings"
)

func validDialect(d Dialect) bool {
	return d == MySQL || d == Postgres || d == SQLite
}

func (d Dialect) rebind(query string) string {
	if d != Postgres {
		return query
	}
	var b strings.Builder
	b.Grow(len(query) + 16)
	inSingleQuote := false
	paramIdx := 1
	for i := 0; i < len(query); i++ {
		ch := query[i]
		if ch == '\'' {
			b.WriteByte(ch)
			if inSingleQuote && i+1 < len(query) && query[i+1] == '\'' {
				b.WriteByte('\'')
				i++
				continue
			}
			inSingleQuote = !inSingleQuote
			continue
		}
		if ch == '?' && !inSingleQuote {
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(paramIdx))
			paramIdx++
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func (d Dialect) forUpdateClause() string {
	if d == SQLite {
		return ""
	}
	return " FOR UPDATE"
}

func (d Dialect) castIntExpr() string {
	if d == MySQL {
		return "CAST(? AS SIGNED)"
	}
	return "CAST(? AS INTEGER)"
}

func (d Dialect) castBigIntExpr() string {
	switch d {
	case MySQL:
		return "CAST(? AS SIGNED)"
	case Postgres:
		return "CAST(? AS BIGINT)"
	default:
		return "CAST(? AS INTEGER)"
	}
}

func (d Dialect) subjectTypePrefixClause(col, subjectType string) (string, []any) {
	if d == SQLite {
		// SQLite LIKE 对 ASCII 默认不区分大小写，使用 BINARY 范围区间确保精确区分大小写并复用 B-Tree 索引。
		return "(" + col + " >= ? AND " + col + " < ?)", []any{subjectType + ":", subjectType + ";"}
	}
	return col + " LIKE ? ESCAPE '!'", []any{likeEscaper.Replace(subjectType) + ":%"}
}

func writeInsertValues(b *strings.Builder, prefix, table string, cols []string, rowCount int) {
	if len(cols) == 0 || rowCount <= 0 {
		panic("perm: invalid insert SQL arguments")
	}
	b.WriteString(prefix)
	b.WriteString(table)
	b.WriteString(" (")
	b.WriteString(strings.Join(cols, ", "))
	b.WriteString(") VALUES ")
	rowPlaceholder := "(" + repeatPlaceholders(len(cols)) + ")"
	for i := range rowCount {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(rowPlaceholder)
	}
}

func buildInsertSQL(table string, cols []string, rowCount int) string {
	var b strings.Builder
	writeInsertValues(&b, "INSERT INTO ", table, cols, rowCount)
	return b.String()
}

func (d Dialect) buildInsertIgnoreSQL(table string, cols []string, conflictCols []string, rowCount int) string {
	var b strings.Builder
	prefix := "INSERT INTO "
	if d == MySQL {
		prefix = "INSERT IGNORE INTO "
	}
	writeInsertValues(&b, prefix, table, cols, rowCount)
	if d != MySQL {
		b.WriteString(" ON CONFLICT (")
		b.WriteString(strings.Join(conflictCols, ", "))
		b.WriteString(") DO NOTHING")
	}
	return b.String()
}

func (d Dialect) buildUpsertSQL(table string, cols []string, conflictCols []string, updateCols []string, rowCount int) string {
	var b strings.Builder
	writeInsertValues(&b, "INSERT INTO ", table, cols, rowCount)
	if d == MySQL {
		// 设计取舍（Intentional Trade-off）：使用旧式 VALUES(col) 语法而非 MySQL 8.0.19+ 的行别名（AS excluded）语法。
		// 理由：TiDB/MariaDB/OceanBase 等 MySQL 协议家族数据库不支持行别名语法，而 VALUES() 为全家族通用，
		// 以接受 MySQL 8.0.20+ 的弃用告警（1287）换取家族内跨库兼容。
		// 适用前提：目标 MySQL 家族数据库仍支持 VALUES() 函数；MySQL 已声明未来版本将移除该函数，届时需按版本引入方言开关。
		b.WriteString(" ON DUPLICATE KEY UPDATE ")
		for i, col := range updateCols {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(col)
			b.WriteString(" = VALUES(")
			b.WriteString(col)
			b.WriteString(")")
		}
		return b.String()
	}
	b.WriteString(" ON CONFLICT (")
	b.WriteString(strings.Join(conflictCols, ", "))
	b.WriteString(") DO UPDATE SET ")
	for i, col := range updateCols {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(col)
		b.WriteString(" = EXCLUDED.")
		b.WriteString(col)
	}
	return b.String()
}

type whereBuilder struct {
	buf  strings.Builder
	args []any
}

func newWhereBuilder(argCap int) *whereBuilder {
	wb := &whereBuilder{}
	if argCap > 0 {
		wb.args = make([]any, 0, argCap)
	}
	return wb
}

func (w *whereBuilder) writePrefix() {
	if w.buf.Len() == 0 {
		w.buf.WriteString(" WHERE ")
	} else {
		w.buf.WriteString(" AND ")
	}
}

func (w *whereBuilder) and(expr string, args ...any) *whereBuilder {
	w.writePrefix()
	w.buf.WriteString(expr)
	w.args = append(w.args, args...)
	return w
}

func (w *whereBuilder) eq(col string, val any) *whereBuilder {
	w.writePrefix()
	w.buf.WriteString(col)
	w.buf.WriteString(" = ?")
	w.args = append(w.args, val)
	return w
}

func (w *whereBuilder) inStrings(col string, vals []string) *whereBuilder {
	if len(vals) == 0 {
		panic("perm: empty IN slice")
	}
	w.writePrefix()
	w.buf.WriteString(col)
	w.buf.WriteString(" IN (")
	for i, v := range vals {
		if i > 0 {
			w.buf.WriteString(", ")
		}
		w.buf.WriteByte('?')
		w.args = append(w.args, v)
	}
	w.buf.WriteByte(')')
	return w
}

func (w *whereBuilder) clause() string {
	return w.buf.String()
}

func (w *whereBuilder) argsWith(extra ...any) []any {
	out := make([]any, 0, len(w.args)+len(extra))
	out = append(out, w.args...)
	out = append(out, extra...)
	return out
}

func buildTupleOrClause(cols []string, rowCount int) string {
	if len(cols) == 0 || rowCount <= 0 {
		panic("perm: invalid tuple OR clause arguments")
	}
	var tupleBuf strings.Builder
	tupleBuf.WriteByte('(')
	for i, col := range cols {
		if i > 0 {
			tupleBuf.WriteString(" AND ")
		}
		tupleBuf.WriteString(col)
		tupleBuf.WriteString(" = ?")
	}
	tupleBuf.WriteByte(')')
	tuple := tupleBuf.String()

	var b strings.Builder
	b.Grow(2 + rowCount*len(tuple) + (rowCount-1)*4)
	b.WriteByte('(')
	for i := range rowCount {
		if i > 0 {
			b.WriteString(" OR ")
		}
		b.WriteString(tuple)
	}
	b.WriteByte(')')
	return b.String()
}

type caseColBuilder struct {
	col  string
	buf  strings.Builder
	args []any
}

type caseUpdateBuilder struct {
	table  string
	keyCol string
	cols   []caseColBuilder
	keys   []string
}

func newCaseUpdateBuilder(table, keyCol string, colNames []string, rowCap int) *caseUpdateBuilder {
	if len(colNames) == 0 {
		panic("perm: empty caseUpdateBuilder columns")
	}
	cols := make([]caseColBuilder, len(colNames))
	for i, name := range colNames {
		cols[i].col = name
		cols[i].buf.WriteString("CASE ")
		cols[i].buf.WriteString(keyCol)
		if rowCap > 0 {
			cols[i].args = make([]any, 0, rowCap*2)
		}
	}
	var keys []string
	if rowCap > 0 {
		keys = make([]string, 0, rowCap)
	}
	return &caseUpdateBuilder{
		table:  table,
		keyCol: keyCol,
		cols:   cols,
		keys:   keys,
	}
}

func (b *caseUpdateBuilder) addKey(key string) {
	b.keys = append(b.keys, key)
}

func (b *caseUpdateBuilder) whenVal(colIdx int, key string, val any) {
	c := &b.cols[colIdx]
	c.buf.WriteString(" WHEN ? THEN ?")
	c.args = append(c.args, key, val)
}

func (b *caseUpdateBuilder) whenExpr(colIdx int, key string, expr string, vals ...any) {
	c := &b.cols[colIdx]
	c.buf.WriteString(" WHEN ? THEN ")
	c.buf.WriteString(expr)
	c.args = append(c.args, key)
	c.args = append(c.args, vals...)
}

func (b *caseUpdateBuilder) build(extraSet string, extraSetArgs []any, wb *whereBuilder) (string, []any) {
	if len(b.keys) == 0 {
		panic("perm: empty caseUpdateBuilder keys")
	}
	if wb == nil {
		wb = newWhereBuilder(len(b.keys))
	}
	wb.inStrings(b.keyCol, b.keys)
	whereClause := wb.clause()

	var q strings.Builder
	q.WriteString("UPDATE ")
	q.WriteString(b.table)
	q.WriteString(" SET ")

	totalArgs := len(extraSetArgs) + len(wb.args)
	for i := range b.cols {
		totalArgs += len(b.cols[i].args)
	}
	args := make([]any, 0, totalArgs)

	for i := range b.cols {
		if i > 0 {
			q.WriteString(", ")
		}
		q.WriteString(b.cols[i].col)
		q.WriteString(" = ")
		q.WriteString(b.cols[i].buf.String())
		q.WriteString(" END")
		args = append(args, b.cols[i].args...)
	}
	if extraSet != "" {
		q.WriteString(", ")
		q.WriteString(extraSet)
		args = append(args, extraSetArgs...)
	}
	q.WriteString(whereClause)
	args = append(args, wb.args...)
	return q.String(), args
}

func repeatPlaceholders(n int) string {
	if n <= 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(n*3 - 2)
	for i := range n {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteByte('?')
	}
	return b.String()
}

var likeEscaper = strings.NewReplacer("!", "!!", "%", "!%", "_", "!_")

func nullableJSONText(raw []byte) any {
	if len(raw) == 0 {
		return nil
	}
	return string(raw)
}
