package perm

import (
	"context"
	"strings"
	"testing"
	"time"
)

// 回归：PostgreSQL 下 PurgeSubject 必须在任何 DELETE 之前依次获取 gr→fr→dr→(USER)ur 的同主体咨询锁，
// 锁键需与覆盖写/增删写一致，否则撤权可能与并发授权写交错而残留授权。
func TestPostgresPurgeSubjectTakesOrderedLocksBeforeDelete(t *testing.T) {
	ctx := context.Background()

	userRunner := &recordingSQLRunner{}
	userTx := &sqlTxStore{sqlRepo: &sqlRepo{runner: userRunner, dialect: Postgres, loc: time.UTC}}
	if err := userTx.PurgeSubject(ctx, "shop", User("u1")); err != nil {
		t.Fatal(err)
	}
	assertPurgeLockOrder(t, userRunner, []int64{
		advisoryLockKey("gr", "shop", "USER:u1"),
		advisoryLockKey("fr", "shop", "USER:u1"),
		advisoryLockKey("dr", "shop", "USER:u1"),
		advisoryLockKey("ur", "shop", "u1"),
	})

	deptRunner := &recordingSQLRunner{}
	deptTx := &sqlTxStore{sqlRepo: &sqlRepo{runner: deptRunner, dialect: Postgres, loc: time.UTC}}
	if err := deptTx.PurgeSubject(ctx, "shop", Sub("DEPT", "d1")); err != nil {
		t.Fatal(err)
	}
	assertPurgeLockOrder(t, deptRunner, []int64{
		advisoryLockKey("gr", "shop", "DEPT:d1"),
		advisoryLockKey("fr", "shop", "DEPT:d1"),
		advisoryLockKey("dr", "shop", "DEPT:d1"),
	})
}

// 回归：数据范围与字段覆盖写的咨询锁按主体加锁，不随规则码/权限码变化，才能与 PurgeSubject 串行。
func TestPostgresGrantOverwriteLocksAreSubjectLevel(t *testing.T) {
	ctx := context.Background()
	wantDR := advisoryLockKey("dr", "shop", "USER:u1")
	for _, rule := range []string{"stores", "depts"} {
		r := &recordingSQLRunner{}
		tx := &sqlTxStore{sqlRepo: &sqlRepo{runner: r, dialect: Postgres, loc: time.UTC}}
		_, _ = tx.ReplaceDataGrants(ctx, "shop", "USER:u1", rule, []string{"s1"})
		if got := firstLockKey(t, r); got != wantDR {
			t.Fatalf("ReplaceDataGrants(rule=%s) lock key = %d, want subject-level %d", rule, got, wantDR)
		}
	}

	r := &recordingSQLRunner{}
	tx := &sqlTxStore{sqlRepo: &sqlRepo{runner: r, dialect: Postgres, loc: time.UTC}}
	_, _ = tx.ReplaceFieldGrants(ctx, "shop", "USER:u1", "p1", FieldAccess{"f1": Read})
	if got, want := firstLockKey(t, r), advisoryLockKey("fr", "shop", "USER:u1"); got != want {
		t.Fatalf("ReplaceFieldGrants lock key = %d, want subject-level %d", got, want)
	}
}

func firstLockKey(t *testing.T, r *recordingSQLRunner) int64 {
	t.Helper()
	if len(r.execQueries) == 0 || r.execQueries[0] != "SELECT pg_advisory_xact_lock($1)" {
		t.Fatalf("first statement is not an advisory lock: %v", r.execQueries)
	}
	return r.execArgs[0][0].(int64)
}

func assertPurgeLockOrder(t *testing.T, r *recordingSQLRunner, want []int64) {
	t.Helper()
	var got []int64
	deleted := false
	for i, q := range r.execQueries {
		if strings.HasPrefix(q, "DELETE") {
			deleted = true
			break
		}
		if q == "SELECT pg_advisory_xact_lock($1)" {
			got = append(got, r.execArgs[i][0].(int64))
		}
	}
	if !deleted {
		t.Fatalf("PurgeSubject issued no DELETE: %v", r.execQueries)
	}
	if len(got) != len(want) {
		t.Fatalf("advisory locks before first DELETE = %d, want %d (queries=%v)", len(got), len(want), r.execQueries)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("lock #%d = %d, want %d", i, got[i], want[i])
		}
	}
}
