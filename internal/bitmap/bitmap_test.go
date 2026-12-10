package bitmap

import (
	"bytes"
	"errors"
	"math"
	"slices"
	"testing"
)

func TestBitmapRoundtrip(t *testing.T) {
	p := SubjectPerms{Deny: []uint64{1, 128, 1000}}
	for _, uid := range []uint64{0, 7, 8, 127, 999} {
		if err := p.Allow.Set(uid); err != nil {
			t.Fatalf("set uid %d: %v", uid, err)
		}
	}
	raw := Encode(p)
	decoded, err := Decode(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !bytes.Equal(p.Allow, decoded.Allow) || !slices.Equal(p.Deny, decoded.Deny) {
		t.Fatalf("roundtrip mismatch: got %+v, want %+v", decoded, p)
	}
	for _, uid := range []uint64{0, 7, 8, 127, 999} {
		if !decoded.Allow.Has(uid) {
			t.Fatalf("expected uid %d set", uid)
		}
	}
	for _, uid := range []uint64{1, 1000, 9000} {
		if decoded.Allow.Has(uid) {
			t.Fatalf("expected uid %d unset", uid)
		}
	}
	decoded.Allow[0] = 0
	if bytes.Equal(decoded.Allow, p.Allow) {
		t.Fatal("expected decoded Allow copy to be independent")
	}

	empty, err := Decode(Encode(SubjectPerms{}))
	if err != nil {
		t.Fatalf("decode empty: %v", err)
	}
	if len(empty.Allow) != 0 || len(empty.Deny) != 0 {
		t.Fatalf("expected empty perms, got %+v", empty)
	}

	padded := SubjectPerms{Allow: Bitmap{0x05, 0x00, 0x00, 0x00}}
	trimmedDecoded, err := Decode(Encode(padded))
	if err != nil {
		t.Fatalf("decode padded: %v", err)
	}
	if !bytes.Equal(Bitmap{0x05}, trimmedDecoded.Allow) {
		t.Fatalf("expected trimmed allow [0x05], got %v", trimmedDecoded.Allow)
	}
	if !trimmedDecoded.Allow.Has(0) || !trimmedDecoded.Allow.Has(2) {
		t.Fatal("expected bits 0 and 2 set")
	}

	allZero := SubjectPerms{Allow: Bitmap{0x00, 0x00}}
	zeroDecoded, err := Decode(Encode(allZero))
	if err != nil {
		t.Fatalf("decode zero: %v", err)
	}
	if len(zeroDecoded.Allow) != 0 {
		t.Fatalf("expected empty allow, got %v", zeroDecoded.Allow)
	}
}

func TestBitmapMaxPermUIDBounds(t *testing.T) {
	var b Bitmap
	if err := b.Set(MaxPermUID); err != nil {
		t.Fatalf("set max uid: %v", err)
	}
	if !b.Has(MaxPermUID) {
		t.Fatal("expected MaxPermUID set")
	}

	decoded, err := Decode(Encode(SubjectPerms{Allow: b, Deny: []uint64{MaxPermUID}}))
	if err != nil {
		t.Fatalf("decode max uid: %v", err)
	}
	if !decoded.Allow.Has(MaxPermUID) || !slices.Equal(decoded.Deny, []uint64{MaxPermUID}) {
		t.Fatal("expected MaxPermUID set after decode")
	}

	if err := b.Set(MaxPermUID + 1); !errors.Is(err, ErrUIDOutOfRange) {
		t.Fatalf("expected ErrUIDOutOfRange, got %v", err)
	}
	if err := b.Set(math.MaxUint64); !errors.Is(err, ErrUIDOutOfRange) {
		t.Fatalf("expected ErrUIDOutOfRange, got %v", err)
	}

	for _, invalidDeny := range []uint64{MaxPermUID + 1, math.MaxUint64} {
		raw := Encode(SubjectPerms{Deny: []uint64{invalidDeny}})
		if _, err := Decode(raw); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("expected ErrCorrupt for deny uid %d, got %v", invalidDeny, err)
		}
		var dstAllow Bitmap
		var dstDeny []uint64
		if err := DecodeMerge(raw, &dstAllow, &dstDeny); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("expected DecodeMerge ErrCorrupt for deny uid %d, got %v", invalidDeny, err)
		}
		if len(dstAllow) != 0 || len(dstDeny) != 0 {
			t.Fatalf("expected clean state on DecodeMerge failure, got allow=%v deny=%v", dstAllow, dstDeny)
		}
	}
}

func TestBitmapOps(t *testing.T) {
	var b1, b2 Bitmap
	for _, uid := range []uint64{0, 3, 9, 20} {
		if err := b1.Set(uid); err != nil {
			t.Fatal(err)
		}
	}
	for _, uid := range []uint64{3, 15, 33} {
		if err := b2.Set(uid); err != nil {
			t.Fatal(err)
		}
	}

	b1.Or(b2)
	for _, uid := range []uint64{0, 3, 9, 15, 20, 33} {
		if !b1.Has(uid) {
			t.Fatalf("expected uid %d set after Or", uid)
		}
	}

	b1.Unset(3)
	b1.Clear(15, 9999)
	if b1.Has(3) || b1.Has(15) {
		t.Fatal("expected uids 3 and 15 cleared")
	}
	if !b1.Has(0) || !b1.Has(9) || !b1.Has(20) || !b1.Has(33) {
		t.Fatal("unexpected bit loss after Clear")
	}

	var active Bitmap
	for _, uid := range []uint64{0, 20} {
		if err := active.Set(uid); err != nil {
			t.Fatal(err)
		}
	}
	b1.Mask(active)
	if !b1.Has(0) || !b1.Has(20) || b1.Has(9) || b1.Has(33) {
		t.Fatal("Mask did not filter bits as expected")
	}
}

func TestCorruptBitmap(t *testing.T) {
	for _, raw := range [][]byte{
		nil,
		{255},
		{2, 0},
		{0, 1},
		{0, 0, 1},
		{255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255},
	} {
		if _, err := Decode(raw); err == nil {
			t.Fatalf("expected Decode error for %v", raw)
		}

		var allow Bitmap
		var deny []uint64
		if err := DecodeMerge(raw, &allow, &deny); err == nil {
			t.Fatalf("expected DecodeMerge error for %v", raw)
		}
		if len(allow) != 0 || len(deny) != 0 {
			t.Fatalf("expected clean slices on DecodeMerge failure, got allow=%v deny=%v", allow, deny)
		}
	}
}

func TestDecodeMerge(t *testing.T) {
	var p1, p2 SubjectPerms
	if err := p1.Allow.Set(1); err != nil {
		t.Fatal(err)
	}
	if err := p1.Allow.Set(9); err != nil {
		t.Fatal(err)
	}
	p1.Deny = []uint64{7}
	if err := p2.Allow.Set(2); err != nil {
		t.Fatal(err)
	}
	if err := p2.Allow.Set(65); err != nil {
		t.Fatal(err)
	}
	p2.Deny = []uint64{9, 100}

	var mergedAllow Bitmap
	var mergedDeny []uint64
	if err := DecodeMerge(Encode(p1), &mergedAllow, &mergedDeny); err != nil {
		t.Fatal(err)
	}
	if err := DecodeMerge(Encode(p2), &mergedAllow, &mergedDeny); err != nil {
		t.Fatal(err)
	}
	for _, uid := range []uint64{1, 2, 9, 65} {
		if !mergedAllow.Has(uid) {
			t.Fatalf("expected uid %d set", uid)
		}
	}
	if !slices.Equal([]uint64{7, 9, 100}, mergedDeny) {
		t.Fatalf("unexpected deny list: %v", mergedDeny)
	}

	snapshotAllow := append(Bitmap(nil), mergedAllow...)
	if err := DecodeMerge([]byte{1, 0xff, 2, 1}, &mergedAllow, &mergedDeny); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt, got %v", err)
	}
	if !bytes.Equal(snapshotAllow, mergedAllow) || !slices.Equal([]uint64{7, 9, 100}, mergedDeny) {
		t.Fatal("DecodeMerge corrupted existing state on error")
	}
}

func FuzzDecodePerms(f *testing.F) {
	f.Add([]byte{0, 0})
	f.Add([]byte{1, 255, 0})
	f.Add([]byte{0, 1, 127})
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := Decode(raw)
		var allow Bitmap
		var deny []uint64
		mergeErr := DecodeMerge(raw, &allow, &deny)
		if (err != nil) != (mergeErr != nil) {
			t.Fatalf("Decode err=%v vs DecodeMerge err=%v", err, mergeErr)
		}
		if err != nil {
			return
		}
		if !bytes.Equal(p.Allow, allow) || len(p.Deny) != len(deny) {
			t.Fatal("DecodeMerge mismatch")
		}
		q, err := Decode(Encode(p))
		if err != nil || !bytes.Equal(bytes.TrimRight(p.Allow, "\x00"), q.Allow) || len(p.Deny) != len(q.Deny) {
			t.Fatal("roundtrip failed")
		}
		for i := range p.Deny {
			if p.Deny[i] != q.Deny[i] || p.Deny[i] != deny[i] {
				t.Fatal("deny mismatch")
			}
		}
	})
}
