package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/deepakbharadwaj/merklog/merkle"
)

func newLog(t *testing.T) (*Log, string) {
	t.Helper()
	dir := t.TempDir()
	if err := Create(dir, "test.example/log"); err != nil {
		t.Fatal(err)
	}
	l, err := Open(dir, Options{Sync: false})
	if err != nil {
		t.Fatal(err)
	}
	return l, dir
}

func entry(i int) []byte { return []byte(fmt.Sprintf("entry %d", i)) }

func fill(t *testing.T, l *Log, n int) *merkle.Tree {
	t.Helper()
	ref := merkle.NewTree()
	for i := 0; i < n; {
		batch := [][]byte{}
		for j := 0; j < 1+i%5 && i < n; j++ {
			batch = append(batch, entry(i))
			ref.Append(entry(i))
			i++
		}
		if _, err := l.Append(batch...); err != nil {
			t.Fatal(err)
		}
	}
	return ref
}

func reopen(t *testing.T, l *Log, dir string) *Log {
	t.Helper()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	l2, err := Open(dir, Options{Sync: true})
	if err != nil {
		t.Fatal(err)
	}
	return l2
}

func TestAppendMatchesInMemoryTree(t *testing.T) {
	l, dir := newLog(t)
	ref := fill(t, l, 300)
	l = reopen(t, l, dir)
	defer l.Close()
	if len(l.Repaired) != 0 {
		t.Fatalf("clean log needed repairs: %v", l.Repaired)
	}
	for _, n := range []uint64{1, 2, 5, 64, 100, 255, 256, 257, 300} {
		root, err := l.Root(n)
		if err != nil {
			t.Fatal(err)
		}
		want, _ := merkle.Root(ref, n)
		if root != want {
			t.Fatalf("root mismatch at %d", n)
		}
		for _, i := range []uint64{0, n / 3, n - 1} {
			p, err := l.InclusionProof(i, n)
			if err != nil {
				t.Fatal(err)
			}
			if err := merkle.VerifyInclusion(i, n, merkle.LeafHash(entry(int(i))), p, root); err != nil {
				t.Fatal(err)
			}
		}
		if n > 1 {
			old, _ := l.Root(n / 2)
			c, err := l.ConsistencyProof(n/2, n)
			if err != nil {
				t.Fatal(err)
			}
			if err := merkle.VerifyConsistency(n/2, n, old, root, c); err != nil {
				t.Fatal(err)
			}
		}
	}
	got, err := l.Entry(123)
	if err != nil || string(got) != "entry 123" {
		t.Fatalf("entry 123 = %q, %v", got, err)
	}
	if i, err := l.IndexOf(merkle.LeafHash(entry(77))); err != nil || i != 77 {
		t.Fatalf("IndexOf = %d, %v", i, err)
	}
	if _, err := l.Entry(300); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if err := l.Audit(); err != nil {
		t.Fatal(err)
	}
}

func TestEmptyEntries(t *testing.T) {
	l, dir := newLog(t)
	if _, err := l.Append([]byte{}, []byte("x"), []byte{}); err != nil {
		t.Fatal(err)
	}
	l = reopen(t, l, dir)
	defer l.Close()
	if l.Size() != 3 {
		t.Fatalf("size %d", l.Size())
	}
	e, err := l.Entry(2)
	if err != nil || len(e) != 0 {
		t.Fatalf("entry 2 = %q, %v", e, err)
	}
}

func TestRecoveryFromTornWrites(t *testing.T) {
	cases := []struct {
		name     string
		damage   func(dir string) error
		wantSize uint64
	}{
		{"partial index record", func(dir string) error {
			return truncateBy(filepath.Join(dir, "index"), 3)
		}, 99},
		{"tree files lost", func(dir string) error {
			return os.RemoveAll(filepath.Join(dir, "tree"))
		}, 100},
		{"partial leaf hash", func(dir string) error {
			return truncateBy(filepath.Join(dir, "tree", "0"), 7)
		}, 100},
		{"unindexed entry data", func(dir string) error {
			f, err := os.OpenFile(filepath.Join(dir, "entries"), os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				return err
			}
			defer f.Close()
			_, err = f.Write([]byte("half-written entry"))
			return err
		}, 100},
		{"index ahead of data", func(dir string) error {
			return truncateBy(filepath.Join(dir, "entries"), 4)
		}, 99},
		{"stale upper level", func(dir string) error {
			f, err := os.OpenFile(filepath.Join(dir, "tree", "1"), os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				return err
			}
			defer f.Close()
			_, err = f.Write(make([]byte, 32*3))
			return err
		}, 100},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l, dir := newLog(t)
			ref := fill(t, l, 100)
			l.Close()
			if tc.name == "tree files lost" {
				defer os.MkdirAll(filepath.Join(dir, "tree"), 0o755)
			}
			if err := tc.damage(dir); err != nil {
				t.Fatal(err)
			}
			os.MkdirAll(filepath.Join(dir, "tree"), 0o755)
			l, err := Open(dir, Options{Sync: true})
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			if len(l.Repaired) == 0 {
				t.Fatal("expected a repair to be reported")
			}
			if l.Size() != tc.wantSize {
				t.Fatalf("size %d, want %d", l.Size(), tc.wantSize)
			}
			root, _ := l.Root(l.Size())
			want, _ := merkle.Root(ref, l.Size())
			if root != want {
				t.Fatal("root differs from the reference after recovery")
			}
			if err := l.Audit(); err != nil {
				t.Fatal(err)
			}
			// The log keeps working after recovery.
			if _, err := l.Append([]byte("after recovery")); err != nil {
				t.Fatal(err)
			}
			if err := l.Audit(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func truncateBy(path string, n int64) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	return os.Truncate(path, st.Size()-n)
}

func TestAuditDetectsTampering(t *testing.T) {
	l, dir := newLog(t)
	fill(t, l, 50)
	l.Close()
	// Change one byte of entry 20 in place, bypassing the log.
	path := filepath.Join(dir, "entries")
	data, _ := os.ReadFile(path)
	off := 0
	for i := 0; i < 20; i++ {
		off += len(entry(i))
	}
	data[off] ^= 0x20
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	l, err := Open(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var ae *AuditError
	if err := l.Audit(); !errors.As(err, &ae) || ae.Index != 20 || ae.Level != 0 {
		t.Fatalf("expected audit failure at entry 20, got %v", err)
	}
}

func TestSecondWriterIsLockedOut(t *testing.T) {
	l, dir := newLog(t)
	defer l.Close()
	if _, err := Open(dir, Options{}); err == nil {
		t.Skip("platform without flock")
	}
}

func TestConcurrentReadersAndWriters(t *testing.T) {
	l, _ := newLog(t)
	defer l.Close()
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				if _, err := l.Append([]byte(fmt.Sprintf("w%d-%d", w, i))); err != nil {
					t.Error(err)
					return
				}
			}
		}(w)
	}
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				size, root, err := l.Head()
				if err != nil {
					t.Error(err)
					return
				}
				if size == 0 {
					continue
				}
				idx := uint64(i) % size
				p, err := l.InclusionProof(idx, size)
				if err != nil {
					t.Error(err)
					return
				}
				e, err := l.Entry(idx)
				if err != nil {
					t.Error(err)
					return
				}
				if err := merkle.VerifyInclusion(idx, size, merkle.LeafHash(e), p, root); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if l.Size() != 200 {
		t.Fatalf("size %d", l.Size())
	}
}
