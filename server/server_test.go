package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/deepakbharadwaj/merklog/checkpoint"
	"github.com/deepakbharadwaj/merklog/merkle"
	"github.com/deepakbharadwaj/merklog/store"
)

const origin = "witness.example/log"

type fixture struct {
	srv    *Server
	http   *httptest.Server
	client *Client
	vkey   *checkpoint.Verifier
	signer *checkpoint.Signer
	log    *store.Log
}

func newFixture(t *testing.T, signer *checkpoint.Signer, token string) *fixture {
	t.Helper()
	dir := t.TempDir()
	if err := store.Create(dir, origin); err != nil {
		t.Fatal(err)
	}
	l, err := store.Open(dir, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	srv := New(Config{Log: l, Signer: signer, Token: token})
	hs := httptest.NewServer(srv)
	t.Cleanup(func() {
		hs.Close()
		srv.Close()
		l.Close()
	})
	v, _ := checkpoint.NewVerifier(signer.VerifierKey())
	return &fixture{srv: srv, http: hs, client: &Client{BaseURL: hs.URL, Token: token}, vkey: v, signer: signer, log: l}
}

func newSigner(t *testing.T) *checkpoint.Signer {
	t.Helper()
	skey, _, err := checkpoint.GenerateKey(origin)
	if err != nil {
		t.Fatal(err)
	}
	s, err := checkpoint.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestEndToEndProofs(t *testing.T) {
	f := newFixture(t, newSigner(t), "secret")
	ctx := context.Background()
	if _, err := (&Client{BaseURL: f.http.URL}).Add(ctx, []byte("x")); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 without token, got %v", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := f.client.Add(ctx, []byte(fmt.Sprintf("event %d", i))); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()

	signed, err := f.client.Checkpoint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := checkpoint.Verify(signed, origin, f.vkey)
	if err != nil {
		t.Fatal(err)
	}
	if cp.Size != 64 {
		t.Fatalf("size %d", cp.Size)
	}
	for i := uint64(0); i < cp.Size; i += 7 {
		data, err := f.client.Entry(ctx, i)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := f.client.InclusionProof(ctx, i, cp.Size)
		if err != nil {
			t.Fatal(err)
		}
		if err := merkle.VerifyInclusion(i, cp.Size, merkle.LeafHash(data), proof, cp.Root); err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
	}
	resp, err := http.Get(f.http.URL + "/proof/inclusion?index=99&size=64")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("out-of-range proof: status %d", resp.StatusCode)
	}
	resp, _ = http.Get(f.http.URL + "/entry/1000")
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing entry: status %d", resp.StatusCode)
	}
}

func TestWitnessFollowsAnHonestLog(t *testing.T) {
	f := newFixture(t, newSigner(t), "")
	ctx := context.Background()
	w := &Witness{Origin: origin, Verifier: f.vkey, StatePath: filepath.Join(t.TempDir(), "state")}
	for round := 0; round < 5; round++ {
		for i := 0; i < round*3; i++ {
			if _, err := f.client.Add(ctx, []byte(fmt.Sprintf("r%d-%d", round, i))); err != nil {
				t.Fatal(err)
			}
		}
		u, err := w.Check(ctx, f.client)
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		if round == 0 && !u.First {
			t.Fatal("first check should report First")
		}
	}
}

// A log operator who rewrites history keeps the same key, so every
// checkpoint is validly signed. Only the consistency check catches it.
func TestWitnessCatchesASplitView(t *testing.T) {
	signer := newSigner(t)
	honest := newFixture(t, signer, "")
	forked := newFixture(t, signer, "")
	ctx := context.Background()
	for i := 0; i < 10; i++ {
		honest.client.Add(ctx, []byte(fmt.Sprintf("tx %d", i)))
		entry := fmt.Sprintf("tx %d", i)
		if i == 6 {
			entry = "tx 6 (quietly altered)"
		}
		forked.client.Add(ctx, []byte(entry))
	}
	w := &Witness{Origin: origin, Verifier: honest.vkey, StatePath: filepath.Join(t.TempDir(), "state")}
	if _, err := w.Check(ctx, honest.client); err != nil {
		t.Fatal(err)
	}
	// Same size, different root.
	_, err := w.Check(ctx, forked.client)
	var me *MisbehaviourError
	if !errors.As(err, &me) || !strings.Contains(me.Evidence.Reason, "two different roots") {
		t.Fatalf("expected split-view evidence, got %v", err)
	}
	// Larger but inconsistent.
	forked.client.Add(ctx, []byte("tx 10"))
	_, err = w.Check(ctx, forked.client)
	if !errors.As(err, &me) || !strings.Contains(me.Evidence.Reason, "not an extension") {
		t.Fatalf("expected inconsistency evidence, got %v", err)
	}
	// The evidence verifies on its own with only the public key.
	a, err1 := checkpoint.Verify(me.Evidence.Previous, origin, honest.vkey)
	b, err2 := checkpoint.Verify(me.Evidence.Current, origin, honest.vkey)
	if err1 != nil || err2 != nil || a.Size == b.Size {
		t.Fatalf("evidence does not stand alone: %v %v", err1, err2)
	}
}

func TestWitnessCatchesARollback(t *testing.T) {
	signer := newSigner(t)
	big := newFixture(t, signer, "")
	small := newFixture(t, signer, "")
	ctx := context.Background()
	for i := 0; i < 8; i++ {
		big.client.Add(ctx, []byte{byte(i)})
		if i < 5 {
			small.client.Add(ctx, []byte{byte(i)})
		}
	}
	w := &Witness{Origin: origin, Verifier: big.vkey, StatePath: filepath.Join(t.TempDir(), "state")}
	if _, err := w.Check(ctx, big.client); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Check(ctx, small.client); !errors.Is(err, ErrMisbehaviour) {
		t.Fatalf("expected rollback to be detected, got %v", err)
	}
}

func TestWitnessRejectsForeignKeys(t *testing.T) {
	f := newFixture(t, newSigner(t), "")
	other := newSigner(t)
	v, _ := checkpoint.NewVerifier(other.VerifierKey())
	w := &Witness{Origin: origin, Verifier: v, StatePath: filepath.Join(t.TempDir(), "state")}
	if _, err := w.Check(context.Background(), f.client); !errors.Is(err, checkpoint.ErrSignature) {
		t.Fatalf("expected signature failure, got %v", err)
	}
}

func BenchmarkGroupCommit(b *testing.B) {
	dir := b.TempDir()
	store.Create(dir, origin)
	l, _ := store.Open(dir, store.Options{Sync: true})
	defer l.Close()
	skey, _, _ := checkpoint.GenerateKey(origin)
	signer, _ := checkpoint.NewSigner(skey)
	srv := New(Config{Log: l, Signer: signer})
	defer srv.Close()
	b.SetParallelism(32) // many concurrent writers, as on a busy server
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := srv.Submit([]byte("benchmark")); err != nil {
				b.Error(err)
			}
		}
	})
}
