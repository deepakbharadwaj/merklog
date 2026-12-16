package checkpoint

import (
	"errors"
	"strings"
	"testing"

	"github.com/deepakbharadwaj/merklog/merkle"
	"golang.org/x/mod/sumdb/note"
)

func mustSigner(t *testing.T, name string) (*Signer, *Verifier) {
	t.Helper()
	skey, vkey, err := GenerateKey(name)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(vkey)
	if err != nil {
		t.Fatal(err)
	}
	if s.VerifierKey() != vkey {
		t.Fatalf("verifier key mismatch")
	}
	return s, v
}

func sample() Checkpoint {
	tree := merkle.NewTree()
	for _, s := range []string{"a", "b", "c"} {
		tree.Append([]byte(s))
	}
	return Checkpoint{Origin: "example.com/log", Size: tree.Size(), Root: tree.Root()}
}

func TestRoundTrip(t *testing.T) {
	s, v := mustSigner(t, "example.com/log")
	cp := sample()
	cp.Extensions = []string{"timestamp 1700000000"}
	signed, err := Sign(cp, s)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(signed, "example.com/log", v)
	if err != nil {
		t.Fatal(err)
	}
	if got.Size != cp.Size || got.Root != cp.Root || got.Extensions[0] != "timestamp 1700000000" {
		t.Fatalf("round trip changed the checkpoint: %+v", got)
	}
}

func TestRejections(t *testing.T) {
	s, v := mustSigner(t, "example.com/log")
	other, otherV := mustSigner(t, "example.com/log")
	signed, _ := Sign(sample(), s)

	if _, err := Verify(signed, "example.com/log", otherV); !errors.Is(err, ErrSignature) {
		t.Fatalf("a different key with the same name must not verify: %v", err)
	}
	tampered := []byte(strings.Replace(string(signed), "\n3\n", "\n4\n", 1))
	if _, err := Verify(tampered, "", v); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered size accepted: %v", err)
	}
	if _, err := Verify(signed, "other.example/log", v); err == nil {
		t.Fatal("wrong origin accepted")
	}
	// A note signed by several keys verifies with any one of them.
	both, _ := Sign(sample(), s, other)
	if _, err := Verify(both, "", otherV); err != nil {
		t.Fatalf("cosigned note: %v", err)
	}
	if _, err := Parse("origin\n01\nAAAA\n"); err == nil {
		t.Fatal("leading zero in size accepted")
	}
}

// Notes and keys must be interchangeable with golang.org/x/mod/sumdb/note,
// the implementation behind the Go checksum database.
func TestInteropWithXModNote(t *testing.T) {
	skey, vkey, err := note.GenerateKey(nil, "sum.example/log")
	if err != nil {
		t.Fatal(err)
	}
	ours, err := NewSigner(skey)
	if err != nil {
		t.Fatalf("parse x/mod signer key: %v", err)
	}
	cp := sample()
	cp.Origin = "sum.example/log"
	signed, err := Sign(cp, ours)
	if err != nil {
		t.Fatal(err)
	}
	theirV, err := note.NewVerifier(vkey)
	if err != nil {
		t.Fatal(err)
	}
	n, err := note.Open(signed, note.VerifierList(theirV))
	if err != nil {
		t.Fatalf("x/mod rejected our note: %v", err)
	}
	if n.Text != cp.Text() {
		t.Fatalf("text mismatch")
	}

	theirS, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := note.Sign(&note.Note{Text: cp.Text()}, theirS)
	if err != nil {
		t.Fatal(err)
	}
	ourV, err := NewVerifier(vkey)
	if err != nil {
		t.Fatalf("parse x/mod verifier key: %v", err)
	}
	if _, err := Verify(theirs, "sum.example/log", ourV); err != nil {
		t.Fatalf("we rejected an x/mod note: %v", err)
	}

	ourSkey, ourVkey, _ := GenerateKey("ours.example/log")
	if _, err := note.NewSigner(ourSkey); err != nil {
		t.Fatalf("x/mod rejected our signer key: %v", err)
	}
	if _, err := note.NewVerifier(ourVkey); err != nil {
		t.Fatalf("x/mod rejected our verifier key: %v", err)
	}
}
