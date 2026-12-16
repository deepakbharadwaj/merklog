package merkle

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"testing"
)

// The reference functions below transcribe RFC 9162 section 2.1 literally,
// recursing over the leaf list. They are slow and obviously correct, and the
// optimised implementation is checked against them.

func refMTH(leaves [][]byte) Hash {
	n := len(leaves)
	switch n {
	case 0:
		return EmptyRoot
	case 1:
		return LeafHash(leaves[0])
	}
	k := int(largestPowerOfTwoBelow(uint64(n)))
	return NodeHash(refMTH(leaves[:k]), refMTH(leaves[k:]))
}

func refPath(m int, leaves [][]byte) []Hash {
	n := len(leaves)
	if n == 1 {
		return nil
	}
	k := int(largestPowerOfTwoBelow(uint64(n)))
	if m < k {
		return append(refPath(m, leaves[:k]), refMTH(leaves[k:]))
	}
	return append(refPath(m-k, leaves[k:]), refMTH(leaves[:k]))
}

func refSubproof(m int, leaves [][]byte, b bool) []Hash {
	n := len(leaves)
	if m == n {
		if b {
			return nil
		}
		return []Hash{refMTH(leaves)}
	}
	k := int(largestPowerOfTwoBelow(uint64(n)))
	if m <= k {
		return append(refSubproof(m, leaves[:k], b), refMTH(leaves[k:]))
	}
	return append(refSubproof(m-k, leaves[k:], false), refMTH(leaves[:k]))
}

func leaves(n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		out[i] = []byte(fmt.Sprintf("leaf-%d", i))
	}
	return out
}

func equalPaths(a, b []Hash) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Test vectors from RFC 6962 implementations (also used by certificate-transparency-go).
var vectorLeaves = []string{"", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"}

var vectorRoots = []string{
	"6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
	"fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
	"aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
	"d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
	"4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
	"76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
	"ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
	"5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
}

func TestKnownRoots(t *testing.T) {
	if hex.EncodeToString(EmptyRoot[:]) != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("empty root mismatch")
	}
	tree := NewTree()
	for i, l := range vectorLeaves {
		data, _ := hex.DecodeString(l)
		tree.Append(data)
		root := tree.Root()
		if got := hex.EncodeToString(root[:]); got != vectorRoots[i] {
			t.Fatalf("size %d: root %s, want %s", i+1, got, vectorRoots[i])
		}
	}
}

func TestAgainstReference(t *testing.T) {
	const maxSize = 70
	all := leaves(maxSize)
	tree := NewTree()
	for n := 1; n <= maxSize; n++ {
		tree.Append(all[n-1])
		root, err := Root(tree, uint64(n))
		if err != nil {
			t.Fatal(err)
		}
		if want := refMTH(all[:n]); root != want {
			t.Fatalf("root mismatch at size %d", n)
		}
		for m := 0; m < n; m++ {
			proof, err := InclusionProof(tree, uint64(m), uint64(n))
			if err != nil {
				t.Fatal(err)
			}
			if !equalPaths(proof, refPath(m, all[:n])) {
				t.Fatalf("inclusion proof mismatch for leaf %d in size %d", m, n)
			}
			if err := VerifyInclusion(uint64(m), uint64(n), LeafHash(all[m]), proof, root); err != nil {
				t.Fatalf("leaf %d size %d: %v", m, n, err)
			}
		}
		for m := 1; m < n; m++ {
			proof, err := ConsistencyProof(tree, uint64(m), uint64(n))
			if err != nil {
				t.Fatal(err)
			}
			if !equalPaths(proof, refSubproof(m, all[:n], true)) {
				t.Fatalf("consistency proof mismatch %d -> %d", m, n)
			}
			if err := VerifyConsistency(uint64(m), uint64(n), refMTH(all[:m]), root, proof); err != nil {
				t.Fatalf("consistency %d -> %d: %v", m, n, err)
			}
		}
	}
}

func TestHistoricalProofsFromALargerTree(t *testing.T) {
	all := leaves(100)
	tree := NewTree()
	for _, l := range all {
		tree.Append(l)
	}
	// Proofs for older tree sizes must still be answerable after growth.
	for _, n := range []int{1, 2, 3, 7, 8, 9, 33, 64, 65, 99} {
		root, _ := Root(tree, uint64(n))
		for _, m := range []int{0, n / 2, n - 1} {
			proof, err := InclusionProof(tree, uint64(m), uint64(n))
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyInclusion(uint64(m), uint64(n), LeafHash(all[m]), proof, root); err != nil {
				t.Fatalf("leaf %d size %d: %v", m, n, err)
			}
		}
	}
}

func TestTamperedProofsAreRejected(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	all := leaves(150)
	tree := NewTree()
	for _, l := range all {
		tree.Append(l)
	}
	for trial := 0; trial < 2000; trial++ {
		n := uint64(rng.Intn(149) + 2)
		m := uint64(rng.Intn(int(n)))
		root, _ := Root(tree, n)
		proof, _ := InclusionProof(tree, m, n)
		leaf := LeafHash(all[m])

		if len(proof) > 0 {
			bad := append([]Hash(nil), proof...)
			i := rng.Intn(len(bad))
			bad[i][rng.Intn(HashSize)] ^= byte(1 + rng.Intn(255))
			if VerifyInclusion(m, n, leaf, bad, root) == nil {
				t.Fatalf("flipped byte accepted (leaf %d size %d)", m, n)
			}
			if VerifyInclusion(m, n, leaf, proof[:len(proof)-1], root) == nil {
				t.Fatalf("truncated proof accepted (leaf %d size %d)", m, n)
			}
		}
		if VerifyInclusion(m, n, leaf, append(append([]Hash(nil), proof...), Hash{}), root) == nil {
			t.Fatalf("extended proof accepted (leaf %d size %d)", m, n)
		}
		// A proof only proves its own position.
		if other := (m + 1) % n; VerifyInclusion(other, n, leaf, proof, root) == nil {
			t.Fatalf("proof for %d accepted at %d (size %d)", m, other, n)
		}
		if VerifyInclusion(m, n, LeafHash([]byte("forged")), proof, root) == nil {
			t.Fatalf("forged leaf accepted")
		}

		first := uint64(rng.Intn(int(n)-1) + 1)
		oldRoot, _ := Root(tree, first)
		cproof, _ := ConsistencyProof(tree, first, n)
		if err := VerifyConsistency(first, n, oldRoot, root, cproof); err != nil {
			t.Fatalf("valid consistency rejected %d -> %d: %v", first, n, err)
		}
		bad := append([]Hash(nil), cproof...)
		bad[rng.Intn(len(bad))][0] ^= 0x80
		if VerifyConsistency(first, n, oldRoot, root, bad) == nil {
			t.Fatalf("tampered consistency proof accepted %d -> %d", first, n)
		}
		forkedOld := oldRoot
		forkedOld[5] ^= 1
		if VerifyConsistency(first, n, forkedOld, root, cproof) == nil {
			t.Fatalf("forked history accepted %d -> %d", first, n)
		}
	}
}

func TestEdgeCases(t *testing.T) {
	tree := NewTree()
	tree.Append([]byte("a"))
	if _, err := InclusionProof(tree, 1, 1); !errors.Is(err, ErrOutOfRange) {
		t.Fatalf("expected ErrOutOfRange, got %v", err)
	}
	if err := VerifyInclusion(1, 1, LeafHash([]byte("a")), nil, tree.Root()); !errors.Is(err, ErrVerification) {
		t.Fatalf("index == size must fail, got %v", err)
	}
	if err := VerifyInclusion(0, 1, LeafHash([]byte("a")), nil, tree.Root()); err != nil {
		t.Fatalf("single-leaf tree: %v", err)
	}
	if err := VerifyConsistency(3, 3, Hash{1}, Hash{1}, nil); err != nil {
		t.Fatalf("equal sizes: %v", err)
	}
	if VerifyConsistency(3, 3, Hash{1}, Hash{1}, []Hash{{}}) == nil {
		t.Fatal("non-empty proof for equal sizes accepted")
	}
	if VerifyConsistency(3, 3, Hash{1}, Hash{2}, nil) == nil {
		t.Fatal("different roots at equal size accepted")
	}
	if VerifyConsistency(2, 5, Hash{1}, Hash{2}, nil) == nil {
		t.Fatal("empty proof accepted")
	}
	if VerifyConsistency(5, 2, Hash{1}, Hash{2}, nil) == nil {
		t.Fatal("shrinking tree accepted")
	}
}

func BenchmarkAppend(b *testing.B) {
	tree := NewTree()
	data := []byte("benchmark entry")
	for i := 0; i < b.N; i++ {
		tree.Append(data)
	}
}

func BenchmarkInclusionProof(b *testing.B) {
	tree := NewTree()
	for i := 0; i < 1<<20; i++ {
		tree.Append([]byte{byte(i), byte(i >> 8), byte(i >> 16)})
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := InclusionProof(tree, uint64(i)%tree.Size(), tree.Size()); err != nil {
			b.Fatal(err)
		}
	}
}
