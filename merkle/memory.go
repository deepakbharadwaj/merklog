package merkle

import "fmt"

// Tree is an in-memory append-only Merkle tree. It stores the hash of every
// complete aligned subtree, so appends are O(log n) amortised and proofs are
// O(log n) lookups. It is safe for use by one goroutine at a time.
type Tree struct {
	levels [][]Hash
}

// NewTree returns an empty tree.
func NewTree() *Tree { return &Tree{} }

// Size returns the number of leaves.
func (t *Tree) Size() uint64 {
	if len(t.levels) == 0 {
		return 0
	}
	return uint64(len(t.levels[0]))
}

// AppendLeafHash adds a leaf hash and returns its index.
func (t *Tree) AppendLeafHash(leaf Hash) uint64 {
	if len(t.levels) == 0 {
		t.levels = append(t.levels, nil)
	}
	t.levels[0] = append(t.levels[0], leaf)
	index := uint64(len(t.levels[0]) - 1)
	// Each completed pair produces a parent one level up.
	h, i := leaf, index
	for level := 0; i&1 == 1; level++ {
		h = NodeHash(t.levels[level][i-1], h)
		i >>= 1
		if len(t.levels) == level+1 {
			t.levels = append(t.levels, nil)
		}
		t.levels[level+1] = append(t.levels[level+1], h)
	}
	return index
}

// Append hashes data as a leaf and adds it.
func (t *Tree) Append(data []byte) uint64 { return t.AppendLeafHash(LeafHash(data)) }

// Node implements NodeSource.
func (t *Tree) Node(level uint, index uint64) (Hash, error) {
	if int(level) >= len(t.levels) || index >= uint64(len(t.levels[level])) {
		return Hash{}, fmt.Errorf("%w: node (%d,%d)", ErrOutOfRange, level, index)
	}
	return t.levels[level][index], nil
}

// Root returns the current root hash.
func (t *Tree) Root() Hash {
	r, err := Root(t, t.Size())
	if err != nil {
		panic(err) // unreachable: all nodes of a complete tree exist
	}
	return r
}
