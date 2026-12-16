// Package merkle implements the Merkle tree hashing, proof generation and
// proof verification algorithms of RFC 9162 (Certificate Transparency 2.0),
// section 2.1, using SHA-256.
//
// Proof generation works against any NodeSource that can return the hash of
// a complete, aligned subtree. That keeps every proof O(log n) in hash reads,
// whether the tree lives in memory or in files.
package merkle

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math/bits"
)

// HashSize is the size of a SHA-256 digest.
const HashSize = sha256.Size

// Hash is a node or leaf hash.
type Hash [HashSize]byte

// EmptyRoot is the root of a tree with no leaves: SHA-256 of the empty string.
var EmptyRoot = Hash(sha256.Sum256(nil))

// LeafHash returns SHA-256(0x00 || data).
func LeafHash(data []byte) Hash {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(data)
	var out Hash
	h.Sum(out[:0])
	return out
}

// NodeHash returns SHA-256(0x01 || left || right).
func NodeHash(left, right Hash) Hash {
	var buf [1 + 2*HashSize]byte
	buf[0] = 0x01
	copy(buf[1:], left[:])
	copy(buf[1+HashSize:], right[:])
	return Hash(sha256.Sum256(buf[:]))
}

// NodeSource returns the hash of the complete subtree of 2^level leaves that
// starts at leaf index*2^level. Implementations only need to answer for
// subtrees that lie entirely within the current tree.
type NodeSource interface {
	Node(level uint, index uint64) (Hash, error)
}

// ErrOutOfRange is returned when an index or size is outside the tree.
var ErrOutOfRange = errors.New("merkle: index or size out of range")

// largestPowerOfTwoBelow returns the largest power of two strictly less than n (n > 1).
func largestPowerOfTwoBelow(n uint64) uint64 {
	return uint64(1) << (bits.Len64(n-1) - 1)
}

func isPowerOfTwo(n uint64) bool { return n != 0 && n&(n-1) == 0 }

// subtreeHash returns MTH(D[start:end]). Ranges produced by the RFC
// recursion decompose into O(log n) complete aligned subtrees.
func subtreeHash(src NodeSource, start, end uint64) (Hash, error) {
	size := end - start
	if size == 0 {
		return EmptyRoot, nil
	}
	if isPowerOfTwo(size) && start%size == 0 {
		return src.Node(uint(bits.TrailingZeros64(size)), start/size)
	}
	k := largestPowerOfTwoBelow(size)
	left, err := subtreeHash(src, start, start+k)
	if err != nil {
		return Hash{}, err
	}
	right, err := subtreeHash(src, start+k, end)
	if err != nil {
		return Hash{}, err
	}
	return NodeHash(left, right), nil
}

// Root returns the root hash of the first size leaves.
func Root(src NodeSource, size uint64) (Hash, error) {
	return subtreeHash(src, 0, size)
}

// InclusionProof returns the audit path for leaf index in the tree of the
// given size (RFC 9162, 2.1.3.1).
func InclusionProof(src NodeSource, index, size uint64) ([]Hash, error) {
	if index >= size {
		return nil, fmt.Errorf("%w: leaf %d in tree of size %d", ErrOutOfRange, index, size)
	}
	var path []Hash
	var walk func(m, start, end uint64) error
	walk = func(m, start, end uint64) error {
		n := end - start
		if n == 1 {
			return nil
		}
		k := largestPowerOfTwoBelow(n)
		if m < k {
			if err := walk(m, start, start+k); err != nil {
				return err
			}
			h, err := subtreeHash(src, start+k, end)
			if err != nil {
				return err
			}
			path = append(path, h)
			return nil
		}
		if err := walk(m-k, start+k, end); err != nil {
			return err
		}
		h, err := subtreeHash(src, start, start+k)
		if err != nil {
			return err
		}
		path = append(path, h)
		return nil
	}
	if err := walk(index, 0, size); err != nil {
		return nil, err
	}
	return path, nil
}

// ConsistencyProof returns the proof that the tree of size first is a prefix
// of the tree of size second (RFC 9162, 2.1.4.1).
func ConsistencyProof(src NodeSource, first, second uint64) ([]Hash, error) {
	if first > second {
		return nil, fmt.Errorf("%w: first %d > second %d", ErrOutOfRange, first, second)
	}
	if first == 0 || first == second {
		return []Hash{}, nil
	}
	var proof []Hash
	var sub func(m, start, end uint64, complete bool) error
	sub = func(m, start, end uint64, complete bool) error {
		n := end - start
		if m == n {
			if complete {
				return nil
			}
			h, err := subtreeHash(src, start, end)
			if err != nil {
				return err
			}
			proof = append(proof, h)
			return nil
		}
		k := largestPowerOfTwoBelow(n)
		if m <= k {
			if err := sub(m, start, start+k, complete); err != nil {
				return err
			}
			h, err := subtreeHash(src, start+k, end)
			if err != nil {
				return err
			}
			proof = append(proof, h)
			return nil
		}
		if err := sub(m-k, start+k, end, false); err != nil {
			return err
		}
		h, err := subtreeHash(src, start, start+k)
		if err != nil {
			return err
		}
		proof = append(proof, h)
		return nil
	}
	if err := sub(first, 0, second, true); err != nil {
		return nil, err
	}
	return proof, nil
}
