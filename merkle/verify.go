package merkle

import (
	"errors"
	"fmt"
)

// ErrVerification is wrapped by every proof verification failure.
var ErrVerification = errors.New("merkle: proof verification failed")

// RootFromInclusionProof recomputes the root implied by an inclusion proof,
// following RFC 9162, 2.1.3.2.
func RootFromInclusionProof(index, size uint64, leaf Hash, proof []Hash) (Hash, error) {
	if index >= size {
		return Hash{}, fmt.Errorf("%w: leaf index %d >= tree size %d", ErrVerification, index, size)
	}
	fn, sn := index, size-1
	r := leaf
	for _, p := range proof {
		if sn == 0 {
			return Hash{}, fmt.Errorf("%w: inclusion proof is too long", ErrVerification)
		}
		if fn&1 == 1 || fn == sn {
			r = NodeHash(p, r)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			r = NodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return Hash{}, fmt.Errorf("%w: inclusion proof is too short", ErrVerification)
	}
	return r, nil
}

// VerifyInclusion checks that leaf is at index in the tree with the given root.
func VerifyInclusion(index, size uint64, leaf Hash, proof []Hash, root Hash) error {
	got, err := RootFromInclusionProof(index, size, leaf, proof)
	if err != nil {
		return err
	}
	if got != root {
		return fmt.Errorf("%w: computed root %x does not match %x", ErrVerification, got[:8], root[:8])
	}
	return nil
}

// VerifyConsistency checks that the tree (first, firstRoot) is a prefix of
// the tree (second, secondRoot), following RFC 9162, 2.1.4.2.
func VerifyConsistency(first, second uint64, firstRoot, secondRoot Hash, proof []Hash) error {
	switch {
	case first > second:
		return fmt.Errorf("%w: first size %d > second size %d", ErrVerification, first, second)
	case first == second:
		if len(proof) != 0 {
			return fmt.Errorf("%w: proof for equal sizes must be empty", ErrVerification)
		}
		if firstRoot != secondRoot {
			return fmt.Errorf("%w: different roots for the same size", ErrVerification)
		}
		return nil
	case first == 0:
		if len(proof) != 0 {
			return fmt.Errorf("%w: proof from the empty tree must be empty", ErrVerification)
		}
		return nil
	}
	if len(proof) == 0 {
		return fmt.Errorf("%w: empty consistency proof", ErrVerification)
	}
	path := proof
	if isPowerOfTwo(first) {
		path = append([]Hash{firstRoot}, proof...)
	}
	fn, sn := first-1, second-1
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}
	fr, sr := path[0], path[0]
	for _, c := range path[1:] {
		if sn == 0 {
			return fmt.Errorf("%w: consistency proof is too long", ErrVerification)
		}
		if fn&1 == 1 || fn == sn {
			fr = NodeHash(c, fr)
			sr = NodeHash(c, sr)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			sr = NodeHash(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return fmt.Errorf("%w: consistency proof is too short", ErrVerification)
	}
	if fr != firstRoot {
		return fmt.Errorf("%w: old root does not match", ErrVerification)
	}
	if sr != secondRoot {
		return fmt.Errorf("%w: new root does not match", ErrVerification)
	}
	return nil
}
