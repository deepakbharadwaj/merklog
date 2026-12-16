package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/deepakbharadwaj/merklog/checkpoint"
	"github.com/deepakbharadwaj/merklog/merkle"
)

// ErrMisbehaviour is wrapped when a log is caught presenting inconsistent
// histories. The Evidence holds two checkpoints, both validly signed by the
// log, that cannot both be true: a third party can verify the proof of
// misbehaviour without trusting the witness.
var ErrMisbehaviour = errors.New("witness: log misbehaviour detected")

// Evidence of a split view or rollback.
type Evidence struct {
	Reason   string
	Previous []byte
	Current  []byte
}

// MisbehaviourError carries Evidence.
type MisbehaviourError struct{ Evidence Evidence }

func (e *MisbehaviourError) Error() string {
	return fmt.Sprintf("%v: %s", ErrMisbehaviour, e.Evidence.Reason)
}

func (e *MisbehaviourError) Unwrap() error { return ErrMisbehaviour }

// Witness remembers the latest checkpoint it has verified for one log and
// only ever moves forward along a consistent history.
type Witness struct {
	Origin   string
	Verifier *checkpoint.Verifier
	// StatePath stores the last verified signed checkpoint between runs.
	StatePath string
}

// Update result.
type Update struct {
	Previous checkpoint.Checkpoint
	Current  checkpoint.Checkpoint
	// First is true when the witness had no state.
	First bool
}

// Check fetches the log's checkpoint, verifies its signature, and proves it
// consistent with the last checkpoint this witness accepted. On success the
// new checkpoint becomes the witness state.
func (w *Witness) Check(ctx context.Context, c *Client) (Update, error) {
	signed, err := c.Checkpoint(ctx)
	if err != nil {
		return Update{}, err
	}
	cur, err := checkpoint.Verify(signed, w.Origin, w.Verifier)
	if err != nil {
		return Update{}, err
	}
	prevSigned, err := os.ReadFile(w.StatePath)
	if errors.Is(err, os.ErrNotExist) {
		return Update{Current: cur, First: true}, w.save(signed)
	}
	if err != nil {
		return Update{}, err
	}
	prev, err := checkpoint.Verify(prevSigned, w.Origin, w.Verifier)
	if err != nil {
		return Update{}, fmt.Errorf("witness: stored state is invalid: %w", err)
	}
	evidence := func(reason string) error {
		return &MisbehaviourError{Evidence{Reason: reason, Previous: prevSigned, Current: signed}}
	}
	switch {
	case cur.Size < prev.Size:
		return Update{}, evidence(fmt.Sprintf("log rolled back from size %d to %d", prev.Size, cur.Size))
	case cur.Size == prev.Size:
		if cur.Root != prev.Root {
			return Update{}, evidence(fmt.Sprintf("two different roots signed for size %d", cur.Size))
		}
		return Update{Previous: prev, Current: cur}, nil
	}
	proof, err := c.ConsistencyProof(ctx, prev.Size, cur.Size)
	if err != nil {
		return Update{}, err
	}
	if err := merkle.VerifyConsistency(prev.Size, cur.Size, prev.Root, cur.Root, proof); err != nil {
		return Update{}, evidence(fmt.Sprintf("size %d is not an extension of size %d: %v", cur.Size, prev.Size, err))
	}
	return Update{Previous: prev, Current: cur}, w.save(signed)
}

func (w *Witness) save(signed []byte) error {
	tmp := w.StatePath + ".tmp"
	if err := os.MkdirAll(filepath.Dir(w.StatePath), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(tmp, signed, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, w.StatePath)
}
