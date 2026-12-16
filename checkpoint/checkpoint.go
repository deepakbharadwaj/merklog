package checkpoint

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/deepakbharadwaj/merklog/merkle"
)

// Checkpoint is a log's commitment to its state: the first Size entries
// hash to Root.
type Checkpoint struct {
	Origin string
	Size   uint64
	Root   merkle.Hash
	// Extensions are optional extra lines; they are signed but not interpreted.
	Extensions []string
}

// Text renders the checkpoint body in C2SP tlog-checkpoint format.
func (c Checkpoint) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n%d\n%s\n", c.Origin, c.Size, base64.StdEncoding.EncodeToString(c.Root[:]))
	for _, e := range c.Extensions {
		b.WriteString(e)
		b.WriteString("\n")
	}
	return b.String()
}

// Parse reads a checkpoint body.
func Parse(text string) (Checkpoint, error) {
	if !strings.HasSuffix(text, "\n") {
		return Checkpoint{}, errors.New("checkpoint: body must end with a newline")
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) < 3 || lines[0] == "" {
		return Checkpoint{}, errors.New("checkpoint: need origin, size and root lines")
	}
	size, err := strconv.ParseUint(lines[1], 10, 64)
	if err != nil || (len(lines[1]) > 1 && lines[1][0] == '0') {
		return Checkpoint{}, fmt.Errorf("checkpoint: invalid size %q", lines[1])
	}
	raw, err := base64.StdEncoding.DecodeString(lines[2])
	if err != nil || len(raw) != merkle.HashSize {
		return Checkpoint{}, fmt.Errorf("checkpoint: invalid root hash %q", lines[2])
	}
	var root merkle.Hash
	copy(root[:], raw)
	c := Checkpoint{Origin: lines[0], Size: size, Root: root}
	for _, e := range lines[3:] {
		if e == "" {
			return Checkpoint{}, errors.New("checkpoint: empty extension line")
		}
		c.Extensions = append(c.Extensions, e)
	}
	return c, nil
}

// Sign returns the checkpoint as a signed note.
func Sign(c Checkpoint, signers ...*Signer) ([]byte, error) {
	return SignNote(c.Text(), signers...)
}

// Verify checks a signed checkpoint and, if origin is not empty, that it was
// issued for that origin.
func Verify(signed []byte, origin string, verifiers ...*Verifier) (Checkpoint, error) {
	text, err := OpenNote(signed, verifiers...)
	if err != nil {
		return Checkpoint{}, err
	}
	c, err := Parse(text)
	if err != nil {
		return Checkpoint{}, err
	}
	if origin != "" && c.Origin != origin {
		return Checkpoint{}, fmt.Errorf("checkpoint: origin %q, expected %q", c.Origin, origin)
	}
	return c, nil
}
