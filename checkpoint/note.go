// Package checkpoint implements signed tree heads in the C2SP
// tlog-checkpoint format, signed with Ed25519 using the signed-note format
// of golang.org/x/mod/sumdb/note. Keys and notes produced here are
// interchangeable with that package; the tests check it.
package checkpoint

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const algEd25519 = 1

// ErrSignature is wrapped by every signature verification failure.
var ErrSignature = errors.New("checkpoint: signature verification failed")

func keyHash(name string, key []byte) uint32 {
	h := sha256.New()
	h.Write([]byte(name))
	h.Write([]byte("\n"))
	h.Write(key)
	sum := h.Sum(nil)
	return binary.BigEndian.Uint32(sum)
}

func validName(name string) bool {
	return name != "" && utf8.ValidString(name) && strings.IndexFunc(name, unicode.IsSpace) < 0 && !strings.Contains(name, "+")
}

// GenerateKey returns a new signer key and its verifier key, both encoded as
// "PRIVATE+KEY+<name>+<hash>+<base64>" and "<name>+<hash>+<base64>".
func GenerateKey(name string) (skey, vkey string, err error) {
	if !validName(name) {
		return "", "", fmt.Errorf("checkpoint: invalid key name %q", name)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	pubkey := append([]byte{algEd25519}, pub...)
	privkey := append([]byte{algEd25519}, priv.Seed()...)
	h := keyHash(name, pubkey)
	skey = fmt.Sprintf("PRIVATE+KEY+%s+%08x+%s", name, h, base64.StdEncoding.EncodeToString(privkey))
	vkey = fmt.Sprintf("%s+%08x+%s", name, h, base64.StdEncoding.EncodeToString(pubkey))
	return skey, vkey, nil
}

// Signer signs notes with an Ed25519 key.
type Signer struct {
	name string
	hash uint32
	key  ed25519.PrivateKey
}

// NewSigner parses a key produced by GenerateKey (or by x/mod/sumdb/note).
func NewSigner(skey string) (*Signer, error) {
	priv1, skey, _ := strings.Cut(strings.TrimSpace(skey), "+")
	priv2, skey, _ := strings.Cut(skey, "+")
	name, skey, _ := strings.Cut(skey, "+")
	hashStr, key64, _ := strings.Cut(skey, "+")
	if priv1 != "PRIVATE" || priv2 != "KEY" || !validName(name) {
		return nil, errors.New("checkpoint: malformed signer key")
	}
	h, err1 := strconv.ParseUint(hashStr, 16, 32)
	key, err2 := base64.StdEncoding.DecodeString(key64)
	if err1 != nil || err2 != nil || len(hashStr) != 8 || len(key) != 1+ed25519.SeedSize || key[0] != algEd25519 {
		return nil, errors.New("checkpoint: malformed signer key")
	}
	priv := ed25519.NewKeyFromSeed(key[1:])
	pub := append([]byte{algEd25519}, priv.Public().(ed25519.PublicKey)...)
	if uint32(h) != keyHash(name, pub) {
		return nil, errors.New("checkpoint: signer key hash mismatch")
	}
	return &Signer{name: name, hash: uint32(h), key: priv}, nil
}

// Name returns the key name.
func (s *Signer) Name() string { return s.name }

// VerifierKey returns the encoded public key for this signer.
func (s *Signer) VerifierKey() string {
	pub := append([]byte{algEd25519}, s.key.Public().(ed25519.PublicKey)...)
	return fmt.Sprintf("%s+%08x+%s", s.name, s.hash, base64.StdEncoding.EncodeToString(pub))
}

// Verifier checks signatures from one named key.
type Verifier struct {
	name string
	hash uint32
	key  ed25519.PublicKey
}

// NewVerifier parses a verifier key "<name>+<hash>+<base64>".
func NewVerifier(vkey string) (*Verifier, error) {
	name, rest, _ := strings.Cut(strings.TrimSpace(vkey), "+")
	hashStr, key64, _ := strings.Cut(rest, "+")
	if !validName(name) {
		return nil, errors.New("checkpoint: malformed verifier key")
	}
	h, err1 := strconv.ParseUint(hashStr, 16, 32)
	key, err2 := base64.StdEncoding.DecodeString(key64)
	if err1 != nil || err2 != nil || len(hashStr) != 8 || len(key) != 1+ed25519.PublicKeySize || key[0] != algEd25519 {
		return nil, errors.New("checkpoint: malformed verifier key")
	}
	if uint32(h) != keyHash(name, key) {
		return nil, errors.New("checkpoint: verifier key hash mismatch")
	}
	return &Verifier{name: name, hash: uint32(h), key: ed25519.PublicKey(key[1:])}, nil
}

// Name returns the key name.
func (v *Verifier) Name() string { return v.name }

// SignNote appends signature lines to text, which must end in a newline and
// contain no blank lines.
func SignNote(text string, signers ...*Signer) ([]byte, error) {
	if !strings.HasSuffix(text, "\n") || strings.Contains(text, "\n\n") || !utf8.ValidString(text) {
		return nil, errors.New("checkpoint: note text must be UTF-8, end with a newline and have no blank lines")
	}
	var buf bytes.Buffer
	buf.WriteString(text)
	buf.WriteString("\n")
	for _, s := range signers {
		sig := ed25519.Sign(s.key, []byte(text))
		var raw [4]byte
		binary.BigEndian.PutUint32(raw[:], s.hash)
		fmt.Fprintf(&buf, "— %s %s\n", s.name, base64.StdEncoding.EncodeToString(append(raw[:], sig...)))
	}
	return buf.Bytes(), nil
}

// OpenNote verifies msg and returns its text. At least one signature must be
// from a known verifier, and every signature from a known verifier must be
// valid. Signatures from unknown keys are ignored.
func OpenNote(msg []byte, verifiers ...*Verifier) (string, error) {
	s := string(msg)
	split := strings.LastIndex(s, "\n\n")
	if split < 0 || !utf8.ValidString(s) {
		return "", fmt.Errorf("%w: malformed note", ErrSignature)
	}
	text, sigs := s[:split+1], s[split+2:]
	if sigs == "" || !strings.HasSuffix(sigs, "\n") {
		return "", fmt.Errorf("%w: note has no signatures", ErrSignature)
	}
	verified := 0
	for _, line := range strings.Split(strings.TrimSuffix(sigs, "\n"), "\n") {
		rest, ok := strings.CutPrefix(line, "— ")
		if !ok {
			return "", fmt.Errorf("%w: malformed signature line", ErrSignature)
		}
		name, b64, ok := strings.Cut(rest, " ")
		raw, err := base64.StdEncoding.DecodeString(b64)
		if !ok || err != nil || len(raw) < 5 || !validName(name) {
			return "", fmt.Errorf("%w: malformed signature line", ErrSignature)
		}
		h := binary.BigEndian.Uint32(raw)
		for _, v := range verifiers {
			if v.name != name || v.hash != h {
				continue
			}
			if !ed25519.Verify(v.key, []byte(text), raw[4:]) {
				return "", fmt.Errorf("%w: invalid signature by %s", ErrSignature, name)
			}
			verified++
		}
	}
	if verified == 0 {
		return "", fmt.Errorf("%w: no signature from a known key", ErrSignature)
	}
	return text, nil
}
