// Package server exposes a log over HTTP and provides a client and a witness.
//
// Endpoints:
//
//	POST /add                                  body = entry; returns {"index","leaf_hash"}
//	GET  /checkpoint                           signed checkpoint (text/plain)
//	GET  /entry/{index}                        raw entry bytes
//	GET  /proof/inclusion?index=I&size=N       {"index","tree_size","hashes"}
//	GET  /proof/inclusion?leaf_hash=H&size=N   same, looked up by base64 leaf hash
//	GET  /proof/consistency?first=M&second=N   {"first","second","hashes"}
package server

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/deepakbharadwaj/merklog/checkpoint"
	"github.com/deepakbharadwaj/merklog/merkle"
	"github.com/deepakbharadwaj/merklog/store"
)

// Config configures the HTTP handler.
type Config struct {
	Log    *store.Log
	Signer *checkpoint.Signer
	// Token, if set, is required as "Authorization: Bearer <token>" on POST /add.
	Token string
	// MaxBatch bounds how many concurrent submissions share one append and fsync. Default 256.
	MaxBatch int
}

type submission struct {
	data  []byte
	reply chan submitResult
}

type submitResult struct {
	index uint64
	err   error
}

// Server is an http.Handler. Call Close to stop the sequencer.
type Server struct {
	cfg     Config
	mux     *http.ServeMux
	queue   chan submission
	done    chan struct{}
	stopped sync.Once

	cpMu   sync.Mutex
	cpSize uint64
	cpNote []byte
}

// New starts the sequencer and returns the handler.
func New(cfg Config) *Server {
	if cfg.MaxBatch <= 0 {
		cfg.MaxBatch = 256
	}
	s := &Server{cfg: cfg, mux: http.NewServeMux(), queue: make(chan submission, cfg.MaxBatch), done: make(chan struct{})}
	s.mux.HandleFunc("/add", s.handleAdd)
	s.mux.HandleFunc("/checkpoint", s.handleCheckpoint)
	s.mux.HandleFunc("/entry/", s.handleEntry)
	s.mux.HandleFunc("/proof/inclusion", s.handleInclusion)
	s.mux.HandleFunc("/proof/consistency", s.handleConsistency)
	go s.sequence()
	return s
}

// Close stops the sequencer. Pending submissions fail.
func (s *Server) Close() { s.stopped.Do(func() { close(s.done) }) }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

// sequence implements group commit: every submission waiting when an append
// starts shares that append, so N concurrent writers cost one fsync, not N.
func (s *Server) sequence() {
	for {
		var first submission
		select {
		case first = <-s.queue:
		case <-s.done:
			return
		}
		batch := []submission{first}
	drain:
		for len(batch) < s.cfg.MaxBatch {
			select {
			case sub := <-s.queue:
				batch = append(batch, sub)
			default:
				break drain
			}
		}
		data := make([][]byte, len(batch))
		for i, b := range batch {
			data[i] = b.data
		}
		start, err := s.cfg.Log.Append(data...)
		for i, b := range batch {
			b.reply <- submitResult{index: start + uint64(i), err: err}
		}
	}
}

// Submit appends one entry through the sequencer.
func (s *Server) Submit(data []byte) (uint64, error) {
	reply := make(chan submitResult, 1)
	select {
	case s.queue <- submission{data: data, reply: reply}:
	case <-s.done:
		return 0, errors.New("server: stopped")
	}
	select {
	case r := <-reply:
		return r.index, r.err
	case <-s.done:
		return 0, errors.New("server: stopped")
	}
}

// SignedCheckpoint returns a signed checkpoint for the current size, cached per size.
func (s *Server) SignedCheckpoint() ([]byte, error) {
	size, root, err := s.cfg.Log.Head()
	if err != nil {
		return nil, err
	}
	s.cpMu.Lock()
	defer s.cpMu.Unlock()
	if s.cpNote != nil && s.cpSize == size {
		return s.cpNote, nil
	}
	signed, err := checkpoint.Sign(checkpoint.Checkpoint{Origin: s.cfg.Log.Origin(), Size: size, Root: root}, s.cfg.Signer)
	if err != nil {
		return nil, err
	}
	s.cpSize, s.cpNote = size, signed
	return signed, nil
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func httpError(w http.ResponseWriter, err error) {
	code := http.StatusInternalServerError
	switch {
	case errors.Is(err, store.ErrNotFound):
		code = http.StatusNotFound
	case errors.Is(err, merkle.ErrOutOfRange), errors.Is(err, errBadRequest):
		code = http.StatusBadRequest
	}
	http.Error(w, err.Error(), code)
}

var errBadRequest = errors.New("bad request")

func uintParam(r *http.Request, name string) (uint64, error) {
	v := r.URL.Query().Get(name)
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: parameter %q must be an unsigned integer", errBadRequest, name)
	}
	return n, nil
}

func encodeHashes(hs []merkle.Hash) []string {
	out := make([]string, len(hs))
	for i, h := range hs {
		out[i] = base64.StdEncoding.EncodeToString(h[:])
	}
	return out
}

func (s *Server) handleAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "use POST", http.StatusMethodNotAllowed)
		return
	}
	if s.cfg.Token != "" {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.Token)) != 1 {
			http.Error(w, "unauthorised", http.StatusUnauthorized)
			return
		}
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, store.MaxEntrySize+1))
	if err != nil {
		httpError(w, err)
		return
	}
	if len(data) > store.MaxEntrySize {
		http.Error(w, "entry too large", http.StatusRequestEntityTooLarge)
		return
	}
	index, err := s.Submit(data)
	if err != nil {
		httpError(w, err)
		return
	}
	leaf := merkle.LeafHash(data)
	writeJSON(w, AddResponse{Index: index, LeafHash: base64.StdEncoding.EncodeToString(leaf[:])})
}

func (s *Server) handleCheckpoint(w http.ResponseWriter, r *http.Request) {
	signed, err := s.SignedCheckpoint()
	if err != nil {
		httpError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(signed)
}

func (s *Server) handleEntry(w http.ResponseWriter, r *http.Request) {
	i, err := strconv.ParseUint(strings.TrimPrefix(r.URL.Path, "/entry/"), 10, 64)
	if err != nil {
		httpError(w, fmt.Errorf("%w: invalid entry index", errBadRequest))
		return
	}
	data, err := s.cfg.Log.Entry(i)
	if err != nil {
		httpError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(data)
}

func (s *Server) handleInclusion(w http.ResponseWriter, r *http.Request) {
	size, err := uintParam(r, "size")
	if err != nil {
		httpError(w, err)
		return
	}
	var index uint64
	if lh := r.URL.Query().Get("leaf_hash"); lh != "" {
		raw, err := base64.StdEncoding.DecodeString(lh)
		if err != nil || len(raw) != merkle.HashSize {
			httpError(w, fmt.Errorf("%w: leaf_hash must be base64 SHA-256", errBadRequest))
			return
		}
		var h merkle.Hash
		copy(h[:], raw)
		if index, err = s.cfg.Log.IndexOf(h); err != nil {
			httpError(w, err)
			return
		}
	} else if index, err = uintParam(r, "index"); err != nil {
		httpError(w, err)
		return
	}
	proof, err := s.cfg.Log.InclusionProof(index, size)
	if err != nil {
		httpError(w, err)
		return
	}
	writeJSON(w, InclusionResponse{Index: index, TreeSize: size, Hashes: encodeHashes(proof)})
}

func (s *Server) handleConsistency(w http.ResponseWriter, r *http.Request) {
	first, err := uintParam(r, "first")
	if err != nil {
		httpError(w, err)
		return
	}
	second, err := uintParam(r, "second")
	if err != nil {
		httpError(w, err)
		return
	}
	proof, err := s.cfg.Log.ConsistencyProof(first, second)
	if err != nil {
		httpError(w, err)
		return
	}
	writeJSON(w, ConsistencyResponse{First: first, Second: second, Hashes: encodeHashes(proof)})
}

// AddResponse is returned by POST /add.
type AddResponse struct {
	Index    uint64 `json:"index"`
	LeafHash string `json:"leaf_hash"`
}

// InclusionResponse is returned by GET /proof/inclusion.
type InclusionResponse struct {
	Index    uint64   `json:"index"`
	TreeSize uint64   `json:"tree_size"`
	Hashes   []string `json:"hashes"`
}

// ConsistencyResponse is returned by GET /proof/consistency.
type ConsistencyResponse struct {
	First  uint64   `json:"first"`
	Second uint64   `json:"second"`
	Hashes []string `json:"hashes"`
}

// DecodeHashes parses base64 hashes from a proof response.
func DecodeHashes(in []string) ([]merkle.Hash, error) {
	out := make([]merkle.Hash, len(in))
	for i, s := range in {
		raw, err := base64.StdEncoding.DecodeString(s)
		if err != nil || len(raw) != merkle.HashSize {
			return nil, fmt.Errorf("server: invalid hash %q", s)
		}
		copy(out[i][:], raw)
	}
	return out, nil
}
