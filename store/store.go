// Package store is a crash-safe, append-only, file-backed Merkle log.
//
// Layout of a log directory:
//
//	entries      concatenated entry bytes
//	index        big-endian uint64 end offset of each entry in "entries"
//	tree/0, 1..  32-byte hashes of every complete aligned subtree, per level
//	origin       the log's origin line, written once by Create
//
// Writes go to entries, then index, then tree levels, with an fsync between
// stages when Options.Sync is set. Everything in tree/ is derived data, so
// Open repairs any torn write: it trims partial records, drops index entries
// that point past the end of the entry file, and recomputes missing hashes.
// The log is never left in a state where a published proof stops verifying.
package store

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/deepakbharadwaj/merklog/merkle"
)

// MaxEntrySize bounds a single entry.
const MaxEntrySize = 16 << 20

// ErrNotFound is returned for unknown entries or leaf hashes.
var ErrNotFound = errors.New("store: not found")

// Options control durability.
type Options struct {
	// Sync calls fsync after each append stage. Disable only for tests and bulk imports.
	Sync bool
}

// Log is an open log directory. It is safe for concurrent use; appends are serialised.
type Log struct {
	dir     string
	origin  string
	opts    Options
	lock    *os.File
	mu      sync.RWMutex
	entries *os.File
	index   *os.File
	levels  []*os.File
	size    uint64
	end     uint64 // end offset of the last entry
	byHash  map[merkle.Hash]uint64
	// Repaired describes what Open had to fix, if anything.
	Repaired []string
}

// Create initialises a new, empty log directory.
func Create(dir, origin string) error {
	if origin == "" || strings.ContainsAny(origin, "\n") {
		return errors.New("store: origin must be a non-empty single line")
	}
	if err := os.MkdirAll(filepath.Join(dir, "tree"), 0o755); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, "origin")); err == nil {
		return fmt.Errorf("store: %s already contains a log", dir)
	}
	return os.WriteFile(filepath.Join(dir, "origin"), []byte(origin+"\n"), 0o644)
}

// Open opens an existing log directory and repairs any interrupted append.
func Open(dir string, opts Options) (*Log, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "origin"))
	if err != nil {
		return nil, fmt.Errorf("store: %s is not a log directory: %w", dir, err)
	}
	l := &Log{dir: dir, origin: strings.TrimSpace(string(raw)), opts: opts, byHash: map[merkle.Hash]uint64{}}
	if l.lock, err = lockDir(dir); err != nil {
		return nil, err
	}
	open := func(name string) (*os.File, error) {
		return os.OpenFile(filepath.Join(dir, name), os.O_RDWR|os.O_CREATE, 0o644)
	}
	if l.entries, err = open("entries"); err != nil {
		l.Close()
		return nil, err
	}
	if l.index, err = open("index"); err != nil {
		l.Close()
		return nil, err
	}
	if err := l.recover(); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func fileSize(f *os.File) (uint64, error) {
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return uint64(st.Size()), nil
}

func (l *Log) levelFile(level int) (*os.File, error) {
	for len(l.levels) <= level {
		f, err := os.OpenFile(filepath.Join(l.dir, "tree", strconv.Itoa(len(l.levels))), os.O_RDWR|os.O_CREATE, 0o644)
		if err != nil {
			return nil, err
		}
		l.levels = append(l.levels, f)
	}
	return l.levels[level], nil
}

func (l *Log) note(format string, args ...interface{}) {
	l.Repaired = append(l.Repaired, fmt.Sprintf(format, args...))
}

// recover makes entries, index and tree consistent with each other.
func (l *Log) recover() error {
	idxSize, err := fileSize(l.index)
	if err != nil {
		return err
	}
	if idxSize%8 != 0 {
		l.note("trimmed a partial index record")
	}
	n := idxSize / 8
	dataSize, err := fileSize(l.entries)
	if err != nil {
		return err
	}
	// Drop index records whose data never reached the disk.
	for n > 0 {
		end, err := l.readOffset(n - 1)
		if err != nil {
			return err
		}
		if end <= dataSize {
			l.end = end
			break
		}
		l.note("dropped index record %d pointing past the end of the entry file", n-1)
		n--
	}
	if n == 0 {
		l.end = 0
	}
	if err := l.index.Truncate(int64(n * 8)); err != nil {
		return err
	}
	if dataSize > l.end {
		l.note("trimmed %d bytes of unindexed entry data", dataSize-l.end)
		if err := l.entries.Truncate(int64(l.end)); err != nil {
			return err
		}
	}
	l.size = n

	// Level 0: leaf hashes. Recompute any that are missing; drop extras.
	f, err := l.levelFile(0)
	if err != nil {
		return err
	}
	have, err := fileSize(f)
	if err != nil {
		return err
	}
	haveLeaves := have / merkle.HashSize
	if have%merkle.HashSize != 0 || haveLeaves > n {
		l.note("trimmed level 0 to %d hashes", minU64(haveLeaves, n))
		haveLeaves = minU64(haveLeaves, n)
		if err := f.Truncate(int64(haveLeaves * merkle.HashSize)); err != nil {
			return err
		}
	}
	if haveLeaves < n {
		l.note("recomputed %d leaf hashes", n-haveLeaves)
		for i := haveLeaves; i < n; i++ {
			data, err := l.readEntry(i)
			if err != nil {
				return err
			}
			h := merkle.LeafHash(data)
			if _, err := f.WriteAt(h[:], int64(i*merkle.HashSize)); err != nil {
				return err
			}
		}
	}

	// Upper levels: level k holds n>>k hashes.
	for level := 1; (n >> uint(level)) > 0; level++ {
		want := n >> uint(level)
		f, err := l.levelFile(level)
		if err != nil {
			return err
		}
		have, err := fileSize(f)
		if err != nil {
			return err
		}
		count := have / merkle.HashSize
		if have%merkle.HashSize != 0 || count > want {
			l.note("trimmed level %d to %d hashes", level, minU64(count, want))
			count = minU64(count, want)
			if err := f.Truncate(int64(count * merkle.HashSize)); err != nil {
				return err
			}
		}
		if count < want {
			l.note("recomputed %d hashes at level %d", want-count, level)
		}
		for i := count; i < want; i++ {
			left, err := l.readNode(level-1, 2*i)
			if err != nil {
				return err
			}
			right, err := l.readNode(level-1, 2*i+1)
			if err != nil {
				return err
			}
			h := merkle.NodeHash(left, right)
			if _, err := f.WriteAt(h[:], int64(i*merkle.HashSize)); err != nil {
				return err
			}
		}
	}
	// Levels above the current height must be empty.
	for level := 1; level < len(l.levels); level++ {
		if (n >> uint(level)) == 0 {
			if have, _ := fileSize(l.levels[level]); have > 0 {
				l.note("cleared stale level %d", level)
				if err := l.levels[level].Truncate(0); err != nil {
					return err
				}
			}
		}
	}

	for i := uint64(0); i < n; i++ {
		h, err := l.readNode(0, i)
		if err != nil {
			return err
		}
		if _, dup := l.byHash[h]; !dup {
			l.byHash[h] = i
		}
	}
	if len(l.Repaired) > 0 && l.opts.Sync {
		return l.syncAll()
	}
	return nil
}

func minU64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}

func (l *Log) readOffset(i uint64) (uint64, error) {
	var b [8]byte
	if _, err := l.index.ReadAt(b[:], int64(i*8)); err != nil {
		return 0, fmt.Errorf("store: read index %d: %w", i, err)
	}
	return binary.BigEndian.Uint64(b[:]), nil
}

func (l *Log) readEntry(i uint64) ([]byte, error) {
	var start uint64
	if i > 0 {
		var err error
		if start, err = l.readOffset(i - 1); err != nil {
			return nil, err
		}
	}
	end, err := l.readOffset(i)
	if err != nil {
		return nil, err
	}
	if end < start || end-start > MaxEntrySize {
		return nil, fmt.Errorf("store: corrupt index at entry %d", i)
	}
	buf := make([]byte, end-start)
	if _, err := l.entries.ReadAt(buf, int64(start)); err != nil && !(errors.Is(err, io.EOF) && len(buf) == 0) {
		return nil, fmt.Errorf("store: read entry %d: %w", i, err)
	}
	return buf, nil
}

func (l *Log) readNode(level int, index uint64) (merkle.Hash, error) {
	var h merkle.Hash
	if level >= len(l.levels) {
		return h, fmt.Errorf("%w: level %d", merkle.ErrOutOfRange, level)
	}
	if _, err := l.levels[level].ReadAt(h[:], int64(index*merkle.HashSize)); err != nil {
		return h, fmt.Errorf("store: read node (%d,%d): %w", level, index, err)
	}
	return h, nil
}

func (l *Log) syncAll() error {
	files := append([]*os.File{l.entries, l.index}, l.levels...)
	for _, f := range files {
		if err := f.Sync(); err != nil {
			return err
		}
	}
	return nil
}

// Origin returns the log's origin line.
func (l *Log) Origin() string { return l.origin }

// Size returns the number of entries.
func (l *Log) Size() uint64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.size
}

// Append adds entries atomically with respect to readers and returns the
// index of the first one. With Options.Sync the entries are durable when
// Append returns.
func (l *Log) Append(batch ...[]byte) (uint64, error) {
	for _, e := range batch {
		if len(e) > MaxEntrySize {
			return 0, fmt.Errorf("store: entry of %d bytes exceeds the %d byte limit", len(e), MaxEntrySize)
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	first := l.size

	// Stage 1: entry data.
	var data []byte
	offsets := make([]byte, 0, 8*len(batch))
	end := l.end
	for _, e := range batch {
		data = append(data, e...)
		end += uint64(len(e))
		offsets = binary.BigEndian.AppendUint64(offsets, end)
	}
	if _, err := l.entries.WriteAt(data, int64(l.end)); err != nil {
		return 0, err
	}
	if l.opts.Sync {
		if err := l.entries.Sync(); err != nil {
			return 0, err
		}
	}
	// Stage 2: index. Once this is durable the entries exist.
	if _, err := l.index.WriteAt(offsets, int64(l.size*8)); err != nil {
		return 0, err
	}
	if l.opts.Sync {
		if err := l.index.Sync(); err != nil {
			return 0, err
		}
	}
	// Stage 3: derived hashes.
	leaves := make([]merkle.Hash, len(batch))
	for i, e := range batch {
		leaves[i] = merkle.LeafHash(e)
	}
	touched, err := l.appendHashes(leaves)
	if err != nil {
		return 0, err
	}
	if l.opts.Sync {
		// Only levels that received a hash need flushing: usually one or two.
		for level := range touched {
			if err := l.levels[level].Sync(); err != nil {
				return 0, err
			}
		}
	}
	for i, h := range leaves {
		if _, dup := l.byHash[h]; !dup {
			l.byHash[h] = first + uint64(i)
		}
	}
	l.end = end
	l.size += uint64(len(batch))
	return first, nil
}

// appendHashes writes leaf hashes and every parent they complete, and
// returns the levels it wrote to.
func (l *Log) appendHashes(leaves []merkle.Hash) (map[int]bool, error) {
	n := l.size
	pending := map[int]map[uint64]merkle.Hash{}
	get := func(level int, i uint64) (merkle.Hash, error) {
		if h, ok := pending[level][i]; ok {
			return h, nil
		}
		return l.readNode(level, i)
	}
	put := func(level int, i uint64, h merkle.Hash) error {
		f, err := l.levelFile(level)
		if err != nil {
			return err
		}
		if pending[level] == nil {
			pending[level] = map[uint64]merkle.Hash{}
		}
		pending[level][i] = h
		_, err = f.WriteAt(h[:], int64(i*merkle.HashSize))
		return err
	}
	for _, leaf := range leaves {
		if err := put(0, n, leaf); err != nil {
			return nil, err
		}
		h, i := leaf, n
		for level := 0; i&1 == 1; level++ {
			left, err := get(level, i-1)
			if err != nil {
				return nil, err
			}
			h = merkle.NodeHash(left, h)
			i >>= 1
			if err := put(level+1, i, h); err != nil {
				return nil, err
			}
		}
		n++
	}
	touched := make(map[int]bool, len(pending))
	for level := range pending {
		touched[level] = true
	}
	return touched, nil
}

// Node implements merkle.NodeSource.
func (l *Log) Node(level uint, index uint64) (merkle.Hash, error) {
	if uint64(index+1)<<level > l.size {
		return merkle.Hash{}, fmt.Errorf("%w: node (%d,%d) beyond size %d", merkle.ErrOutOfRange, level, index, l.size)
	}
	return l.readNode(int(level), index)
}

// Entry returns entry i.
func (l *Log) Entry(i uint64) ([]byte, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if i >= l.size {
		return nil, fmt.Errorf("%w: entry %d", ErrNotFound, i)
	}
	return l.readEntry(i)
}

// IndexOf returns the index of the first entry with the given leaf hash.
func (l *Log) IndexOf(leaf merkle.Hash) (uint64, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	i, ok := l.byHash[leaf]
	if !ok {
		return 0, ErrNotFound
	}
	return i, nil
}

// Root returns the root hash of the first size entries.
func (l *Log) Root(size uint64) (merkle.Hash, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if size > l.size {
		return merkle.Hash{}, fmt.Errorf("%w: size %d > %d", merkle.ErrOutOfRange, size, l.size)
	}
	return merkle.Root(l, size)
}

// Head returns the current size and root atomically.
func (l *Log) Head() (uint64, merkle.Hash, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	r, err := merkle.Root(l, l.size)
	return l.size, r, err
}

// InclusionProof proves entry index in the tree of the given size.
func (l *Log) InclusionProof(index, size uint64) ([]merkle.Hash, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if size > l.size {
		return nil, fmt.Errorf("%w: size %d > %d", merkle.ErrOutOfRange, size, l.size)
	}
	return merkle.InclusionProof(l, index, size)
}

// ConsistencyProof proves that tree first is a prefix of tree second.
func (l *Log) ConsistencyProof(first, second uint64) ([]merkle.Hash, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if second > l.size {
		return nil, fmt.Errorf("%w: size %d > %d", merkle.ErrOutOfRange, second, l.size)
	}
	return merkle.ConsistencyProof(l, first, second)
}

// AuditError reports the first inconsistency found by Audit.
type AuditError struct {
	Level int
	Index uint64
	What  string
}

func (e *AuditError) Error() string {
	return fmt.Sprintf("store: audit failed at level %d index %d: %s", e.Level, e.Index, e.What)
}

// Audit recomputes every hash from the raw entries and compares it with the
// stored tree. It detects edits to the entry file that bypass the log.
func (l *Log) Audit() error {
	l.mu.RLock()
	defer l.mu.RUnlock()
	tree := merkle.NewTree()
	for i := uint64(0); i < l.size; i++ {
		data, err := l.readEntry(i)
		if err != nil {
			return err
		}
		tree.Append(data)
	}
	for level := 0; (l.size >> uint(level)) > 0; level++ {
		for i := uint64(0); i < l.size>>uint(level); i++ {
			want, _ := tree.Node(uint(level), i)
			got, err := l.readNode(level, i)
			if err != nil {
				return err
			}
			if want != got {
				what := "stored hash does not match the entry data"
				if level > 0 {
					what = "stored subtree hash does not match its children"
				}
				return &AuditError{Level: level, Index: i << uint(level), What: what}
			}
		}
	}
	return nil
}

// Close releases the directory lock and file handles.
func (l *Log) Close() error {
	var first error
	files := append([]*os.File{l.entries, l.index}, l.levels...)
	for _, f := range files {
		if f != nil {
			if err := f.Close(); err != nil && first == nil {
				first = err
			}
		}
	}
	if l.lock != nil {
		if err := unlockDir(l.lock); err != nil && first == nil {
			first = err
		}
	}
	return first
}
