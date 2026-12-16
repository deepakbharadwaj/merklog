# merklog

[![CI](https://github.com/deepakbharadwaj/merklog/actions/workflows/ci.yml/badge.svg)](https://github.com/deepakbharadwaj/merklog/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/deepakbharadwaj/merklog.svg)](https://pkg.go.dev/github.com/deepakbharadwaj/merklog)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**A tamper-evident, append-only log you can run as a single binary.** Every entry gets
an [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162) Merkle inclusion proof, every
state of the log is committed to in an Ed25519-signed checkpoint, and independent
witnesses can prove that the operator never rewrote history: not by trusting the
operator, but by checking consistency proofs between checkpoints.

This is the construction behind Certificate Transparency and the Go module checksum
database, packaged for everyday audit trails: access logs, admin actions, model and
data lineage, firmware releases, meter readings, anything where "the database says
so" is not good enough.

```
$ merklog keygen -name audit.example/log -out signer.key
audit.example/log+74f3dcf8+Ae7GTfc9ZtvL+i5NHTtADB+k4LeG0hbwnhp1qgo4XCBt

$ merklog init -dir log -origin audit.example/log
$ printf 'user=alice action=login\nuser=bob action=export rows=1200\n' | merklog append -dir log -lines
0	M0TVP3npYFqZZesaNtz306P1CQyr8GLvtBrmeCRhEdI=
1	owUOdkUE4s59inIgdhP20nqgyQKpbg7DUceVCrcpADc=

$ merklog checkpoint -dir log -key signer.key > cp.txt
$ merklog prove -dir log -index 1 > proof.json
$ merklog verify -vkey "$VKEY" -checkpoint cp.txt -proof proof.json -entry entry.txt
OK: entry 1 is in audit.example/log at tree size 2

# Someone edits the entry file directly on disk...
$ merklog audit -dir log
merklog audit: store: audit failed at level 0 index 1: stored hash does not match the entry data
```

## Why a plain log is not enough

A hash chain or a signed database row proves little once the person you need to check
is the one holding the signing key. A log operator can show one history to an auditor
and another to everyone else (a *split view*), or quietly truncate and rebuild the log
(a *rollback*). Each version can be validly signed.

A transparency log closes that gap with two kinds of proof:

- **Inclusion:** a short proof (about log₂ n hashes) that a specific entry is in the
  tree committed to by a signed checkpoint.
- **Consistency:** a short proof that the tree at size *m* is an exact prefix of the
  tree at size *n*. A witness that remembers the last checkpoint it saw, and demands a
  consistency proof for each new one, will catch any rewrite. When it does, it holds two
  validly signed checkpoints that cannot both be true: portable, self-verifying evidence
  of misbehaviour.

## What is in the box

| Package | What it does |
| --- | --- |
| [`merkle`](merkle) | RFC 9162 §2.1 hashing, inclusion and consistency proofs and their verification, over any `NodeSource` |
| [`checkpoint`](checkpoint) | C2SP `tlog-checkpoint` bodies signed in the signed-note format, Ed25519 keys |
| [`store`](store) | Crash-safe file-backed log with O(log n) proofs, torn-write recovery and full audit |
| [`server`](server) | HTTP API with group commit, a client that trusts nothing it receives, and a witness |
| [`cmd/merklog`](cmd/merklog) | `keygen`, `init`, `append`, `checkpoint`, `prove`, `verify`, `audit`, `serve`, `witness` |

The library has no dependencies outside the Go standard library.
`golang.org/x/mod` is used only by an interoperability test.

## How it is built, and how it is checked

**Proofs.** The store keeps the hash of every complete, aligned subtree, one file per
level. Any range the RFC recursion asks for decomposes into O(log n) of those, so
roots, inclusion proofs and consistency proofs for *any* historical tree size cost
O(log n) reads. Verification follows the iterative algorithms of RFC 9162 §2.1.3.2 and
§2.1.4.2 exactly.

The tests check the implementation against a literal, recursive transcription of the
RFC for every tree size up to 70 and every leaf and prefix size, against the RFC 6962
known-answer vectors, and against 2,000 random tampering attempts (flipped bytes,
truncated and extended proofs, wrong positions, forged leaves, forked histories), all
of which must be rejected.

**Crash safety.** An append writes entry data, then the index, then the derived hashes,
with an fsync between stages. Because every hash can be recomputed from the entries,
`Open` repairs any torn write: it trims partial records, drops index records that point
past the end of the data, and recomputes missing or stale hashes. The tests simulate
six kinds of torn write and check that the recovered log has the right root and keeps
accepting appends.

**Throughput.** Concurrent `POST /add` requests share one append and one round of
fsyncs (group commit), and only tree levels that changed are flushed. On an
Apple-silicon laptop with full fsync this measured about 0.21 ms per durable entry
under concurrent load, against 3.5 ms when every request synced every level file
alone. In memory, an append costs about 200 ns and an inclusion proof in a tree of a
million entries about 380 ns. Run `go test -bench . ./...` to measure on your own
hardware.

**Interoperability.** Keys and signed checkpoints are compatible with
[`golang.org/x/mod/sumdb/note`](https://pkg.go.dev/golang.org/x/mod/sumdb/note), the
implementation behind the Go checksum database. The tests sign with one and verify with
the other in both directions.

## HTTP API

| Method | Path | Returns |
| --- | --- | --- |
| `POST` | `/add` | `{"index", "leaf_hash"}`; requires `Authorization: Bearer <token>` when a token is set |
| `GET` | `/checkpoint` | the signed checkpoint, as text |
| `GET` | `/entry/{index}` | the raw entry bytes |
| `GET` | `/proof/inclusion?index=I&size=N` | `{"index", "tree_size", "hashes"}` |
| `GET` | `/proof/inclusion?leaf_hash=H&size=N` | the same, looked up by base64 leaf hash |
| `GET` | `/proof/consistency?first=M&second=N` | `{"first", "second", "hashes"}` |

```bash
merklog serve   -dir log -key signer.key -addr :8080 -token "$MERKLOG_TOKEN"
merklog witness -url http://localhost:8080 -vkey "$VKEY" -state witness.state -interval 1m
```

The witness exits with status 3 and prints both conflicting checkpoints when it detects
a rollback or split view.

## Library use

```go
import (
	"github.com/deepakbharadwaj/merklog/checkpoint"
	"github.com/deepakbharadwaj/merklog/merkle"
	"github.com/deepakbharadwaj/merklog/store"
)

store.Create("audit-log", "audit.example/log")
l, err := store.Open("audit-log", store.Options{Sync: true})
if err != nil { /* ... */ }
defer l.Close()

entry := []byte(`{"user":"alice","action":"login"}`)
idx, _ := l.Append(entry)
size, root, _ := l.Head()
proof, _ := l.InclusionProof(idx, size)

// Anyone holding the entry, the proof and a signed checkpoint can verify:
err = merkle.VerifyInclusion(idx, size, merkle.LeafHash(entry), proof, root)

// The operator signs the state; clients check it with the public key only.
signer, _ := checkpoint.NewSigner(skey)     // from merklog keygen
verifier, _ := checkpoint.NewVerifier(vkey)
signed, _ := checkpoint.Sign(checkpoint.Checkpoint{Origin: l.Origin(), Size: size, Root: root}, signer)
cp, err := checkpoint.Verify(signed, "audit.example/log", verifier)
```

## On-disk format

```
log/
  origin      the log's origin line
  entries     concatenated entry bytes
  index       big-endian uint64 end offset of each entry
  tree/0..k   32-byte hashes of every complete aligned subtree, per level
  LOCK        advisory lock held by the writing process
```

## Limitations

- One writer process per log directory (enforced with `flock` on Unix).
- The leaf-hash lookup index is held in memory: about 40 bytes per entry.
- Entries are limited to 16 MiB each.
- A witness trusts the first checkpoint it sees. Run several independent witnesses and
  compare their states to cover that first observation.
- This is a building block, not a hosted service: key custody, backups and access
  control for the HTTP API remain the operator's responsibility.

## Development

```bash
go vet ./...
go test -race ./...
go test -bench . ./merkle ./server
```

## Licence

MIT. See [LICENSE](LICENSE).
