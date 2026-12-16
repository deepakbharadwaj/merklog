// Command merklog runs and verifies tamper-evident Merkle logs.
package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/deepakbharadwaj/merklog/checkpoint"
	"github.com/deepakbharadwaj/merklog/merkle"
	"github.com/deepakbharadwaj/merklog/server"
	"github.com/deepakbharadwaj/merklog/store"
)

const usage = `merklog — tamper-evident, append-only logs with RFC 9162 Merkle proofs

Usage:
  merklog keygen     -name <origin> -out <signer.key>
  merklog init       -dir <log> -origin <origin>
  merklog append     -dir <log> [-lines] [file ...]      (stdin when no files)
  merklog checkpoint -dir <log> -key <signer.key>
  merklog prove      -dir <log> -index <i> [-size <n>]
  merklog verify     -vkey <key> -checkpoint <file> -proof <file> -entry <file>
  merklog audit      -dir <log>
  merklog serve      -dir <log> -key <signer.key> [-addr :8080] [-token <t>]
  merklog witness    -url <server> -vkey <key> -state <file> [-interval 30s]

Run "merklog <command> -h" for the flags of a command.
`

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmds := map[string]func([]string) error{
		"keygen": keygen, "init": initLog, "append": appendEntries, "checkpoint": printCheckpoint,
		"prove": prove, "verify": verify, "audit": audit, "serve": serve, "witness": witness,
	}
	cmd, ok := cmds[os.Args[1]]
	if !ok {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err := cmd(os.Args[2:]); err != nil {
		var me *server.MisbehaviourError
		if errors.As(err, &me) {
			fmt.Fprintf(os.Stderr, "MISBEHAVIOUR: %s\n\n--- previous checkpoint ---\n%s\n--- conflicting checkpoint ---\n%s", me.Evidence.Reason, me.Evidence.Previous, me.Evidence.Current)
			os.Exit(3)
		}
		log.Fatalf("merklog %s: %v", os.Args[1], err)
	}
}

func readKey(path string) (*checkpoint.Signer, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return checkpoint.NewSigner(string(raw))
}

func readVerifier(vkey string) (*checkpoint.Verifier, error) {
	if raw, err := os.ReadFile(vkey); err == nil {
		vkey = string(raw)
	}
	return checkpoint.NewVerifier(vkey)
}

func openLog(dir string) (*store.Log, error) {
	l, err := store.Open(dir, store.Options{Sync: true})
	if err != nil {
		return nil, err
	}
	for _, r := range l.Repaired {
		log.Printf("recovered: %s", r)
	}
	return l, nil
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	name := fs.String("name", "", "key name, normally the log origin (e.g. example.com/audit)")
	out := fs.String("out", "", "file to write the private signer key to")
	fs.Parse(args)
	if *name == "" || *out == "" {
		return errors.New("-name and -out are required")
	}
	skey, vkey, err := checkpoint.GenerateKey(*name)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := fmt.Fprintln(f, skey); err != nil {
		return err
	}
	fmt.Println(vkey)
	return nil
}

func initLog(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	dir := fs.String("dir", "", "log directory")
	origin := fs.String("origin", "", "log origin, the first line of every checkpoint")
	fs.Parse(args)
	if *dir == "" || *origin == "" {
		return errors.New("-dir and -origin are required")
	}
	return store.Create(*dir, *origin)
}

func appendEntries(args []string) error {
	fs := flag.NewFlagSet("append", flag.ExitOnError)
	dir := fs.String("dir", "", "log directory")
	lines := fs.Bool("lines", false, "treat each input line as a separate entry")
	fs.Parse(args)
	l, err := openLog(*dir)
	if err != nil {
		return err
	}
	defer l.Close()
	var inputs []io.Reader
	for _, p := range fs.Args() {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		inputs = append(inputs, f)
	}
	if len(inputs) == 0 {
		inputs = []io.Reader{os.Stdin}
	}
	var batch [][]byte
	for _, in := range inputs {
		if *lines {
			sc := bufio.NewScanner(in)
			sc.Buffer(make([]byte, 64*1024), store.MaxEntrySize)
			for sc.Scan() {
				batch = append(batch, append([]byte(nil), sc.Bytes()...))
			}
			if err := sc.Err(); err != nil {
				return err
			}
			continue
		}
		data, err := io.ReadAll(in)
		if err != nil {
			return err
		}
		batch = append(batch, data)
	}
	if len(batch) == 0 {
		return errors.New("nothing to append")
	}
	first, err := l.Append(batch...)
	if err != nil {
		return err
	}
	for i, e := range batch {
		h := merkle.LeafHash(e)
		fmt.Printf("%d\t%s\n", first+uint64(i), base64.StdEncoding.EncodeToString(h[:]))
	}
	return nil
}

func printCheckpoint(args []string) error {
	fs := flag.NewFlagSet("checkpoint", flag.ExitOnError)
	dir := fs.String("dir", "", "log directory")
	key := fs.String("key", "", "signer key file")
	fs.Parse(args)
	signer, err := readKey(*key)
	if err != nil {
		return err
	}
	l, err := openLog(*dir)
	if err != nil {
		return err
	}
	defer l.Close()
	size, root, err := l.Head()
	if err != nil {
		return err
	}
	signed, err := checkpoint.Sign(checkpoint.Checkpoint{Origin: l.Origin(), Size: size, Root: root}, signer)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(signed)
	return err
}

func prove(args []string) error {
	fs := flag.NewFlagSet("prove", flag.ExitOnError)
	dir := fs.String("dir", "", "log directory")
	index := fs.Uint64("index", 0, "entry index")
	size := fs.Uint64("size", 0, "tree size (default: current size)")
	fs.Parse(args)
	l, err := openLog(*dir)
	if err != nil {
		return err
	}
	defer l.Close()
	if *size == 0 {
		*size = l.Size()
	}
	proof, err := l.InclusionProof(*index, *size)
	if err != nil {
		return err
	}
	hashes := make([]string, len(proof))
	for i, h := range proof {
		hashes[i] = base64.StdEncoding.EncodeToString(h[:])
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(server.InclusionResponse{Index: *index, TreeSize: *size, Hashes: hashes})
}

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	vkey := fs.String("vkey", "", "verifier key, or a file containing it")
	cpPath := fs.String("checkpoint", "", "signed checkpoint file")
	proofPath := fs.String("proof", "", "inclusion proof JSON from 'merklog prove' or GET /proof/inclusion")
	entryPath := fs.String("entry", "", "file holding the exact entry bytes")
	fs.Parse(args)
	v, err := readVerifier(*vkey)
	if err != nil {
		return err
	}
	signed, err := os.ReadFile(*cpPath)
	if err != nil {
		return err
	}
	cp, err := checkpoint.Verify(signed, "", v)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*proofPath)
	if err != nil {
		return err
	}
	var p server.InclusionResponse
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	if p.TreeSize != cp.Size {
		return fmt.Errorf("proof is for tree size %d but the checkpoint is for %d", p.TreeSize, cp.Size)
	}
	hashes, err := server.DecodeHashes(p.Hashes)
	if err != nil {
		return err
	}
	entry, err := os.ReadFile(*entryPath)
	if err != nil {
		return err
	}
	if err := merkle.VerifyInclusion(p.Index, p.TreeSize, merkle.LeafHash(entry), hashes, cp.Root); err != nil {
		return err
	}
	fmt.Printf("OK: entry %d is in %s at tree size %d\n", p.Index, cp.Origin, cp.Size)
	return nil
}

func audit(args []string) error {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	dir := fs.String("dir", "", "log directory")
	fs.Parse(args)
	l, err := openLog(*dir)
	if err != nil {
		return err
	}
	defer l.Close()
	start := time.Now()
	if err := l.Audit(); err != nil {
		return err
	}
	size, root, _ := l.Head()
	fmt.Printf("OK: %d entries, root %s, audited in %s\n", size, base64.StdEncoding.EncodeToString(root[:]), time.Since(start).Round(time.Millisecond))
	return nil
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	dir := fs.String("dir", "", "log directory")
	key := fs.String("key", "", "signer key file")
	addr := fs.String("addr", ":8080", "listen address")
	token := fs.String("token", os.Getenv("MERKLOG_TOKEN"), "bearer token required for POST /add (default $MERKLOG_TOKEN)")
	fs.Parse(args)
	signer, err := readKey(*key)
	if err != nil {
		return err
	}
	l, err := openLog(*dir)
	if err != nil {
		return err
	}
	defer l.Close()
	if signer.Name() != l.Origin() {
		log.Printf("note: key name %q differs from log origin %q", signer.Name(), l.Origin())
	}
	srv := server.New(server.Config{Log: l, Signer: signer, Token: *token})
	defer srv.Close()
	hs := &http.Server{Addr: *addr, Handler: srv, ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		hs.Shutdown(shutdown)
	}()
	log.Printf("serving %s (%d entries) on %s; verifier key %s", l.Origin(), l.Size(), *addr, signer.VerifierKey())
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func witness(args []string) error {
	fs := flag.NewFlagSet("witness", flag.ExitOnError)
	url := fs.String("url", "", "log server URL")
	vkey := fs.String("vkey", "", "log verifier key, or a file containing it")
	state := fs.String("state", "", "file holding the last verified checkpoint")
	interval := fs.Duration("interval", 0, "repeat at this interval (default: check once)")
	fs.Parse(args)
	v, err := readVerifier(*vkey)
	if err != nil {
		return err
	}
	w := &server.Witness{Origin: v.Name(), Verifier: v, StatePath: *state}
	c := &server.Client{BaseURL: *url, HTTP: &http.Client{Timeout: 30 * time.Second}}
	for {
		u, err := w.Check(context.Background(), c)
		if err != nil {
			return err
		}
		switch {
		case u.First:
			fmt.Printf("trusting %s at size %d on first use\n", u.Current.Origin, u.Current.Size)
		case u.Current.Size == u.Previous.Size:
			fmt.Printf("unchanged at size %d\n", u.Current.Size)
		default:
			fmt.Printf("verified %s grew consistently from %d to %d\n", u.Current.Origin, u.Previous.Size, u.Current.Size)
		}
		if *interval <= 0 {
			return nil
		}
		time.Sleep(*interval)
	}
}

func init() {
	// Keep the usage text in one place.
	flag.Usage = func() { fmt.Fprint(os.Stderr, strings.TrimSpace(usage)+"\n") }
}
