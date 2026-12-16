//go:build !unix

package store

import (
	"os"
	"path/filepath"
)

// lockDir is advisory only on platforms without flock: callers must ensure a single writer.
func lockDir(dir string) (*os.File, error) {
	return os.OpenFile(filepath.Join(dir, "LOCK"), os.O_RDWR|os.O_CREATE, 0o644)
}

func unlockDir(f *os.File) error { return f.Close() }
