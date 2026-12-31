package runlock

import (
	"path/filepath"
	"testing"
)

func TestReleaseAndReacquire(t *testing.T) {
	path := filepath.Join(t.TempDir(), "worker.lock")
	first, err := Acquire(path)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := Acquire(path); err == nil {
		second.Close()
		first.Close()
		t.Fatal("overlapping workers")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := Acquire(path)
	if err != nil {
		t.Fatal(err)
	}
	next.Close()
}
