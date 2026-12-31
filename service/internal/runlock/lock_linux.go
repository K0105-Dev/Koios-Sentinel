// Package runlock serializes scans and resume operations across processes.
package runlock

import (
	"os"
	"syscall"
)

// Acquire provides the equivalent exclusion for Linux worker acceptance tests.
func Acquire(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
