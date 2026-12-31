// Package runlock serializes scans and resume operations across processes.
package runlock

import (
	"os"
	"syscall"
)

// Acquire opens a persistent lock file with no sharing. Windows releases
// the exclusive handle even when the worker exits unexpectedly.
func Acquire(path string) (*os.File, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}
