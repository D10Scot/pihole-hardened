package gravdb

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// ErrBusy is another run holding the lock.
var ErrBusy = errors.New("another instance of gravity is already running")

// Lock is the right to change the database. Every child inherits it, so it is held until the last of them is gone.
type Lock struct{ file *os.File }

// Lock takes gravity.lock without waiting. The file is never deleted: deleting it would let two runs lock two files.
func (d *DB) Lock() (*Lock, error) {
	path := d.path("gravity.lock")
	const flags = syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	f, err := d.openLock(path, flags)
	if err != nil {
		// flock needs no write access, so a lock file owned by someone else still serves.
		if f, err = os.OpenFile(path, os.O_RDONLY|flags, 0); err != nil {
			return nil, fmt.Errorf("opening the lock file: %w", err)
		}
	}
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("the lock file %s is not a regular file", path)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, fmt.Errorf("locking %s: %w", path, err)
	}
	return &Lock{file: f}, nil
}

// openLock opens the lock file for writing, creating it if need be.
func (d *DB) openLock(path string, flags int) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL|flags, 0o640)
	if errors.Is(err, fs.ErrExist) {
		return os.OpenFile(path, os.O_RDWR|flags, 0)
	}
	if err != nil {
		return nil, err
	}
	if err := d.own(path); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Close closes our descriptor. It does not unlock: a child still running must keep the lock.
func (l *Lock) Close() error { return l.file.Close() }
