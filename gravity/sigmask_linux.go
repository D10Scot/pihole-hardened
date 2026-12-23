package main

import (
	"syscall"
	"unsafe"
)

// clearSignalMask unblocks every signal for the calling thread. A mask survives an exec, and FTL expects none.
func clearSignalMask() error {
	const setMask = 2 // SIG_SETMASK
	var none uint64
	_, _, errno := syscall.RawSyscall6(syscall.SYS_RT_SIGPROCMASK, setMask, uintptr(unsafe.Pointer(&none)), 0,
		unsafe.Sizeof(none), 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
