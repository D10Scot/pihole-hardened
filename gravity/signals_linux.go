package main

import (
	"syscall"
	"unsafe"
)

// defaultSignals leaves every signal unblocked and none ignored, for the calling thread and whatever it execs: both
// a mask and an ignored signal survive an exec. Caught signals need nothing, an exec puts them back to default.
//
// FTL gets the defaults and not what start was handed, which for most signals Go has already changed. The one that
// arrives ignored in practice is 34: musl uses it to apply setuid to every thread and leaves it ignored afterwards,
// so a musl-built container runtime passes that on (BuildKit's runc does). Go never touches it. Resetting it is
// harmless: musl, which FTL is built on, installs its own handler before each use, and FTL's own real-time signals
// start at 35.
func defaultSignals() error {
	// The mask first: what it held back is then delivered, or discarded, as this process was set to treat it.
	const setMask = 2 // SIG_SETMASK
	var none uint64
	_, _, errno := syscall.RawSyscall6(syscall.SYS_RT_SIGPROCMASK, setMask, uintptr(unsafe.Pointer(&none)), 0,
		unsafe.Sizeof(none), 0, 0)
	if errno != 0 {
		return errno
	}
	const last, ignored = 64, 1 // _NSIG, SIG_IGN
	for sig := 1; sig <= last; sig++ {
		var now sigaction
		if err := rtSigaction(sig, nil, &now); err != nil {
			return err
		}
		if now.handler != ignored {
			continue
		}
		// All zeros is SIG_DFL with no flags.
		if err := rtSigaction(sig, &sigaction{}, nil); err != nil {
			return err
		}
	}
	return nil
}

// sigaction is the kernel's struct on amd64 and arm64, the image's two platforms.
type sigaction struct{ handler, flags, restorer, mask uint64 }

func rtSigaction(sig int, set, old *sigaction) error {
	_, _, errno := syscall.RawSyscall6(syscall.SYS_RT_SIGACTION, uintptr(sig), uintptr(unsafe.Pointer(set)),
		uintptr(unsafe.Pointer(old)), unsafe.Sizeof(uint64(0)), 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
