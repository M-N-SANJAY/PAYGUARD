//go:build windows

package main

import (
	"fmt"
	"os"
	"sync/atomic"
	"syscall"
	"unsafe"
)

const waitInfinite = 0xFFFFFFFF

var (
	modKernel32Shutdown = syscall.NewLazyDLL("kernel32.dll")
	procCreateEventW    = modKernel32Shutdown.NewProc("CreateEventW")
	procSetEvent        = modKernel32Shutdown.NewProc("SetEvent")
	procWaitForSingle   = modKernel32Shutdown.NewProc("WaitForSingleObject")
	procCloseHandleEvt  = modKernel32Shutdown.NewProc("CloseHandle")
)

// listenLocalShutdown creates a logon-session-scoped Win32 named event:
//
//	Local\PAYGUARD_SHUTDOWN_<PID>
//
// Only processes in the same local Windows user session can open and signal it.
// No network port or HTTP shutdown endpoint is exposed.
func listenLocalShutdown() (stopCh <-chan struct{}, eventName string, cleanup func(), err error) {
	name := fmt.Sprintf(`Local\PAYGUARD_SHUTDOWN_%d`, os.Getpid())
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, "", nil, err
	}

	raw, _, callErr := procCreateEventW.Call(
		0, // default security descriptor (current user/session)
		1, // manual-reset event
		0, // initially non-signaled
		uintptr(unsafe.Pointer(namePtr)),
	)
	if raw == 0 {
		return nil, "", nil, fmt.Errorf("CreateEventW(%s) failed: %w", name, callErr)
	}
	handle := syscall.Handle(raw)

	ch := make(chan struct{})
	done := make(chan struct{})
	var cleaned atomic.Bool

	go func() {
		defer close(done)
		defer close(ch)
		_, _, _ = procWaitForSingle.Call(uintptr(handle), waitInfinite)
		if cleaned.Load() {
			return
		}
		select {
		case ch <- struct{}{}:
		default:
		}
	}()

	cleanupFn := func() {
		if cleaned.CompareAndSwap(false, true) {
			_, _, _ = procSetEvent.Call(uintptr(handle))
			<-done
			_, _, _ = procCloseHandleEvt.Call(uintptr(handle))
		}
	}

	return ch, name, cleanupFn, nil
}
