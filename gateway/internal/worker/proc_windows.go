//go:build windows

package worker

import (
	"fmt"
	"os/exec"
	"syscall"
	"unsafe"
)

const (
	jobObjectExtendedLimitInformation = 9
	jobObjectLimitKillOnJobClose      = 0x00002000
	processSetQuota                   = 0x0100
	processTerminate                  = 0x0001
)

var (
	modKernel32                  = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW         = modKernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject  = modKernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject = modKernel32.NewProc("AssignProcessToJobObject")
	procTerminateJobObject       = modKernel32.NewProc("TerminateJobObject")
	procOpenProcess              = modKernel32.NewProc("OpenProcess")
	procCloseHandle              = modKernel32.NewProc("CloseHandle")
)

type jobObjectBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectExtendedLimitInformationStruct struct {
	BasicLimitInformation jobObjectBasicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

type processGuard struct {
	job syscall.Handle
}

func configureProcess(_ *exec.Cmd) {
	// Windows Job Object assignment happens immediately after Start() via attachProcess.
}

func prepareProcessGuard() (*processGuard, error) {
	// Pre-create and configure the Job Object BEFORE cmd.Start() to minimize the
	// attachment window after CreateProcessW returns. Go's os/exec does not expose
	// CREATE_SUSPENDED / PROCESS_INFORMATION.hThread without replacing os/exec.
	jobRaw, _, createErr := procCreateJobObjectW.Call(0, 0)
	if jobRaw == 0 {
		return nil, fmt.Errorf("CreateJobObjectW failed: %w", createErr)
	}
	job := syscall.Handle(jobRaw)

	var info jobObjectExtendedLimitInformationStruct
	info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose

	ok, _, setErr := procSetInformationJobObject.Call(
		uintptr(job),
		jobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	if ok == 0 {
		_, _, _ = procCloseHandle.Call(uintptr(job))
		return nil, fmt.Errorf("SetInformationJobObject failed: %w", setErr)
	}

	return &processGuard{job: job}, nil
}

func (g *processGuard) attach(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return fmt.Errorf("cannot attach nil process to job object")
	}

	procRaw, _, openErr := procOpenProcess.Call(
		uintptr(processSetQuota|processTerminate),
		0,
		uintptr(cmd.Process.Pid),
	)
	if procRaw == 0 {
		return fmt.Errorf("OpenProcess(%d) failed: %w", cmd.Process.Pid, openErr)
	}
	procHandle := syscall.Handle(procRaw)
	defer func() {
		_, _, _ = procCloseHandle.Call(uintptr(procHandle))
	}()

	assigned, _, assignErr := procAssignProcessToJobObject.Call(uintptr(g.job), uintptr(procHandle))
	if assigned == 0 {
		return fmt.Errorf("AssignProcessToJobObject(%d) failed: %w", cmd.Process.Pid, assignErr)
	}

	return nil
}

func (g *processGuard) terminateTree(cmd *exec.Cmd) {
	if g != nil && g.job != 0 {
		_, _, _ = procTerminateJobObject.Call(uintptr(g.job), 1)
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

func (g *processGuard) close() {
	if g != nil && g.job != 0 {
		_, _, _ = procCloseHandle.Call(uintptr(g.job))
		g.job = 0
	}
}
