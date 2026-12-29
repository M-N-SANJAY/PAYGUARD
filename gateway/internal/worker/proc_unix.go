//go:build unix && !linux

package worker

import (
	"os/exec"
	"syscall"
)

type processGuard struct {
	pgid int
}

func configureProcess(cmd *exec.Cmd) {
	// Non-Linux Unix systems (e.g., macOS) lack Pdeathsig; isolate the worker in a
	// process group for bounded process-tree termination on shutdown and rely on stdin EOF.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
}

func prepareProcessGuard() (*processGuard, error) {
	return &processGuard{}, nil
}

func (g *processGuard) attach(cmd *exec.Cmd) error {
	if cmd != nil && cmd.Process != nil {
		g.pgid = cmd.Process.Pid
	}
	return nil
}

func (g *processGuard) terminateTree(cmd *exec.Cmd) {
	if g != nil && g.pgid > 0 {
		_ = syscall.Kill(-g.pgid, syscall.SIGKILL)
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

func (g *processGuard) close() {
	if g != nil {
		g.pgid = 0
	}
}
