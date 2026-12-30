//go:build !windows

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

func secureDir(path string) error {
	if e := os.MkdirAll(path, 0700); e != nil {
		return e
	}
	fi, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
		return errors.New("state/config directory must be private (chmod 700)")
	}
	return nil
}
func privateFile(_ string, fi os.FileInfo) bool {
	return fi.Mode().IsRegular() && fi.Mode().Perm()&0077 == 0
}
func acquireFileLock(path string, nonblock bool) (func(), error) {
	f, e := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	m := syscall.LOCK_EX
	if nonblock {
		m |= syscall.LOCK_NB
	}
	if e = syscall.Flock(int(f.Fd()), m); e != nil {
		f.Close()
		return nil, e
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, nil
}
func connectHerdr(ctx context.Context, socket string) (net.Conn, error) {
	d := net.Dialer{Timeout: 3 * time.Second}
	return d.DialContext(ctx, "unix", socket)
}
func validAgentSocket(path string) bool {
	if path == "" || !filepath.IsAbs(path) || len(path) > 4096 {
		return false
	}
	fi, e := os.Stat(path)
	if e != nil || fi.Mode()&os.ModeSocket == 0 {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Getuid())
}
func ownedCommand(ctx context.Context, bin string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		e := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(e, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return e
	}
	cmd.WaitDelay = 2 * time.Second
	return cmd
}
func machineSharingSupported() bool { return true }
