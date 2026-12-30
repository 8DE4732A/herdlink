package main

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"syscall"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

func currentSID() (*windows.SID, error) {
	u, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return nil, e
	}
	return u.User.Sid, nil
}

// A private directory is owned by the logged-in user; protect it from
// inherited grants. SYSTEM retains access for normal Windows administration.
func ownedByCurrent(owner, sid *windows.SID) bool {
	if owner.Equals(sid) {
		return true
	}
	// Elevated Windows tokens may default to Administrators as the owner.
	admin, e := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	return e == nil && windows.GetCurrentProcessToken().IsElevated() && owner.Equals(admin)
}
func secureDir(path string) error {
	if e := os.MkdirAll(path, 0700); e != nil {
		return e
	}
	f, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if !f.IsDir() || f.Mode()&os.ModeSymlink != 0 {
		return errors.New("invalid private directory")
	}
	sid, e := currentSID()
	if e != nil {
		return e
	}
	sd, e := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		return e
	}
	owner, _, e := sd.Owner()
	if e != nil || !ownedByCurrent(owner, sid) {
		return errors.New("private directory not owned by current Windows account")
	}
	if ctl, _, e := sd.Control(); e == nil && ctl&windows.SE_DACL_PROTECTED != 0 && privateACL(sd, sid, true) {
		return nil
	}
	sd, e = windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + sid.String() + ")(A;OICI;FA;;;SY)")
	if e != nil {
		return e
	}
	dacl, _, e := sd.DACL()
	if e != nil {
		return e
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}
func privateFile(path string, fi os.FileInfo) bool {
	if !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 {
		return false
	}
	sid, e := currentSID()
	if e != nil {
		return false
	}
	sd, e := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		return false
	}
	owner, _, e := sd.Owner()
	if e != nil || !ownedByCurrent(owner, sid) {
		return false
	}
	return privateACL(sd, sid, false)
}
func privateACL(sd *windows.SECURITY_DESCRIPTOR, sid *windows.SID, directory bool) bool {
	acl, _, e := sd.DACL()
	if e != nil || acl == nil || acl.AceCount == 0 {
		return false
	}
	system, e := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if e != nil {
		return false
	}
	for i := uint16(0); i < acl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, uint32(i), &ace) != nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return false
		}
		if directory && ace.Header.AceFlags&(windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE) != (windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE) {
			return false
		}
		as := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !as.Equals(sid) && !as.Equals(system) {
			return false
		}
	}
	return true
}
func acquireFileLock(path string, nonblock bool) (func(), error) {
	// OPEN_REPARSE_POINT avoids following a substituted lock-file symlink.
	p, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return nil, e
	}
	h, e := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if e != nil {
		return nil, e
	}
	var info windows.ByHandleFileInformation
	if e = windows.GetFileInformationByHandle(h, &info); e != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		windows.CloseHandle(h)
		return nil, errors.New("invalid lock file")
	}
	flags := uint32(windows.LOCKFILE_EXCLUSIVE_LOCK)
	if nonblock {
		flags |= windows.LOCKFILE_FAIL_IMMEDIATELY
	}
	var ol windows.Overlapped
	if e = windows.LockFileEx(h, flags, 0, 1, 0, &ol); e != nil {
		windows.CloseHandle(h)
		return nil, e
	}
	return func() { _ = windows.UnlockFileEx(h, 0, 1, 0, &ol); _ = windows.CloseHandle(h) }, nil
}
func connectHerdr(ctx context.Context, socket string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return winio.DialPipeContext(ctx, `\\.\pipe\`+socket)
}
func validAgentSocket(string) bool  { return false }
func machineSharingSupported() bool { return false }
func ownedCommand(ctx context.Context, bin string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	cmd.WaitDelay = 2 * time.Second
	return cmd
}
