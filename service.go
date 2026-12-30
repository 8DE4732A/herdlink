package main

import (
	"errors"
	"fmt"
	"html"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func command(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
func quiet(name string, args ...string) bool { return exec.Command(name, args...).Run() == nil }
func serviceFile(l locations) (string, error) {
	home, e := os.UserHomeDir()
	if e != nil {
		return "", e
	}
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(home, "Library", "LaunchAgents", l.svc+".plist"), nil
	case "linux":
		return filepath.Join(home, ".config", "systemd", "user", l.svc+".service"), nil
	default:
		return "", errors.New("background service supported on macOS and Linux")
	}
}
func copyExecutable(dst string) error {
	src, e := os.Executable()
	if e != nil {
		return e
	}
	if filepath.Clean(src) == filepath.Clean(dst) {
		return nil
	}
	f, e := os.Open(src)
	if e != nil {
		return e
	}
	defer f.Close()
	out, e := os.CreateTemp(filepath.Dir(dst), ".herdlink-")
	if e != nil {
		return e
	}
	defer os.Remove(out.Name())
	if _, e = io.Copy(out, f); e != nil {
		out.Close()
		return e
	}
	if e = out.Chmod(0700); e != nil {
		out.Close()
		return e
	}
	if e = out.Sync(); e != nil {
		out.Close()
		return e
	}
	if e = out.Close(); e != nil {
		return e
	}
	return os.Rename(out.Name(), dst)
}
func writeServiceFile(path, content string) error {
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".herdlink-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.WriteString(content); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}
func systemdQuote(s string) string {
	return "\"" + strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "%", "%%", "$", "$$", "\n", "\\n", "\r", "\\r").Replace(s) + "\""
}
func launchService(l locations, c config, restart bool) error {
	if !c.Enabled {
		return nil
	}
	if e := validateConfig(c); e != nil {
		return e
	}
	if e := secureDir(l.state); e != nil {
		return e
	}
	exe := filepath.Join(l.state, "herdlink")
	if e := copyExecutable(exe); e != nil {
		return e
	}
	file, e := serviceFile(l)
	if e != nil {
		return e
	}
	args := []string{exe, "host", "--config", l.config, "--state-dir", l.state}
	if runtime.GOOS == "darwin" {
		arr := ""
		for _, s := range args {
			arr += "<string>" + html.EscapeString(s) + "</string>"
		}
		plist := "<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\"><plist version=\"1.0\"><dict><key>Label</key><string>" + l.svc + "</string><key>ProgramArguments</key><array>" + arr + "</array><key>RunAtLoad</key><true/><key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict><key>ThrottleInterval</key><integer>5</integer></dict></plist>"
		if e = writeServiceFile(file, plist); e != nil {
			return e
		}
		domain := fmt.Sprintf("gui/%d", os.Getuid())
		if quiet("launchctl", "print", domain+"/"+l.svc) {
			if !restart {
				return nil
			}
			return command("launchctl", "kickstart", "-k", domain+"/"+l.svc)
		}
		return command("launchctl", "bootstrap", domain, file)
	}
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = systemdQuote(a)
	}
	unit := "[Unit]\nDescription=HerdLink remote bridge\nAfter=network-online.target\n[Service]\nType=simple\nExecStart=" + strings.Join(q, " ") + "\nRestart=on-failure\nRestartSec=5\nUMask=0077\n[Install]\nWantedBy=default.target\n"
	if e = writeServiceFile(file, unit); e != nil {
		return e
	}
	if e = command("systemctl", "--user", "daemon-reload"); e != nil {
		return e
	}
	if e = command("systemctl", "--user", "enable", "--now", l.svc+".service"); e != nil {
		return e
	}
	if restart {
		return command("systemctl", "--user", "restart", l.svc+".service")
	}
	return nil
}
func stopService(l locations) error {
	file, e := serviceFile(l)
	if e != nil {
		return e
	}
	if runtime.GOOS == "darwin" {
		domain := fmt.Sprintf("gui/%d", os.Getuid())
		if quiet("launchctl", "print", domain+"/"+l.svc) {
			if e = command("launchctl", "bootout", domain+"/"+l.svc); e != nil {
				return e
			}
		}
		e = os.Remove(file)
		if os.IsNotExist(e) {
			return nil
		}
		return e
	}
	return command("systemctl", "--user", "disable", "--now", l.svc+".service")
}
func serviceStatus(l locations) error {
	if runtime.GOOS == "darwin" {
		if quiet("launchctl", "print", fmt.Sprintf("gui/%d/%s", os.Getuid(), l.svc)) {
			fmt.Println("Bridge loaded")
			return nil
		}
		fmt.Println("Bridge not loaded")
		return nil
	}
	return command("systemctl", "--user", "is-active", l.svc+".service")
}
