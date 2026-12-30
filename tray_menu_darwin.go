//go:build tray && darwin

package main

import (
	"github.com/energye/systray"
	"os/exec"
)

func configureTrayMenu() { systray.CreateMenu() }

func openLocal(url string) error {
	cmd := exec.Command("/usr/bin/open", url)
	if e := cmd.Start(); e != nil {
		return e
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

func trayStartupError(message string) {
	// Argument is passed as data, never interpolated into AppleScript.
	_ = exec.Command("/usr/bin/osascript", "-e", "on run argv\n display alert \"HerdLink\" message (item 1 of argv) as critical\n end run", message).Run()
}
