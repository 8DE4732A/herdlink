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
