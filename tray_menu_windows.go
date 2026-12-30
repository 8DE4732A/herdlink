//go:build tray && windows

package main

import (
	"github.com/energye/systray"
	"golang.org/x/sys/windows"
)

func configureTrayMenu() {
	systray.SetOnClick(func(m systray.IMenu) { _ = m.ShowMenu() })
	systray.SetOnRClick(func(m systray.IMenu) { _ = m.ShowMenu() })
}

func openLocal(url string) error {
	verb, e := windows.UTF16PtrFromString("open")
	if e != nil {
		return e
	}
	target, e := windows.UTF16PtrFromString(url)
	if e != nil {
		return e
	}
	return windows.ShellExecute(0, verb, target, nil, nil, windows.SW_SHOWNORMAL)
}
