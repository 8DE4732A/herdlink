//go:build tray && windows

package main

import (
	"github.com/energye/systray"
	"golang.org/x/sys/windows"
	"unsafe"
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

func trayStartupError(message string) {
	title, _ := windows.UTF16PtrFromString("HerdLink")
	body, e := windows.UTF16PtrFromString(message)
	if e != nil {
		return
	}
	proc := windows.NewLazySystemDLL("user32.dll").NewProc("MessageBoxW")
	_, _, _ = proc.Call(0, uintptr(unsafe.Pointer(body)), uintptr(unsafe.Pointer(title)), 0x10)
}
