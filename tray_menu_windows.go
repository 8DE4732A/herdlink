//go:build tray && windows

package main

import "github.com/energye/systray"

func configureTrayMenu() {
	systray.SetOnClick(func(m systray.IMenu) { _ = m.ShowMenu() })
	systray.SetOnRClick(func(m systray.IMenu) { _ = m.ShowMenu() })
}
