//go:build tray && darwin

package main

import "github.com/energye/systray"

func configureTrayMenu() { systray.CreateMenu() }
