//go:build !tray || (!darwin && !windows)

package main

import (
	"context"
	"errors"
)

const trayAvailable = false

func runTray(context.Context) error { return errors.New("tray is available in the desktop package") }

func trayStartupError(string) {}
