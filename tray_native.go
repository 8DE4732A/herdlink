//go:build tray && (darwin || windows)

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/energye/systray"
)

const trayAvailable = true

// Simple programmatic two-link glyph; sharply legible at menu-bar size.
func trayIcon() []byte {
	im := image.NewRGBA(image.Rect(0, 0, 32, 32))
	c := color.RGBA{R: 25, G: 135, B: 123, A: 255}
	if runtime.GOOS == "darwin" {
		c = color.RGBA{A: 255}
	}
	for y := 4; y < 28; y++ {
		for x := 4; x < 28; x++ {
			a := (x >= 5 && x <= 17 && y >= 5 && y <= 17 && (x <= 8 || x >= 14 || y <= 8 || y >= 14))
			b := (x >= 14 && x <= 26 && y >= 14 && y <= 26 && (x <= 17 || x >= 23 || y <= 17 || y >= 23))
			if a || b {
				im.SetRGBA(x, y, c)
			}
		}
	}
	var p bytes.Buffer
	_ = png.Encode(&p, im)
	if runtime.GOOS != "windows" {
		return p.Bytes()
	}
	var ico bytes.Buffer
	_ = binary.Write(&ico, binary.LittleEndian, []uint16{0, 1, 1})
	ico.Write([]byte{32, 32, 0, 0})
	_ = binary.Write(&ico, binary.LittleEndian, []uint16{1, 32})
	_ = binary.Write(&ico, binary.LittleEndian, []uint32{uint32(p.Len()), 22})
	ico.Write(p.Bytes())
	return ico.Bytes()
}
func openLocal(url string) error {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", url)
	} else {
		cmd = exec.Command("/usr/bin/open", url)
	}
	// No URL logs; capability is generated locally and never user-controlled.
	if e := cmd.Start(); e != nil {
		return e
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
func runTray(ctx context.Context) error {
	l, e := desktopPaths()
	if e != nil {
		return e
	}
	d, e := newDesktop(l)
	if e != nil {
		return e
	}
	if e = secureDir(l.state); e != nil {
		return e
	}
	unlock, e := acquireFileLock(filepath.Join(l.state, ".tray.lock"), true)
	if e != nil {
		return errors.New("HerdLink tray is already running")
	}
	defer unlock()
	u, e := newDesktopUI(d)
	if e != nil {
		return e
	}
	defer u.close()
	defer d.quit()
	systray.Run(func() {
		glyph := trayIcon()
		if runtime.GOOS == "darwin" {
			systray.SetTemplateIcon(glyph, glyph)
		} else {
			systray.SetIcon(glyph)
		}
		systray.SetTooltip("HerdLink")
		state := systray.AddMenuItem("Disabled", "Remote access state")
		state.Disable()
		counters := systray.AddMenuItem("0 phones · 0 viewers · 0 controllers", "Current connections")
		counters.Disable()
		systray.AddSeparator()
		start := systray.AddMenuItem("Start remote access", "Connect existing Herdr to relay")
		stop := systray.AddMenuItem("Stop remote access", "Disconnect phones and release control")
		settings := systray.AddMenuItem("Settings / status", "Open private local settings")
		pair := systray.AddMenuItem("Pair device (QR)", "Open private pairing page")
		devices := systray.AddMenuItem("Paired devices / revoke", "Manage trusted phone keys")
		systray.AddSeparator()
		quit := systray.AddMenuItem("Quit HerdLink", "Stop remote access and quit")
		actions := make(chan string, 8)
		send := func(s string) {
			select {
			case actions <- s:
			default:
			}
		}
		start.Click(func() { send("start") })
		stop.Click(func() { send("stop") })
		settings.Click(func() { send("open") })
		pair.Click(func() { send("open") })
		devices.Click(func() { send("open") })
		quit.Click(func() { send("quit") })
		configureTrayMenu()
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		var last desktopStatus
		first := true
		update := func() {
			s := d.status()
			if first || s.State != last.State {
				state.SetTitle(s.State)
				systray.SetTooltip("HerdLink · " + s.State)
			}
			if first || s.Phones != last.Phones || s.Viewers != last.Viewers || s.Controllers != last.Controllers {
				counters.SetTitle(fmt.Sprintf("%d phones · %d viewers · %d controllers", s.Phones, s.Viewers, s.Controllers))
			}
			if first || s.Running != last.Running || s.Configured != last.Configured || s.Legacy != last.Legacy {
				if s.Running || !s.Configured || s.Legacy {
					start.Disable()
				} else {
					start.Enable()
				}
				if s.Running {
					stop.Enable()
				} else {
					stop.Disable()
				}
			}
			if first || s.State != last.State {
				if s.State == "Online" {
					pair.Enable()
				} else {
					pair.Disable()
				}
			}
			first = false
			last = s
		}
		update()
		for {
			select {
			case <-ctx.Done():
				d.quit()
				systray.Quit()
				return
			case <-ticker.C:
				update()
			case a := <-actions:
				switch a {
				case "start":
					if e := d.start(); e != nil {
						_ = openLocal(u.url())
					}
				case "stop":
					_ = d.stop()
				case "open":
					_ = openLocal(u.url())
				case "quit":
					d.quit()
					systray.Quit()
					return
				}
				update()
			}
		}
	}, func() { d.quit() })
	return nil
}
