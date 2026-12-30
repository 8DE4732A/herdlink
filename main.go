package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	qrcode "github.com/skip2/go-qrcode"
	"golang.org/x/term"
)

var version = "dev"

type locations struct {
	config, state, socket, herdr string
	svc                          string
}

func platformRoot(home string, state bool) string {
	if state {
		if v := os.Getenv("XDG_STATE_HOME"); v != "" {
			return v
		}
	} else {
		if v := os.Getenv("XDG_CONFIG_HOME"); v != "" {
			return v
		}
	}
	if runtime.GOOS == "windows" {
		k := "APPDATA"
		if state {
			k = "LOCALAPPDATA"
		}
		if v := os.Getenv(k); v != "" {
			return v
		}
		if state {
			return filepath.Join(home, "AppData", "Local")
		}
		return filepath.Join(home, "AppData", "Roaming")
	}
	if state {
		return filepath.Join(home, ".local", "state")
	}
	return filepath.Join(home, ".config")
}
func herdrRoot(home string, state bool) string {
	return filepath.Join(platformRoot(home, state), "herdr")
}
func paths() (locations, error) {
	home, e := os.UserHomeDir()
	if e != nil {
		return locations{}, e
	}
	socket := os.Getenv("HERDR_SOCKET_PATH")
	if socket == "" {
		socket = filepath.Join(herdrRoot(home, false), "herdr.sock")
	}
	if !filepath.IsAbs(socket) {
		return locations{}, errors.New("HERDR_SOCKET_PATH must be absolute")
	}
	socket = filepath.Clean(socket)
	bin := os.Getenv("HERDR_BIN_PATH")
	if bin == "" {
		bin, e = exec.LookPath("herdr")
		if e != nil {
			bin = ""
		}
	}
	if bin != "" {
		bin, e = filepath.Abs(bin)
		if e != nil {
			return locations{}, e
		}
	}
	cfgRoot := os.Getenv("HERDR_PLUGIN_CONFIG_DIR")
	if cfgRoot == "" {
		if runtime.GOOS == "windows" {
			cfgRoot = filepath.Join(platformRoot(home, false), "herdlink")
		} else {
			cfgRoot = filepath.Join(home, ".config", "herdlink")
		}
	}
	stateRoot := os.Getenv("HERDR_PLUGIN_STATE_DIR")
	if stateRoot == "" {
		if runtime.GOOS == "windows" {
			stateRoot = filepath.Join(platformRoot(home, true), "herdlink")
		} else {
			stateRoot = filepath.Join(home, ".local", "state", "herdlink")
		}
	}
	hash := sha256.Sum256([]byte(socket))
	id := hex.EncodeToString(hash[:8])
	l := locations{config: filepath.Join(cfgRoot, id, "config.json"), state: filepath.Join(stateRoot, id), socket: socket, herdr: bin, svc: "io.herdlink." + id}
	return l, nil
}
func readSecret(filename string) (string, error) {
	if filename == "" {
		return os.Getenv("HERDLINK_RELAY_TOKEN"), nil
	}
	fi, e := os.Lstat(filename)
	if e != nil {
		return "", e
	}
	if !fi.Mode().IsRegular() || !privateFile(filename, fi) || fi.Size() > 512 {
		return "", errors.New("token file must be a private regular file (chmod 600)")
	}
	b, e := os.ReadFile(filename)
	return strings.TrimSpace(string(b)), e
}
func promptLine(reader *bufio.Reader, label, defaultValue string) (string, error) {
	if defaultValue != "" {
		fmt.Printf("%s [%s]: ", label, defaultValue)
	} else {
		fmt.Printf("%s: ", label)
	}
	s, e := reader.ReadString('\n')
	if e != nil && e != io.EOF {
		return "", e
	}
	s = strings.TrimSpace(s)
	if s == "" {
		s = defaultValue
	}
	return s, nil
}
func configure(l locations, args []string) error {
	fs := flag.NewFlagSet("configure", flag.ContinueOnError)
	relayURL := fs.String("relay", "", "ws://VPS_IP:8789 or wss://relay.example.com")
	name := fs.String("name", "", "host label")
	file := fs.String("token-file", "", "private relay token file")
	if e := fs.Parse(args); e != nil {
		return e
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected argument")
	}
	old := config{}
	_ = readPrivate(l.config, &old)
	reader := bufio.NewReader(os.Stdin)
	hostName, _ := os.Hostname()
	if old.HostName != "" {
		hostName = old.HostName
	}
	if *relayURL == "" {
		v, e := promptLine(reader, "Relay URL", old.RelayURL)
		if e != nil {
			return e
		}
		*relayURL = v
	}
	if *name == "" {
		if term.IsTerminal(int(os.Stdin.Fd())) {
			v, e := promptLine(reader, "Host name", hostName)
			if e != nil {
				return e
			}
			*name = v
		} else {
			*name = hostName
		}
	}
	token, e := readSecret(*file)
	if e != nil {
		return e
	}
	if token == "" {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return errors.New("supply --token-file or HERDLINK_RELAY_TOKEN for noninteractive setup")
		}
		fmt.Print("Relay token (hidden): ")
		b, e := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if e != nil {
			return e
		}
		token = strings.TrimSpace(string(b))
		if token == "" {
			token = old.RelayToken
		}
	}
	c := config{RelayURL: strings.TrimSuffix(*relayURL, "/"), RelayToken: token, HostName: *name, Socket: l.socket, HerdrBin: l.herdr, Enabled: true, PluginManaged: old.PluginManaged || os.Getenv("HERDR_PLUGIN_ID") == "herdlink" || os.Getenv("HERDR_PLUGIN_CONFIG_DIR") != ""}
	if e = validateConfig(c); e != nil {
		return e
	}
	if strings.HasPrefix(c.RelayURL, "ws://") {
		fmt.Println("Warning: direct WS exposes routing metadata and allows active network interference; Noise still protects terminal contents. Use a genuinely random relay token.")
	}
	if old.DesktopManaged {
		return errors.New("use HerdLink tray to configure this desktop-managed identity")
	}
	if e = writePrivate(l.config, c); e != nil {
		return e
	}
	fmt.Println("Configured. Starting background bridge…")
	return launchService(l, c, true)
}
func cli(ctx context.Context, args []string) error {
	if len(args) == 0 {
		if trayAvailable {
			return runTray(ctx)
		}
		return errors.New("usage: herdlink relay|host|configure|ensure|start|stop|status|pair|devices|revoke|machines|version")
	}
	switch args[0] {
	case "tray":
		return runTray(ctx)
	case "version", "--version", "-version":
		fmt.Println(version)
		return nil
	case "relay":
		fs := flag.NewFlagSet("relay", flag.ContinueOnError)
		listen := fs.String("listen", "127.0.0.1:8789", "listen address; loopback for TLS proxy or explicit public bind for ws")
		file := fs.String("token-file", "", "private relay admission token file")
		if e := fs.Parse(args[1:]); e != nil {
			return e
		}
		token, e := readSecret(*file)
		if e != nil {
			return e
		}
		fmt.Printf("HerdLink relay listening on %s (HMAC-admitted WS; terminal data uses end-to-end Noise encryption)\n", *listen)
		fmt.Println("For public WS use a high-entropy random token and firewall limits; WSS recommended where possible.")
		return runRelay(ctx, *listen, token)
	case "host":
		fs := flag.NewFlagSet("host", flag.ContinueOnError)
		cfgPath := fs.String("config", "", "config JSON path")
		statePath := fs.String("state-dir", "", "local private state dir")
		if e := fs.Parse(args[1:]); e != nil {
			return e
		}
		if *cfgPath == "" || *statePath == "" {
			l, e := paths()
			if e != nil {
				return e
			}
			if *cfgPath == "" {
				*cfgPath = l.config
			}
			if *statePath == "" {
				*statePath = l.state
			}
		}
		var c config
		if e := readPrivate(*cfgPath, &c); e != nil {
			return e
		}
		if e := validateConfig(c); e != nil {
			return e
		}
		if c.DesktopManaged {
			return errors.New("use HerdLink tray for desktop-managed configuration")
		}
		if !c.Enabled {
			return nil
		}
		h, e := newHost(c, diskState{*statePath})
		if e != nil {
			return e
		}
		fmt.Println("HerdLink host started")
		return h.run(ctx)
	}
	l, e := paths()
	if e != nil {
		return e
	}
	if args[0] == "configure" {
		return configure(l, args[1:])
	}
	var c config
	e = readPrivate(l.config, &c)
	if os.IsNotExist(e) && args[0] == "ensure" {
		return nil
	}
	if e != nil {
		return fmt.Errorf("configure HerdLink first: %w", e)
	}
	switch args[0] {
	case "ensure":
		if c.DesktopManaged {
			return nil
		}
		if os.Getenv("HERDR_PLUGIN_ID") == "herdlink" && !c.PluginManaged {
			c.PluginManaged = true
			if e = writePrivate(l.config, c); e != nil {
				return e
			}
		}
		if !c.Enabled {
			return nil
		}
		return launchService(l, c, false)
	case "start":
		if c.DesktopManaged {
			return errors.New("use HerdLink tray to start remote access")
		}
		c.Enabled = true
		if e = writePrivate(l.config, c); e != nil {
			return e
		}
		return launchService(l, c, true)
	case "stop":
		c.Enabled = false
		if e = writePrivate(l.config, c); e != nil {
			return e
		}
		_ = diskState{l.state}.clearPair()
		return stopService(l)
	case "status":
		fmt.Printf("Enabled: %v\nRelay: %s\nSession: %s\n", c.Enabled, c.RelayURL, c.Socket)
		var status relayStatus
		if readPrivate(filepath.Join(l.state, "relay-status.json"), &status) == nil {
			fmt.Printf("Last relay state: connected=%v (%s)\n", status.Online, status.ChangedAt.Format("2006-01-02 15:04:05Z"))
		}
		return serviceStatus(l)
	case "machines":
		if len(args) != 2 {
			return errors.New("usage: herdlink machines enable|disable|status")
		}
		d := diskState{l.state}
		switch args[1] {
		case "enable":
			if e = d.setMachineShare(true, os.Getenv("SSH_AUTH_SOCK")); e != nil {
				return e
			}
			fmt.Println("Remote Herdr machines shared with paired devices (existing SSH profiles only)")
		case "disable":
			if e = d.setMachineShare(false, ""); e != nil {
				return e
			}
			fmt.Println("Remote Herdr machine sharing disabled")
		case "status":
			share, e := d.machineShare()
			if e != nil {
				return e
			}
			fmt.Printf("Remote machine sharing: %v\n", share.Enabled)
		default:
			return errors.New("usage: herdlink machines enable|disable|status")
		}
		return nil
	case "devices":
		return diskState{l.state}.list()
	case "revoke":
		if len(args) != 2 {
			return errors.New("usage: herdlink revoke <device public key>")
		}
		return diskState{l.state}.revoke(args[1])
	case "pair":
		if !c.Enabled {
			return errors.New("enable remote access first")
		}
		fs := flag.NewFlagSet("pair", flag.ContinueOnError)
		urlOnly := fs.Bool("url-only", false, "print pairing URL only")
		if e = fs.Parse(args[1:]); e != nil {
			return e
		}
		h, e := newHost(c, diskState{l.state})
		if e != nil {
			return e
		}
		info, e := h.pair()
		if e != nil {
			return e
		}
		b, e := json.Marshal(info)
		if e != nil {
			return e
		}
		link := "herdlink://pair?data=" + base64.RawURLEncoding.EncodeToString(b)
		if *urlOnly {
			fmt.Println(link)
			return nil
		}
		qr, e := qrcode.New(link, qrcode.Medium)
		if e == nil {
			fmt.Print(qr.ToSmallString(false))
		}
		fmt.Printf("\nScan or paste this single-use link (expires in 5 min):\n%s\n", link)
		if term.IsTerminal(int(os.Stdin.Fd())) {
			fmt.Println("Press Enter to close.")
			_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
			fmt.Print("\x1b[2J\x1b[H")
		}
		return nil
	default:
		return errors.New("unknown command")
	}
}
func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if e := cli(ctx, os.Args[1:]); e != nil {
		if !errors.Is(e, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "herdlink:", e)
			if trayAvailable && (len(os.Args) == 1 || os.Args[1] == "tray") {
				trayStartupError(e.Error())
			}
			os.Exit(1)
		}
	}
}
