package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/flynn/noise"
)

type config struct {
	RelayURL      string `json:"relay_url"`
	RelayToken    string `json:"relay_token"`
	HostName      string `json:"host_name"`
	Socket        string `json:"socket"`
	HerdrBin      string `json:"herdr_bin"`
	Enabled       bool   `json:"enabled"`
	PluginManaged bool   `json:"plugin_managed,omitempty"`
}
type trustedDevice struct {
	Name  string    `json:"name"`
	Added time.Time `json:"added"`
}
type trustState struct {
	Devices    map[string]trustedDevice `json:"devices"`
	PairHash   string                   `json:"pair_hash,omitempty"`
	PairExpiry time.Time                `json:"pair_expiry,omitempty"`
}
type diskState struct{ path string }

func secureDir(path string) error {
	if e := os.MkdirAll(path, 0700); e != nil {
		return e
	}
	fi, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
		return errors.New("state/config directory must be private (chmod 700)")
	}
	return nil
}
func readPrivate(path string, dst any) error {
	fi, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 || fi.Size() > 1<<20 {
		return errors.New("invalid private state file")
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	return json.Unmarshal(b, dst)
}
func writePrivate(path string, v any) error {
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	d := filepath.Dir(path)
	if e = secureDir(d); e != nil {
		return e
	}
	f, e := os.CreateTemp(d, ".tmp-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(b); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	return nil
}
func (d diskState) locked(fn func() error) error {
	if e := secureDir(d.path); e != nil {
		return e
	}
	f, e := os.OpenFile(filepath.Join(d.path, ".lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX); e != nil {
		return e
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return fn()
}
func (d diskState) key() (k noise.DHKey, e error) {
	e = d.locked(func() error {
		path := filepath.Join(d.path, "identity.json")
		var err error
		err = readPrivate(path, &k)
		if os.IsNotExist(err) {
			k, err = noise.DH25519.GenerateKeypair(rand.Reader)
			if err != nil {
				return err
			}
			return writePrivate(path, k)
		}
		if err != nil {
			return err
		}
		if len(k.Private) != 32 || len(k.Public) != 32 {
			return errors.New("invalid identity")
		}
		return nil
	})
	return
}
func (d diskState) trust() (t trustState, e error) {
	e = readPrivate(filepath.Join(d.path, "trust.json"), &t)
	if os.IsNotExist(e) {
		e = nil
	}
	if t.Devices == nil {
		t.Devices = map[string]trustedDevice{}
	}
	return
}
func (d diskState) issuePair() (token string, e error) {
	e = d.locked(func() error {
		t, err := d.trust()
		if err != nil {
			return err
		}
		token, err = randomHex(32)
		if err != nil {
			return err
		}
		h := sha256.Sum256([]byte(token))
		t.PairHash = hex.EncodeToString(h[:])
		t.PairExpiry = time.Now().Add(5 * time.Minute)
		return writePrivate(filepath.Join(d.path, "trust.json"), t)
	})
	return
}
func (d diskState) authorize(peer []byte, pair, name string) error {
	if len(peer) != 32 {
		return errors.New("invalid device key")
	}
	return d.locked(func() error {
		t, e := d.trust()
		if e != nil {
			return e
		}
		id := b64(peer)
		if _, ok := t.Devices[id]; ok {
			return nil
		}
		h := sha256.Sum256([]byte(pair))
		if len(pair) != 64 || t.PairHash == "" || !equalSecret(t.PairHash, hex.EncodeToString(h[:])) || !time.Now().Before(t.PairExpiry) {
			return errors.New("device not paired")
		}
		if len(t.Devices) >= 32 {
			return errors.New("device limit reached")
		}
		name = strings.TrimSpace(name)
		if len(name) > 100 || name == "" {
			name = "Android"
		}
		t.PairHash = ""
		t.PairExpiry = time.Time{}
		t.Devices[id] = trustedDevice{Name: name, Added: time.Now().UTC()}
		return writePrivate(filepath.Join(d.path, "trust.json"), t)
	})
}
func (d diskState) known(peer []byte) bool {
	ok := false
	err := d.locked(func() error {
		t, e := d.trust()
		if e != nil {
			return e
		}
		_, ok = t.Devices[b64(peer)]
		return nil
	})
	return err == nil && ok
}
func (d diskState) list() error {
	return d.locked(func() error {
		t, e := d.trust()
		if e != nil {
			return e
		}
		for k, v := range t.Devices {
			fmt.Printf("%s  %q  %s\n", k, v.Name, v.Added.Format(time.RFC3339))
		}
		return nil
	})
}
func (d diskState) revoke(id string) error {
	return d.locked(func() error {
		t, e := d.trust()
		if e != nil {
			return e
		}
		if _, ok := t.Devices[id]; !ok {
			return errors.New("unknown device key")
		}
		delete(t.Devices, id)
		return writePrivate(filepath.Join(d.path, "trust.json"), t)
	})
}
func (d diskState) clearPair() error {
	return d.locked(func() error {
		t, e := d.trust()
		if e != nil {
			return e
		}
		t.PairHash = ""
		t.PairExpiry = time.Time{}
		return writePrivate(filepath.Join(d.path, "trust.json"), t)
	})
}
func validateConfig(c config) error {
	if _, e := validateRelayURL(c.RelayURL); e != nil {
		return e
	}
	if !validToken(c.RelayToken) {
		return errors.New("relay token must be 32-256 printable ASCII characters")
	}
	if c.Socket == "" || !filepath.IsAbs(c.Socket) || c.HerdrBin == "" || !filepath.IsAbs(c.HerdrBin) {
		return errors.New("absolute Herdr socket and binary paths required")
	}
	return nil
}
