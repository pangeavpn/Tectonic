// Command wirecheck compares the ClientHello a lane sends with the one the browser on this machine
// sends, and fails on any difference:
//
//	go run ./cmd/wirecheck -browser "/opt/google/chrome/chrome"
//
// Run it before a release, against the current Chrome. uTLS's newest Chrome is many releases old, so
// what has changed since is kept in lane.chromeSpec by hand, and one extension of it, the list of
// trust anchors, changes whenever Chrome's root store does. A lane with an old
// list stands out more than one with none.
//
// The browser runs headless with a fresh profile and is given a page that opens an HTTPS connection
// and a WebSocket to this process, which reads their ClientHellos and hangs up. Nothing leaves the
// machine. -save records what the browser sent in the file the tests hold lanes to.
package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/pangeavpn/tectonic/lane"
	"github.com/pangeavpn/tectonic/wire"
)

// The two ClientHellos a lane has: a direct lane's, which is a page load's, and a CDN lane's, which is
// a WebSocket's.
const (
	page      = "page"
	webSocket = "websocket"
)

var kinds = []string{page, webSocket}

// hellos are features (see describe) by kind.
type hellos map[string]map[string]string

func main() {
	browser := flag.String("browser", "", "path of the browser to compare with")
	runs := flag.Int("runs", 3, "how many times to start it")
	save := flag.String("save", "", "write what the browser sent to this file")
	flag.Parse()
	if *browser == "" || *runs < 1 {
		flag.Usage()
		os.Exit(2)
	}
	same, err := check(*browser, *runs, *save)
	if err != nil {
		fmt.Fprintln(os.Stderr, "wirecheck:", err)
		os.Exit(2)
	}
	if !same {
		os.Exit(1)
	}
}

func check(browser string, runs int, save string) (same bool, err error) {
	want, err := browserHellos(browser)
	if err != nil {
		return false, err
	}
	same = true
	for range runs - 1 {
		again, err := browserHellos(browser)
		if err != nil {
			return false, err
		}
		for _, kind := range kinds {
			for _, d := range differences(want[kind], again[kind]) {
				same = false
				fmt.Printf("%s: the browser differs from itself, and a lane can't: %s\n", kind, d)
			}
		}
	}
	got, err := laneHellos()
	if err != nil {
		return false, err
	}
	for _, kind := range kinds {
		diffs := differences(want[kind], got[kind])
		for _, d := range diffs {
			same = false
			fmt.Printf("%s: %s\n", kind, d)
		}
		if len(diffs) == 0 {
			fmt.Printf("%s: a lane sends what the browser sends\n", kind)
		}
	}
	if save != "" {
		b, err := json.MarshalIndent(want, "", "  ")
		if err != nil {
			return false, err
		}
		if err := os.WriteFile(save, append(b, '\n'), 0o644); err != nil {
			return false, err
		}
	}
	return same, nil
}

// listen passes on the ClientHello of every connection to a loopback port, and hangs up on each.
func listen() (net.Listener, <-chan map[string]string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	out := make(chan map[string]string, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				rec := make([]byte, 5)
				if _, err := io.ReadFull(c, rec); err != nil {
					return
				}
				rec = append(rec, make([]byte, int(rec[3])<<8|int(rec[4]))...)
				if _, err := io.ReadFull(c, rec[5:]); err != nil {
					return
				}
				if m, err := describe(rec); err == nil {
					select {
					case out <- m:
					default:
					}
				}
			}()
		}
	}()
	return ln, out, nil
}

// kindOf tells the two ClientHellos apart: a WebSocket's connection offers HTTP/1.1 alone.
func kindOf(m map[string]string) string {
	const alpn, http11 = "extension 0010", "0009" + "08" + "687474702f312e31"
	if m[alpn] == http11 {
		return webSocket
	}
	return page
}

// collect waits for one ClientHello of each kind.
func collect(in <-chan map[string]string, limit time.Duration) (hellos, error) {
	got := hellos{}
	timeout := time.After(limit)
	for len(got) < len(kinds) {
		select {
		case m := <-in:
			if kind := kindOf(m); got[kind] == nil {
				got[kind] = m
			}
		case <-timeout:
			return nil, fmt.Errorf("ClientHellos of only %d kinds of %d arrived", len(got), len(kinds))
		}
	}
	return got, nil
}

const host = "cover.test"

// browserHellos starts the browser on a page that opens both kinds of connection.
func browserHellos(browser string) (hellos, error) {
	ln, in, err := listen()
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	dir, err := os.MkdirTemp("", "wirecheck")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	port := ln.Addr().(*net.TCPAddr).Port
	doc := filepath.Join(dir, "page.html")
	html := fmt.Sprintf(`<script>new WebSocket("wss://%s:%d/")</script><img src="https://%[1]s:%[2]d/">`, host, port)
	if err := os.WriteFile(doc, []byte(html), 0o600); err != nil {
		return nil, err
	}
	cmd := exec.Command(browser, "--headless=new", "--user-data-dir="+filepath.Join(dir, "profile"),
		"--no-first-run", "--disable-background-networking", "--disable-component-update", "--disable-sync",
		"--disable-extensions", "--no-proxy-server", "--remote-debugging-port=0",
		"--host-resolver-rules=MAP * 127.0.0.1", "file:///"+filepath.ToSlash(doc))
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
		time.Sleep(time.Second) // its other processes leave the profile alone once it has gone
	}()
	return collect(in, 30*time.Second)
}

// laneHellos opens a direct lane and a CDN lane to a port that hangs up on them.
func laneHellos() (hellos, error) {
	ln, in, err := listen()
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, carrier := range []lane.Carrier{lane.Direct, lane.CDN} {
		cfg := lane.DialConfig{
			Carrier: carrier, Addr: ln.Addr().String(), SNIMode: lane.SNIOwn, ServerName: host, Path: "/",
			SessionCache: utls.NewLRUClientSessionCache(1),
		}
		rand.Read(cfg.DeviceKey[:])
		if cfg.KeyID, err = wire.NewKeyID(time.Now().Add(time.Hour)); err != nil {
			return nil, err
		}
		if l, err := lane.Dial(ctx, cfg); err == nil {
			l.Close()
			return nil, errors.New("a lane opened to a port that only hangs up")
		}
	}
	return collect(in, 10*time.Second)
}
