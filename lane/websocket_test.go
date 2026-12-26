package lane

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// readRequestHead reads a client's request up to its blank line.
func readRequestHead(t *testing.T, br *bufio.Reader) *http.Request {
	t.Helper()
	req, err := http.ReadRequest(br)
	if err != nil {
		t.Errorf("server: reading the upgrade request: %v", err)
		return nil
	}
	return req
}

// An edge that answers the upgrade with a header that never ends is cut
// off at the cap, and the handshake fails rather than holding it all.
func TestWebSocketResponseHeadersAreCapped(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	took := make(chan int, 1)
	go func() {
		defer server.Close()
		if readRequestHead(t, bufio.NewReader(server)) == nil {
			took <- 0
			return
		}
		total := 0
		head := []byte("HTTP/1.1 101 Switching Protocols\r\nX-Pad: ")
		n, err := server.Write(head)
		total += n
		chunk := bytes.Repeat([]byte("a"), 16<<10)
		for err == nil {
			n, err = server.Write(chunk)
			total += n
		}
		took <- total
	}()
	client.SetDeadline(time.Now().Add(10 * time.Second))
	_, _, err := clientWebSocket(client, "cdn.example", "/", ChromeUserAgent)
	if !errors.Is(err, errWSResponseTooLong) {
		t.Fatalf("handshake error = %v, want %v", err, errWSResponseTooLong)
	}
	client.Close()
	if n := <-took; n > wsResponseLimit {
		t.Fatalf("the client took %d bytes of the response, more than the %d cap", n, wsResponseLimit)
	}
}

// The cap is the response's alone: what the edge sends once the upgrade
// is done is the lane's, however much of it there is.
func TestWebSocketCapEndsWithTheResponse(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	payload := bytes.Repeat([]byte("tectonic"), (2*wsResponseLimit)/8)
	go func() {
		defer server.Close()
		br := bufio.NewReader(server)
		req := readRequestHead(t, br)
		if req == nil {
			return
		}
		resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
			"Sec-WebSocket-Accept: " + wsAccept(req.Header.Get("Sec-WebSocket-Key")) + "\r\n\r\n"
		if _, err := io.WriteString(server, resp); err != nil {
			t.Errorf("server: %v", err)
			return
		}
		ws := &wsConn{Conn: server, br: br}
		if _, err := ws.Write(payload); err != nil {
			t.Errorf("server: writing the payload: %v", err)
		}
	}()
	client.SetDeadline(time.Now().Add(10 * time.Second))
	ws, _, err := clientWebSocket(client, "cdn.example", "/", ChromeUserAgent)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(ws, got); err != nil {
		t.Fatalf("reading %d bytes after the upgrade: %v", len(payload), err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("the bytes after the upgrade came back changed")
	}
	if strings.Contains(string(got[:16]), "HTTP") {
		t.Fatal("the response leaked into the lane's bytes")
	}
}

// A peer that sends nothing but empty frames is dropped. Pings between data, however many in
// all, are not held against it.
func TestWebSocketGivesUpOnFramesWithNothingInThem(t *testing.T) {
	empty := []byte{0x80 | opBinary, 0}
	ping := []byte{0x80 | opPong, 0}
	data := []byte{0x80 | opBinary, 1, 'x'}
	read := func(stream []byte) (int, error) {
		c := &wsConn{br: bufio.NewReader(bytes.NewReader(stream)), client: true}
		b, err := io.ReadAll(c)
		return len(b), err
	}
	var steady []byte
	for range 3 {
		steady = append(steady, bytes.Repeat(ping, wsIdleFrames-1)...)
		steady = append(steady, data...)
	}
	if n, err := read(steady); n != 3 || err != nil {
		t.Fatalf("pings between data: read %d bytes, %v", n, err)
	}
	for _, frame := range [][]byte{empty, ping} {
		if _, err := read(bytes.Repeat(frame, 4*wsIdleFrames)); !errors.Is(err, errWSIdleFrames) {
			t.Fatalf("frames %x alone: %v, want %v", frame, err, errWSIdleFrames)
		}
	}
}
