// Copyright 2026 The frp Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ssh

import (
	"bufio"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	v1 "github.com/fatedier/frp/pkg/config/v1"
)

func startGateway(t *testing.T, cfg v1.SSHTunnelGateway) string {
	t.Helper()
	g, err := NewGateway(cfg, "127.0.0.1", nil)
	if err != nil {
		t.Fatal(err)
	}
	go g.Run()
	t.Cleanup(func() { _ = g.Close() })
	return g.ln.Addr().String()
}

// readBanner returns the first line the server sends, or "" when it closes the
// connection without one.
func readBanner(t *testing.T, conn net.Conn) string {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("server neither sent a banner nor closed the connection")
		}
		return ""
	}
	return line
}

func dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestGatewayRefusesConnectionsOverTheHandshakeCap(t *testing.T) {
	addr := startGateway(t, v1.SSHTunnelGateway{MaxConcurrentHandshakes: 1, HandshakeTimeout: 60})

	// Takes the only slot: the server sends its banner and waits for ours.
	first := dial(t, addr)
	if b := readBanner(t, first); !strings.HasPrefix(b, "SSH-2.0-") {
		t.Fatalf("first connection: banner %q", b)
	}

	if b := readBanner(t, dial(t, addr)); b != "" {
		t.Fatalf("connection over the cap got a banner: %q", b)
	}

	// The failed handshake hands its slot back.
	_ = first.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if b := readBanner(t, dial(t, addr)); strings.HasPrefix(b, "SSH-2.0-") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("slot was not released after the client went away")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestGatewayHandshakeTimeoutReleasesTheSlot(t *testing.T) {
	addr := startGateway(t, v1.SSHTunnelGateway{MaxConcurrentHandshakes: 1, HandshakeTimeout: 1})

	stalled := dial(t, addr)
	if b := readBanner(t, stalled); !strings.HasPrefix(b, "SSH-2.0-") {
		t.Fatalf("stalled connection: banner %q", b)
	}

	// Never answers; the deadline ends the handshake and frees the slot.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if b := readBanner(t, dial(t, addr)); strings.HasPrefix(b, "SSH-2.0-") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("stalled handshake kept its slot past the handshake timeout")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestNewHandshakeLimit(t *testing.T) {
	if l := newHandshakeLimit(-1); l != nil {
		t.Fatalf("negative cap: got a limit of %d, want none", cap(l))
	}
	if got, want := cap(newHandshakeLimit(0)), handshakesPerCPU*runtime.GOMAXPROCS(0); got != want {
		t.Fatalf("default cap: got %d, want %d", got, want)
	}
	if got := cap(newHandshakeLimit(7)); got != 7 {
		t.Fatalf("explicit cap: got %d, want 7", got)
	}
}
