//go:build js

package transport

import (
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"syscall/js"
	"testing"
	"time"

	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/objproto/packet"
)

// fakeSocket is one `new WebSocket(url)` the transport made, with the
// listeners it registered and what it sent.
type fakeSocket struct {
	url       string
	obj       js.Value
	mu        sync.Mutex
	listeners map[string][]js.Value
	sent      []string
	closed    bool
}

func (s *fakeSocket) fire(event string) {
	if event == "open" {
		s.obj.Set("readyState", 1) // as a browser sets it before "open"
	}
	s.mu.Lock()
	fns := append([]js.Value(nil), s.listeners[event]...)
	s.mu.Unlock()
	for _, f := range fns {
		f.Invoke(js.ValueOf(map[string]any{}))
	}
}

func (s *fakeSocket) state() (sent []string, closed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.sent...), s.closed
}

// installFakeWebSocket replaces the global WebSocket with a constructor whose
// sockets open only when the test fires "open", and returns the sockets made.
func installFakeWebSocket(t *testing.T) func() []*fakeSocket {
	var mu sync.Mutex
	var sockets []*fakeSocket
	orig := js.Global().Get("WebSocket")
	var funcs []js.Func
	ctor := js.FuncOf(func(this js.Value, args []js.Value) any {
		s := &fakeSocket{url: args[0].String(), obj: this, listeners: map[string][]js.Value{}}
		this.Set("readyState", 0)
		add := js.FuncOf(func(_ js.Value, a []js.Value) any {
			s.mu.Lock()
			s.listeners[a[0].String()] = append(s.listeners[a[0].String()], a[1])
			s.mu.Unlock()
			return nil
		})
		send := js.FuncOf(func(_ js.Value, a []js.Value) any {
			b := make([]byte, a[0].Length())
			js.CopyBytesToGo(b, a[0])
			s.mu.Lock()
			s.sent = append(s.sent, string(b))
			s.mu.Unlock()
			return nil
		})
		closeFn := js.FuncOf(func(js.Value, []js.Value) any {
			s.mu.Lock()
			s.closed = true
			s.mu.Unlock()
			this.Set("readyState", 3)
			return nil
		})
		funcs = append(funcs, add, send, closeFn)
		this.Set("addEventListener", add)
		this.Set("send", send)
		this.Set("close", closeFn)
		mu.Lock()
		sockets = append(sockets, s)
		mu.Unlock()
		return nil
	})
	js.Global().Set("WebSocket", ctor)
	t.Cleanup(func() {
		js.Global().Set("WebSocket", orig)
		ctor.Release()
		for _, f := range funcs {
			f.Release()
		}
	})
	return func() []*fakeSocket {
		mu.Lock()
		defer mu.Unlock()
		return append([]*fakeSocket(nil), sockets...)
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A handshake retransmitted while the first socket is still opening starts a
// second dial. The first socket to open must stay the one the address uses;
// the later one is closed unused and its packet goes out on the first, as the
// native transport does. Replacing the first made the server hold one
// connection per socket while the page's traffic went down only the last, so
// requests on the identified connection went unanswered.
func TestWasmWebSocketFirstSocketToOpenWins(t *testing.T) {
	sockets := installFakeWebSocket(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	rawSess := objproto.NewEndpoint(logger, objproto.EndpointModeClient)
	sendTo := make(chan *objproto.PacketData)
	if err := WebSocketEndpointEx(rawSess, nil, WebSocketConfig{Logger: logger, Path: "/ws", Mode: objproto.EndpointModeClient}, sendTo); err != nil {
		t.Fatal(err)
	}
	to := objproto.ConnectionID{Transport: "ws", Addr: netip.MustParseAddrPort("127.0.0.1:9")}

	sendTo <- &objproto.PacketData{To: to, Kind: packet.PacketKind_Handshake, Data: []byte("hs-1")}
	sendTo <- &objproto.PacketData{To: to, Kind: packet.PacketKind_Handshake, Data: []byte("hs-2")}
	waitFor(t, "two dials", func() bool { return len(sockets()) == 2 })
	first, second := sockets()[0], sockets()[1]

	first.fire("open")
	waitFor(t, "the first socket's handshake", func() bool { s, _ := first.state(); return len(s) == 1 })
	second.fire("open")
	waitFor(t, "the second dial to settle", func() bool {
		s1, _ := first.state()
		s2, c2 := second.state()
		return len(s1) == 2 || len(s2) > 0 || c2
	})

	sendTo <- &objproto.PacketData{To: to, Kind: packet.PacketKind_Application, Data: []byte("app")}
	waitFor(t, "the application packet", func() bool {
		s1, _ := first.state()
		s2, _ := second.state()
		return len(s1)+len(s2) == 3
	})

	s1, c1 := first.state()
	s2, c2 := second.state()
	if c1 || !c2 {
		t.Errorf("closed: first=%v second=%v, want the second closed and the first kept", c1, c2)
	}
	if want := []string{"hs-1", "hs-2", "app"}; len(s1) != 3 || s1[0] != want[0] || s1[1] != want[1] || s1[2] != want[2] {
		t.Errorf("first socket sent %q, want %q", s1, want)
	}
	if len(s2) != 0 {
		t.Errorf("second socket sent %q, want nothing", s2)
	}
}

// A named address is dialed at the URL registered for it, host name and all;
// one with no entry is not dialed (its key would be read as an IP address).
func TestWasmWebSocketDialsNamedTarget(t *testing.T) {
	sockets := installFakeWebSocket(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	rawSess := objproto.NewEndpoint(logger, objproto.EndpointModeClient)
	sendTo := make(chan *objproto.PacketData)
	targets := NewWebSocketTargets()
	if err := WebSocketEndpointEx(rawSess, nil, WebSocketConfig{Logger: logger, Path: "/ws", Mode: objproto.EndpointModeClient, Targets: targets}, sendTo); err != nil {
		t.Fatal(err)
	}
	dial := func(transport string, addr netip.AddrPort) {
		sendTo <- &objproto.PacketData{To: objproto.ConnectionID{Transport: transport, Addr: addr}, Kind: packet.PacketKind_Handshake, Data: []byte("hs")}
	}
	target, err := ParseWebSocketTarget("wss://harness.example/ws")
	if err != nil {
		t.Fatal(err)
	}
	addr := targets.Register(target)

	dial("ws", addr) // registered, but as wss
	dial("wss", objproto.NamedAddrPort([8]byte{1}))
	dial("wss", addr)
	waitFor(t, "the dial", func() bool { return len(sockets()) > 0 })
	time.Sleep(50 * time.Millisecond) // room for a dial that should not happen
	got := sockets()
	if len(got) != 1 || got[0].url != "wss://harness.example/ws" {
		urls := []string{}
		for _, s := range got {
			urls = append(urls, s.url)
		}
		t.Fatalf("dialed %q, want only wss://harness.example/ws", urls)
	}
	got[0].fire("open")
	waitFor(t, "the handshake", func() bool { s, _ := got[0].state(); return len(s) == 1 })

	// The page drops a dead socket by the same address (CloseUnderlayAt).
	if !CloseUnderlayAt(rawSess, addr, logger) {
		t.Error("CloseUnderlayAt found no socket at the named address")
	}
	if _, closed := got[0].state(); !closed {
		t.Error("the socket was not closed")
	}
}
