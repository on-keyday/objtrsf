//go:build js

package transport

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"sync"
	"syscall/js"

	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/objproto/packet"
)

// WebSocketEndpoint constructs a WebSocket-backed objproto Endpoint in the
// mode specified by cfg.Mode. The wasm build supports Client mode only;
// Server / Mutual return an error because the browser environment cannot
// listen for incoming WS connections.
func WebSocketEndpoint(mux *http.ServeMux, cfg WebSocketConfig) (objproto.Endpoint, error) {
	rawSess := objproto.NewEndpoint(cfg.Logger, cfg.Mode)
	if err := WebSocketEndpointEx(rawSess, mux, cfg, nil); err != nil {
		return nil, err
	}
	return rawSess, nil
}

// WebSocketEndpointEx is the lower-level variant for callers that already
// own a RawEndpoint. wasm build supports Client mode only.
//
// sendTo mirrors the native variant: nil ⇒ rawSess.GetSenderChannel(),
// non-nil ⇒ dedicated channel (not used in WASM since dualstack with UDP
// is unreachable from the browser, but accepted for signature symmetry).
func WebSocketEndpointEx(rawSess objproto.RawEndpoint, mux *http.ServeMux, cfg WebSocketConfig, sendTo <-chan *objproto.PacketData) error {
	if cfg.Mode != objproto.EndpointModeClient {
		return fmt.Errorf("websocket_wasm: only Client mode is supported (got %v)", cfg.Mode)
	}
	if mux != nil {
		return errors.New("websocket_wasm: mux must be nil in wasm Client mode")
	}

	var connsMu sync.Mutex
	conns := make(map[netip.AddrPort]*wasmWSConn)
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	// sender goroutine: drain sendTo (the dedicated channel or, when
	// caller passed nil, rawSess.GetSenderChannel()) and route packets to
	// the right connection. Handshake packets to unknown peers trigger a
	// fresh dial (only Client/Mutual reach this branch per upstream
	// SendHandshake invariant).
	if sendTo == nil {
		sendTo = rawSess.GetSenderChannel()
	}
	go func() {
		for pkt := range sendTo {
			connsMu.Lock()
			conn, ok := conns[pkt.To.Addr]
			connsMu.Unlock()

			if !ok {
				if pkt.Kind != packet.PacketKind_Handshake {
					logger.Error("no websocket connection for address",
						slog.String("address", pkt.To.String()))
					rawSess.CannotSend(pkt)
					continue
				}
				go dialAndSend(rawSess, &connsMu, conns, pkt, cfg, logger)
				continue
			}
			if err := conn.send(pkt.Data); err != nil {
				logger.Error("ws send failed",
					slog.String("to", pkt.To.String()),
					slog.String("err", err.Error()))
				rawSess.CannotSend(pkt)
				connsMu.Lock()
				if conns[pkt.To.Addr] == conn {
					delete(conns, pkt.To.Addr)
				}
				connsMu.Unlock()
				conn.close()
			}
		}
	}()

	// The browser does not report a half-open socket: after sleep it stays
	// OPEN, and close() on it may not fire "close" for minutes. So the entry
	// goes and the socket is closed here, synchronously, and the next
	// handshake dials anew.
	registerUnderlayCloser(rawSess, func(want netip.AddrPort) bool {
		connsMu.Lock()
		var taken []*wasmWSConn
		for a, c := range conns {
			if unmapped(a) == want {
				taken = append(taken, c)
				delete(conns, a)
			}
		}
		connsMu.Unlock()
		for _, c := range taken {
			c.close()
		}
		return len(taken) > 0
	})

	return nil
}

// wasmWSConn wraps a JS WebSocket value with the same Send / Receive shape
// used internally by the sender / receiver goroutines.
type wasmWSConn struct {
	ws         js.Value
	remoteAddr netip.AddrPort

	incoming chan []byte
	closed   chan struct{}

	cleanupMu sync.Mutex
	cleanedUp bool
	releases  []js.Func
}

func dialAndSend(
	rawSess objproto.RawEndpoint,
	connsMu *sync.Mutex,
	conns map[netip.AddrPort]*wasmWSConn,
	pkt *objproto.PacketData,
	cfg WebSocketConfig,
	logger *slog.Logger,
) {
	// The scheme is the destination's; the browser performs the TLS, so
	// cfg.TLS is not consulted here.
	scheme := "ws"
	if pkt.To.Transport == "wss" {
		scheme = "wss"
	}
	url := fmt.Sprintf("%s://%s%s", scheme, pkt.To.Addr.String(), cfg.Path)
	if key, named := objproto.NamedFromAddrPort(pkt.To.Addr); named {
		// As in the native loop: a named address stands for a URL the leg was
		// given. Here it is also the only way to dial a host name at all: the
		// browser resolves it, and Go cannot.
		var t WebSocketTarget
		ok := false
		if cfg.Targets != nil {
			t, ok = cfg.Targets.Lookup(key)
		}
		if !ok || t.Transport() != pkt.To.Transport {
			logger.Error("no dial target for a named address",
				slog.String("to", pkt.To.String()), slog.Bool("registered", ok))
			rawSess.CannotSend(pkt)
			return
		}
		url = t.String()
	}

	ws := js.Global().Get("WebSocket").New(url)
	ws.Set("binaryType", "arraybuffer")

	openCh := make(chan struct{})
	errCh := make(chan struct{}, 1)

	var releases []js.Func
	addListener := func(event string, fn func(this js.Value, args []js.Value) any) js.Func {
		f := js.FuncOf(fn)
		ws.Call("addEventListener", event, f)
		releases = append(releases, f)
		return f
	}

	addListener("open", func(this js.Value, args []js.Value) any {
		select {
		case <-openCh:
		default:
			close(openCh)
		}
		return nil
	})
	addListener("error", func(this js.Value, args []js.Value) any {
		select {
		case errCh <- struct{}{}:
		default:
		}
		return nil
	})

	select {
	case <-openCh:
	case <-errCh:
		logger.Error("ws dial failed", slog.String("addr", pkt.To.Addr.String()))
		for _, f := range releases {
			f.Release()
		}
		rawSess.CannotSend(pkt)
		return
	}

	conn := &wasmWSConn{
		ws:         ws,
		remoteAddr: pkt.To.Addr,
		incoming:   make(chan []byte, 16),
		closed:     make(chan struct{}),
		releases:   releases,
	}

	addListener("message", func(this js.Value, args []js.Value) any {
		evt := args[0]
		data := evt.Get("data") // ArrayBuffer (binaryType = "arraybuffer")
		u8 := js.Global().Get("Uint8Array").New(data)
		buf := make([]byte, u8.Length())
		js.CopyBytesToGo(buf, u8)
		select {
		case conn.incoming <- buf:
		case <-conn.closed:
		}
		return nil
	})
	addListener("close", func(this js.Value, args []js.Value) any {
		conn.markClosed()
		return nil
	})

	// The first socket to open wins, as in the native transport (see the
	// setIfAbsent call there for why): a later one is closed unused and its
	// packet goes out on the winner.
	connsMu.Lock()
	existing, taken := conns[pkt.To.Addr]
	if !taken {
		conns[pkt.To.Addr] = conn
	}
	connsMu.Unlock()
	if taken {
		conn.close()
		if err := existing.send(pkt.Data); err != nil {
			logger.Error("ws handshake send failed",
				slog.String("addr", pkt.To.Addr.String()),
				slog.String("err", err.Error()))
			rawSess.CannotSend(pkt)
		}
		return
	}

	if err := conn.send(pkt.Data); err != nil {
		logger.Error("ws handshake send failed",
			slog.String("addr", pkt.To.Addr.String()),
			slog.String("err", err.Error()))
		rawSess.CannotSend(pkt)
		connsMu.Lock()
		delete(conns, pkt.To.Addr)
		connsMu.Unlock()
		conn.close()
		return
	}

	go func() {
		for {
			select {
			case data := <-conn.incoming:
				rawSess.Receive(scheme, conn.remoteAddr, data)
			case <-conn.closed:
				// An entry already gone was dropped by CloseUnderlayAt, which
				// closed its connections itself; the address may carry a fresh
				// socket by now, and its connections must not be closed here.
				connsMu.Lock()
				owned := conns[conn.remoteAddr] == conn
				if owned {
					delete(conns, conn.remoteAddr)
				}
				connsMu.Unlock()
				conn.close()
				// Same reason as the native loop: dropping our own entry only
				// makes the next outbound packet fail into CannotSend, and a
				// browser whose server died has nothing to send.
				if owned {
					CloseConnectionsAt(rawSess, conn.remoteAddr, logger)
				}
				return
			}
		}
	}()
}

func (c *wasmWSConn) send(data []byte) error {
	if c.ws.Get("readyState").Int() != 1 { // 1 = OPEN
		return errors.New("websocket not open")
	}
	arr := js.Global().Get("Uint8Array").New(len(data))
	js.CopyBytesToJS(arr, data)
	c.ws.Call("send", arr)
	return nil
}

func (c *wasmWSConn) markClosed() {
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
}

func (c *wasmWSConn) close() {
	c.cleanupMu.Lock()
	if c.cleanedUp {
		c.cleanupMu.Unlock()
		return
	}
	c.cleanedUp = true
	c.cleanupMu.Unlock()

	c.markClosed()
	c.ws.Call("close")
	for _, f := range c.releases {
		f.Release()
	}
}
