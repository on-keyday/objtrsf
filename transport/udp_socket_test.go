package transport

import (
	"context"
	"crypto/ecdh"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/on-keyday/objtrsf/objproto"
)

func openLoopback(t *testing.T, mode objproto.EndpointMode) (*UDPSocket, netip.AddrPort) {
	t.Helper()
	lo := netip.MustParseAddr("127.0.0.1")
	u, err := OpenUDPSocket(slog.New(slog.DiscardHandler), netip.AddrPortFrom(lo, 0), mode)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	return u, netip.AddrPortFrom(lo, u.LocalPort())
}

// The whole order of a direct dial on real sockets: a check, then the key
// exchange on the same sockets, let in by the check.
func TestUDPSocketDialAfterPathCheck(t *testing.T) {
	client, clientAddr := openLoopback(t, objproto.EndpointModeClient)
	runner, runnerAddr := openLoopback(t, objproto.EndpointModeMutual)
	runner.SetNewConnectionFilter(func(cid objproto.ConnectionID) bool { return runner.PathChecked(cid.Addr) })

	dial := func(id uint16, timeout time.Duration) (objproto.Connection, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		cid := objproto.NewConnectionID("udp", runnerAddr, id)
		return objproto.DoECDHHandshake(ctx, client, cid, ecdh.X25519(), objproto.AES128GCM)
	}
	if _, err := dial(7, 500*time.Millisecond); err == nil {
		t.Fatal("connected without a check")
	}

	token := objproto.PathToken{1}
	events := make(chan objproto.PathCheckEvent, 8)
	cfg := objproto.PathCheckConfig{Until: time.Now().Add(time.Minute), Answer: true}
	runner.ExpectPathChecks(token, cfg)
	cfg.Events = events
	client.ExpectPathChecks(token, cfg)
	if err := client.SendPathCheck(runnerAddr, token); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-events:
		if !ev.Response || ev.Peer != runnerAddr || ev.Observed != clientAddr {
			t.Fatalf("event %+v, want an answer from %v that saw %v", ev, runnerAddr, clientAddr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no answer")
	}
	conn, err := dial(8, 5*time.Second)
	if err != nil {
		t.Fatalf("dial after the check: %v", err)
	}
	conn.Close()
}

func TestUDPSocketClose(t *testing.T) {
	u, addr := openLoopback(t, objproto.EndpointModeMutual)
	periodic := make(chan struct{})
	go func() {
		defer close(periodic)
		objproto.AutoGarbageCollect(u, time.Hour, time.Minute, time.Minute, time.Minute)
		objproto.AutoKeyUpdate(u, time.Hour, time.Hour)
	}()
	if c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr)); err == nil {
		c.Close()
		t.Fatal("control: the port is free while the socket is open")
	}

	done := make(chan error, 2)
	go func() { done <- u.Close(); done <- u.Close() }()
	for range 2 {
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Close: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Close did not return: a loop on the socket goes on")
		}
	}
	select {
	case <-periodic:
	case <-time.After(5 * time.Second):
		t.Fatal("the periodic loops outlive the endpoint")
	}
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		t.Fatalf("the port is still taken: %v", err)
	}
	c.Close()
}

// Nothing queued goes out after Close.
func TestUDPSocketCloseLeavesTheQueue(t *testing.T) {
	peer, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	to := peer.LocalAddr().(*net.UDPAddr).AddrPort()
	for range 20 {
		sess := objproto.NewEndpoint(slog.New(slog.DiscardHandler), objproto.EndpointModeClient)
		queue := make(chan *objproto.PacketData, 100)
		for range cap(queue) {
			queue <- &objproto.PacketData{To: objproto.NewConnectionID("udp", to, 1), Data: []byte("x")}
		}
		sess.Close() // before the loop starts, so that both are ready at each turn
		u, err := attachUDP(sess, slog.New(slog.DiscardHandler), netip.AddrPort{}, queue)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond) // the loop runs while the socket is still open
		u.Close()
	}
	peer.SetReadDeadline(time.Now().Add(200 * time.Millisecond)) //nolint:errcheck
	if n, err := peer.Read(make([]byte, 10)); err == nil {
		t.Errorf("a packet of %d bytes went out after Close", n)
	}
}
