package transport

import (
	"context"
	"crypto/ecdh"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/on-keyday/objtrsf/objproto"
)

// freeLoopbackUDPPort returns a port free on 127.0.0.1 at the time of asking.
func freeLoopbackUDPPort(t *testing.T) uint16 {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("pick a port: %v", err)
	}
	defer c.Close()
	return uint16(c.LocalAddr().(*net.UDPAddr).Port)
}

// claims127002 reports whether 127.0.0.2:port is already taken, which tells
// a socket bound to every interface (it is) from one bound to 127.0.0.1 only
// (it is not). Linux routes all of 127.0.0.0/8 to lo, so 127.0.0.2 is bindable.
func claims127002(t *testing.T, port uint16) bool {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: int(port)})
	if err == nil {
		c.Close()
		return false
	}
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("bind 127.0.0.2:%d: %v", port, err)
	}
	return true
}

// TestUDPEndpointBindsTheGivenAddress: a specific address restricts the
// socket to it, and the receive path works on that (IPv4-only) socket; a
// zero or unspecified address still takes every interface.
func TestUDPEndpointBindsTheGivenAddress(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("relies on 127.0.0.2 being a local address, which is Linux's lo")
	}
	log := slog.New(slog.DiscardHandler)

	port := freeLoopbackUDPPort(t)
	bind := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
	server, err := UDPEndpoint(log, bind, objproto.EndpointModeMutual)
	if err != nil {
		t.Fatalf("UDPEndpoint(%v): %v", bind, err)
	}
	if claims127002(t, port) {
		t.Errorf("bound to %v, yet 127.0.0.2:%d is taken: the socket took every interface", bind, port)
	}

	client, err := UDPEndpoint(log, netip.AddrPort{}, objproto.EndpointModeClient)
	if err != nil {
		t.Fatalf("client UDPEndpoint: %v", err)
	}
	cid, err := objproto.NewRandomConnectionID("udp", bind)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dialed := make(chan error, 1)
	go func() {
		c, err := objproto.DoECDHHandshake(ctx, client, cid, ecdh.P521(), objproto.AES128GCM)
		if err == nil {
			defer c.Close()
		}
		dialed <- err
	}()
	accepted, err := server.WaitNewActiveConnection(10 * time.Second)
	if err != nil {
		t.Fatalf("accept on %v: %v", bind, err)
	}
	defer accepted.Close()
	if err := <-dialed; err != nil {
		t.Fatalf("dial %v: %v", bind, err)
	}

	for _, wild := range []netip.AddrPort{
		netip.AddrPortFrom(netip.Addr{}, freeLoopbackUDPPort(t)),
		netip.AddrPortFrom(netip.IPv4Unspecified(), freeLoopbackUDPPort(t)),
		netip.AddrPortFrom(netip.IPv6Unspecified(), freeLoopbackUDPPort(t)),
	} {
		if _, err := UDPEndpoint(log, wild, objproto.EndpointModeMutual); err != nil {
			t.Fatalf("UDPEndpoint(%v): %v", wild, err)
		}
		if !claims127002(t, wild.Port()) {
			t.Errorf("bound to %v, yet 127.0.0.2:%d is free: the socket did not take every interface", wild, wild.Port())
		}
	}
}
