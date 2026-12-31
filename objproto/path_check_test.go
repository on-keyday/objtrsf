package objproto

import (
	"crypto/ecdh"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/on-keyday/objtrsf/objproto/packet"
)

var (
	addrA = netip.MustParseAddrPort("192.0.2.1:1000")
	addrB = netip.MustParseAddrPort("198.51.100.2:2000")
	// addrM is where A's packets seem to come from once a NAT rewrote them.
	addrM = netip.MustParseAddrPort("203.0.113.3:3000")
	tok   = PathToken{1, 2, 3}
)

// sentBy takes the one packet e has queued, and fails when there is none.
func sentBy(t *testing.T, e *endpoint) *PacketData {
	t.Helper()
	select {
	case p := <-e.pktQueue:
		return p
	default:
		t.Fatal("nothing was sent")
		return nil
	}
}

func sentNothing(t *testing.T, e *endpoint, why string) {
	t.Helper()
	select {
	case p := <-e.pktQueue:
		t.Fatalf("%s: a packet went to %v", why, p.To)
	default:
	}
}

func inOneMinute() time.Time { return time.Now().Add(time.Minute) }

func requestFrom(t *testing.T, e *endpoint, to netip.AddrPort, token PathToken) []byte {
	t.Helper()
	if err := e.SendPathCheck(to, token); err != nil {
		t.Fatalf("SendPathCheck: %v", err)
	}
	p := sentBy(t, e)
	if p.To != NewConnectionID("udp", to, 0) || p.Kind != packet.PacketKind_PathCheck {
		t.Fatalf("the request went to %v as %v", p.To, p.Kind)
	}
	return p.Data
}

func TestPathCheckAnswerNamesTheAddressTheRequestCameFrom(t *testing.T) {
	for _, tc := range []struct{ name, asker, seen, answerer string }{
		{"ipv4", "192.0.2.1:1000", "203.0.113.3:3000", "198.51.100.2:2000"},
		{"ipv6", "[2001:db8::1]:1000", "[2001:db8::3]:3000", "[2001:db8::2]:2000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen, dst := netip.MustParseAddrPort(tc.seen), netip.MustParseAddrPort(tc.answerer)
			a, b := testEndpoint(t), testEndpoint(t)
			atA, atB := make(chan PathCheckEvent, 4), make(chan PathCheckEvent, 4)
			a.ExpectPathChecks(tok, PathCheckConfig{Until: inOneMinute(), Events: atA})
			b.ExpectPathChecks(tok, PathCheckConfig{Until: inOneMinute(), Answer: true, Events: atB})

			req := requestFrom(t, a, dst, tok)
			if b.PathChecked(seen) {
				t.Fatal("checked before anything arrived")
			}
			if err := b.Receive("udp", seen, req); err != nil {
				t.Fatalf("request: %v", err)
			}
			ans := sentBy(t, b)
			if ans.To.Addr != seen {
				t.Fatalf("answered to %v, the request came from %v", ans.To, seen)
			}
			if len(ans.Data) != len(req) {
				t.Errorf("the answer has %d bytes, the request %d", len(ans.Data), len(req))
			}
			if ev := <-atB; ev.Response || ev.Peer != seen || ev.Token != tok {
				t.Errorf("event at the answerer: %+v", ev)
			}
			if !b.PathChecked(seen) || b.PathChecked(netip.MustParseAddrPort(tc.asker)) {
				t.Error("PathChecked must hold for the address seen and no other")
			}

			time.Sleep(5 * time.Millisecond)
			if err := a.Receive("udp", dst, ans.Data); err != nil {
				t.Fatalf("answer: %v", err)
			}
			ev := <-atA
			if !ev.Response || ev.Peer != dst || ev.Observed != seen {
				t.Errorf("event at the asker: %+v", ev)
			}
			if ev.RTT < 5*time.Millisecond || ev.RTT > time.Second {
				t.Errorf("rtt %v", ev.RTT)
			}
			sentNothing(t, a, "an answer was answered")
		})
	}
}

// The rtt is that of the request answered, not of the first or the last sent.
func TestPathCheckRTTBelongsToTheRequestAnswered(t *testing.T) {
	a, b := testEndpoint(t), testEndpoint(t)
	events := make(chan PathCheckEvent, 1)
	a.ExpectPathChecks(tok, PathCheckConfig{Until: inOneMinute(), Events: events})
	b.ExpectPathChecks(tok, PathCheckConfig{Until: inOneMinute(), Answer: true})
	requestFrom(t, a, addrB, tok) // lost
	time.Sleep(100 * time.Millisecond)
	secondSent := time.Now()
	second := requestFrom(t, a, addrB, tok)
	time.Sleep(20 * time.Millisecond)
	requestFrom(t, a, addrB, tok)
	if err := b.Receive("udp", addrA, second); err != nil {
		t.Fatal(err)
	}
	if err := a.Receive("udp", addrB, sentBy(t, b).Data); err != nil {
		t.Fatal(err)
	}
	if ev := <-events; ev.RTT < 20*time.Millisecond || ev.RTT > time.Since(secondSent) {
		t.Errorf("rtt %v, want that of the second request (20ms to %v)", ev.RTT, time.Since(secondSent))
	}
}

func TestPathCheckRequestDroppedInSilence(t *testing.T) {
	a := testEndpoint(t)
	a.ExpectPathChecks(tok, PathCheckConfig{Until: inOneMinute()})
	req := requestFrom(t, a, addrB, tok)
	answering := PathCheckConfig{Until: inOneMinute(), Answer: true}

	for _, tc := range []struct {
		name      string
		transport string
		setup     func(b *endpoint)
		answered  bool
	}{
		{"expected token (control)", "udp", func(b *endpoint) { b.ExpectPathChecks(tok, answering) }, true},
		{"no token expected", "udp", func(b *endpoint) {}, false},
		{"another token expected", "udp", func(b *endpoint) { b.ExpectPathChecks(PathToken{9}, answering) }, false},
		{"a token only asked with", "udp", func(b *endpoint) {
			b.ExpectPathChecks(tok, PathCheckConfig{Until: inOneMinute()})
		}, false},
		{"after its time", "udp", func(b *endpoint) {
			b.ExpectPathChecks(tok, PathCheckConfig{Until: time.Now().Add(-time.Second), Answer: true})
		}, false},
		{"forgotten", "udp", func(b *endpoint) {
			b.ExpectPathChecks(tok, answering)
			b.ForgetPathChecks(tok)
		}, false},
		{"not over udp", "ws", func(b *endpoint) { b.ExpectPathChecks(tok, answering) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := testEndpoint(t)
			tc.setup(b)
			err := b.Receive(tc.transport, addrA, req)
			if tc.answered {
				if err != nil {
					t.Fatal(err)
				}
				sentBy(t, b)
				if !b.PathChecked(addrA) {
					t.Error("answered, but not checked")
				}
				return
			}
			if err == nil {
				t.Error("not refused")
			}
			sentNothing(t, b, tc.name)
			if b.PathChecked(addrA) {
				t.Error("refused, but counted as checked")
			}
		})
	}
}

func TestPathCheckedEndsWithTheToken(t *testing.T) {
	a, b := testEndpoint(t), testEndpoint(t)
	a.ExpectPathChecks(tok, PathCheckConfig{Until: inOneMinute()})
	b.ExpectPathChecks(tok, PathCheckConfig{Until: inOneMinute(), Answer: true})
	if err := b.Receive("udp", addrA, requestFrom(t, a, addrB, tok)); err != nil {
		t.Fatal(err)
	}
	if !b.PathChecked(addrA) {
		t.Fatal("not checked while the token lives")
	}
	// A second call replaces the config and keeps the address: only the time
	// makes the difference here.
	b.ExpectPathChecks(tok, PathCheckConfig{Until: time.Now(), Answer: true})
	if b.PathChecked(addrA) {
		t.Error("still checked after the token's time")
	}
	b.ExpectPathChecks(PathToken{7}, PathCheckConfig{Until: inOneMinute()})
	if _, kept := b.pathChecks[tok]; kept {
		t.Error("an expired token was kept")
	}
}

func TestPathCheckAnswerBelievedOnlyWhenAsked(t *testing.T) {
	a, b := testEndpoint(t), testEndpoint(t)
	events := make(chan PathCheckEvent, 4)
	a.ExpectPathChecks(tok, PathCheckConfig{Until: inOneMinute(), Answer: true, Events: events})
	b.ExpectPathChecks(tok, PathCheckConfig{Until: inOneMinute(), Answer: true})
	if err := b.Receive("udp", addrA, requestFrom(t, a, addrB, tok)); err != nil {
		t.Fatal(err)
	}
	ans := sentBy(t, b).Data
	if err := a.Receive("udp", addrM, ans); err == nil || len(events) != 0 {
		t.Errorf("an answer from an address that was not asked was taken (err=%v)", err)
	}
	if a.PathChecked(addrM) {
		t.Error("an answer made its sender checked")
	}
	if err := a.Receive("udp", addrB, ans); err != nil || len(events) != 1 {
		t.Errorf("control: the answer from the address asked: err=%v events=%d", err, len(events))
	}
}

// A request shorter than its answer would make the endpoint an amplifier.
func TestPathCheckRequestOfTheWrongFamilyIsDropped(t *testing.T) {
	a, b := testEndpoint(t), testEndpoint(t)
	a.ExpectPathChecks(tok, PathCheckConfig{Until: inOneMinute()})
	b.ExpectPathChecks(tok, PathCheckConfig{Until: inOneMinute(), Answer: true})
	v4 := requestFrom(t, a, addrB, tok)
	if err := b.Receive("udp", netip.MustParseAddrPort("[2001:db8::1]:1000"), v4); err == nil {
		t.Error("a request with an ipv4-sized field was taken over ipv6")
	}
	sentNothing(t, b, "wrong family")
	if err := b.Receive("udp", addrA, v4); err != nil {
		t.Errorf("control: over ipv4: %v", err)
	}
	sentBy(t, b)
}

func TestPathCheckIsNotForwarded(t *testing.T) {
	a, relay := testEndpoint(t), testEndpoint(t)
	a.ExpectPathChecks(tok, PathCheckConfig{Until: inOneMinute()})
	relay.ExpectPathChecks(tok, PathCheckConfig{Until: inOneMinute(), Answer: true})
	if err := relay.SetProxy(NewConnectionID("udp", addrA, 0), NewConnectionID("udp", addrM, 0)); err != nil {
		t.Fatal(err)
	}
	if err := relay.Receive("udp", addrA, requestFrom(t, a, addrB, tok)); err != nil {
		t.Fatal(err)
	}
	if p := sentBy(t, relay); p.To.Addr != addrA {
		t.Errorf("a check from a forwarded address went on to %v", p.To)
	}
}

func TestSendPathCheckLimits(t *testing.T) {
	a := testEndpoint(t)
	if err := a.SendPathCheck(addrB, tok); err == nil {
		t.Error("sent with a token the endpoint does not expect")
	}
	a.ExpectPathChecks(tok, PathCheckConfig{Until: inOneMinute()})
	if err := a.SendPathCheck(netip.AddrPort{}, tok); err == nil {
		t.Error("sent to no address")
	}
	sentNothing(t, a, "refused requests")
	for range maxPathCheckRequests {
		requestFrom(t, a, addrB, tok)
	}
	if err := a.SendPathCheck(addrB, tok); err == nil {
		t.Error("sent more requests than seq can count")
	}
	requestFrom(t, a, addrA, tok) // control: another address has its own count
}

func TestPathCheckRemembersABoundedNumberOfAddresses(t *testing.T) {
	a, b := testEndpoint(t), testEndpoint(t)
	a.ExpectPathChecks(tok, PathCheckConfig{Until: inOneMinute()})
	b.ExpectPathChecks(tok, PathCheckConfig{Until: inOneMinute(), Answer: true})
	req := requestFrom(t, a, addrB, tok)
	at := func(i int) netip.AddrPort { return netip.AddrPortFrom(addrA.Addr(), uint16(1000+i)) }
	for i := range maxCheckedAddresses {
		if err := b.Receive("udp", at(i), req); err != nil {
			t.Fatal(err)
		}
		sentBy(t, b)
	}
	if err := b.Receive("udp", at(maxCheckedAddresses), req); err == nil {
		t.Error("one address too many was taken")
	}
	sentNothing(t, b, "one address too many: an answer would say PathChecked")
	if err := b.Receive("udp", at(0), req); err != nil {
		t.Errorf("control: an address that is known: %v", err)
	}
	if n := len(b.pathChecks[tok].checked); n != maxCheckedAddresses {
		t.Errorf("%d addresses remembered, want %d", n, maxCheckedAddresses)
	}
}

// A path check that cannot be sent says something about the address and nothing
// about a connection or a forwarding entry that shares its id.
func TestUnsendablePathCheckClosesNothing(t *testing.T) {
	for _, tc := range []struct {
		kind packet.PacketKind
		kept bool
	}{{packet.PacketKind_PathCheck, true}, {packet.PacketKind_Application, false}} {
		e := testEndpoint(t)
		cid := NewConnectionID("udp", addrA, 0)
		if err := e.SetProxy(cid, NewConnectionID("udp", addrM, 0)); err != nil {
			t.Fatal(err)
		}
		e.CannotSend(&PacketData{To: cid, Kind: tc.kind})
		if kept := len(e.ListProxies()) != 0; kept != tc.kept {
			t.Errorf("%v: forwarding entry kept=%v, want %v", tc.kind, kept, tc.kept)
		}
	}
}

// helloPacket is a key exchange for cid. Receive may write into what it is
// given, so a test that needs one twice copies it.
func helloPacket(t *testing.T, cid ConnectionID) []byte {
	t.Helper()
	client := NewEndpoint(testEndpoint(t).logger, EndpointModeClient).(*endpoint)
	priv, hs, err := NewECDHHandshake(ecdh.X25519(), packet.CommonKeyKind_Aes128Gcm)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.SendHandshake(cid, priv, hs); err != nil {
		t.Fatal(err)
	}
	return sentBy(t, client).Data
}

func TestNewConnectionFilter(t *testing.T) {
	e := testEndpoint(t)
	e.SetNewConnectionFilter(func(cid ConnectionID) bool { return e.PathChecked(cid.Addr) })
	cid := NewConnectionID("udp", addrA, 5)
	hello := helloPacket(t, cid)

	if err := e.Receive("udp", addrA, append([]byte(nil), hello...)); err == nil {
		t.Error("a key exchange without a check was taken")
	}
	sentNothing(t, e, "a refused key exchange")
	if _, ok := e.GetConnection(cid); ok {
		t.Fatal("a refused key exchange opened a connection")
	}

	asker := testEndpoint(t)
	asker.ExpectPathChecks(tok, PathCheckConfig{Until: inOneMinute()})
	e.ExpectPathChecks(tok, PathCheckConfig{Until: inOneMinute(), Answer: true})
	if err := e.Receive("udp", addrA, requestFrom(t, asker, addrB, tok)); err != nil {
		t.Fatal(err)
	}
	sentBy(t, e)

	if err := e.Receive("udp", addrA, append([]byte(nil), hello...)); err != nil {
		t.Fatalf("control: a key exchange after a check: %v", err)
	}
	ack := sentBy(t, e)

	// The hello again, after what let it in is gone: the ack was lost.
	e.ForgetPathChecks(tok)
	if err := e.Receive("udp", addrA, append([]byte(nil), hello...)); err != nil {
		t.Fatalf("a repeated hello of a connection that exists: %v", err)
	}
	if again := sentBy(t, e); string(again.Data) != string(ack.Data) {
		t.Error("the repeated hello got another ack")
	}

	otherHello := helloPacket(t, NewConnectionID("udp", addrM, 6))
	if err := e.Receive("udp", addrM, append([]byte(nil), otherHello...)); err == nil {
		t.Error("another address was taken")
	}
	e.SetNewConnectionFilter(nil)
	if err := e.Receive("udp", addrM, append([]byte(nil), otherHello...)); err != nil {
		t.Errorf("control: with the filter removed: %v", err)
	}
}

// A key share that cannot be parsed shows the order: the filter is asked before
// the share is looked at, and so before any key is made.
func TestNewConnectionFilterIsAskedBeforeAsymmetricWork(t *testing.T) {
	e := testEndpoint(t)
	asked := 0
	e.SetNewConnectionFilter(func(ConnectionID) bool { asked++; return false })
	hs := helloOn(t, ecdh.P521(), packet.CommonKeyKind_Aes128Gcm)
	hs.KeyShare = []byte{1, 2, 3}
	hs.Len = uint16(len(hs.KeyShare))
	if err := e.receiveHandshake(cidAt(1), hs, []byte("datagram")); err == nil || asked != 1 {
		t.Errorf("err=%v, filter asked %d times, want a refusal by the filter", err, asked)
	}
}

func TestEndpointClose(t *testing.T) {
	e := NewEndpoint(testEndpoint(t).logger, EndpointModeMutual).(*endpoint)
	cid := NewConnectionID("udp", addrA, 5)
	if err := e.Receive("udp", addrA, helloPacket(t, cid)); err != nil {
		t.Fatal(err)
	}
	sentBy(t, e)
	conn, ok := e.GetConnection(cid)
	if !ok {
		t.Fatal("no connection")
	}
	priv, hs, err := NewECDHHandshake(ecdh.X25519(), packet.CommonKeyKind_Aes128Gcm)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := e.SendHandshake(NewConnectionID("udp", addrB, 9), priv, hs)
	if err != nil {
		t.Fatal(err)
	}
	sentBy(t, e)

	// A sender waiting for room in a queue that nothing drains any more.
	for len(e.pktQueue) < cap(e.pktQueue) {
		e.pktQueue <- &PacketData{}
	}
	stuck := make(chan struct{})
	go func() {
		defer close(stuck)
		conn.SendMessage([]byte("x")) //nolint:errcheck
	}()
	select {
	case <-stuck:
		t.Fatal("control: the queue is full, and the sender did not wait")
	case <-time.After(50 * time.Millisecond):
	}

	closed := make(chan struct{})
	go func() { e.Close(); e.Close(); close(closed) }()
	for name, ch := range map[string]<-chan struct{}{
		"Close": closed, "a waiting sender": stuck, "the connection": conn.Done(), "Done": e.Done(),
	} {
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s did not end", name)
		}
	}
	if _, err := pending.WaitWithTimeout(t.Context(), 5*time.Second); !errors.Is(err, ErrChannelClosed) {
		t.Errorf("a pending handshake ended with %v", err)
	}
	if err := e.Receive("udp", addrM, helloPacket(t, NewConnectionID("udp", addrM, 6))); !errors.Is(err, ErrEndpointClosed) {
		t.Errorf("a key exchange at a closed endpoint: %v", err)
	}
	if _, err := e.SendHandshake(NewConnectionID("udp", addrB, 10), priv, hs); !errors.Is(err, ErrEndpointClosed) {
		t.Errorf("SendHandshake on a closed endpoint: %v", err)
	}
	if err := e.SendPathCheck(addrB, tok); !errors.Is(err, ErrEndpointClosed) {
		t.Errorf("SendPathCheck on a closed endpoint: %v", err)
	}
}

// What moves between the tables while Close waits for the lock must still end.
func TestEndpointCloseEndsWhatIsBetweenTables(t *testing.T) {
	newMutual := func() *endpoint {
		return NewEndpoint(testEndpoint(t).logger, EndpointModeMutual).(*endpoint)
	}
	// closeWhile runs f with Close begun and waiting for the lock.
	closeWhile := func(e *endpoint, f func()) {
		e.endpointLock.Lock()
		closed := make(chan struct{})
		go func() { e.Close(); close(closed) }()
		<-e.Done()
		e.endpointLock.Unlock()
		f()
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatal("Close did not return")
		}
	}

	t.Run("an ack that arrives", func(t *testing.T) {
		for range 50 { // either may get the lock first
			a, b := newMutual(), newMutual()
			priv, hs, err := NewECDHHandshake(ecdh.X25519(), packet.CommonKeyKind_Aes128Gcm)
			if err != nil {
				t.Fatal(err)
			}
			pending, err := a.SendHandshake(NewConnectionID("udp", addrB, 5), priv, hs)
			if err != nil {
				t.Fatal(err)
			}
			if err := b.Receive("udp", addrA, sentBy(t, a).Data); err != nil {
				t.Fatal(err)
			}
			ack := sentBy(t, b).Data
			closeWhile(a, func() { a.Receive("udp", addrB, ack) }) //nolint:errcheck
			if _, err := pending.WaitWithTimeout(t.Context(), 5*time.Second); !errors.Is(err, ErrChannelClosed) {
				t.Fatalf("the dialer was told %v", err)
			}
		}
	})

	t.Run("a connection going over to a proxied peer", func(t *testing.T) {
		for range 50 {
			e := newMutual()
			cid := NewConnectionID("udp", addrA, 5)
			if err := e.Receive("udp", addrA, helloPacket(t, cid)); err != nil {
				t.Fatal(err)
			}
			conn, _ := e.GetConnection(cid)
			priv, hs, err := NewECDHHandshake(ecdh.X25519(), packet.CommonKeyKind_Aes128Gcm)
			if err != nil {
				t.Fatal(err)
			}
			closeWhile(e, func() { conn.RehandshakeForProxy(priv, hs) }) //nolint:errcheck
			select {
			case <-conn.Done():
			case <-time.After(5 * time.Second):
				t.Fatal("the connection did not end")
			}
		}
	})

	t.Run("connections nobody accepts", func(t *testing.T) {
		e := newMutual()
		for len(e.newActiveSess) < cap(e.newActiveSess) {
			e.newActiveSess <- nil
		}
		hello := helloPacket(t, NewConnectionID("udp", addrA, 5))
		received := make(chan struct{})
		go func() { defer close(received); e.Receive("udp", addrA, hello) }() //nolint:errcheck
		select {
		case <-received:
			t.Fatal("control: the accept queue is full, and the reader did not wait")
		case <-time.After(50 * time.Millisecond):
		}
		closed := make(chan struct{})
		go func() { e.Close(); close(closed) }()
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatal("Close waits for a reader that waits for an accept")
		}
		<-received
	})
}
