package objproto

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/on-keyday/objtrsf/objproto/packet"
)

// Path checks find out whether a datagram gets from one endpoint to another,
// and what source address it arrives with, before any connection exists. Two
// ends behind NATs send them to each other at once: each request sent opens the
// sender's own NAT for the answer, and for the other end's requests.
//
// They are udp only: what they find out is about one udp socket and the NATs in
// front of it.

const pathCheckTransport = "udp"

// maxPathCheckRequests is how many requests one token allows to one address:
// what the wire's seq can count.
const maxPathCheckRequests = 256

// maxCheckedAddresses bounds the addresses remembered as checked for one token.
// Whoever holds the token could otherwise grow the set by forging sources. A
// request from one more address is not answered, so that an answer always means
// PathChecked.
const maxCheckedAddresses = 64

// ErrEndpointClosed is returned for a send on an endpoint that was closed.
var ErrEndpointClosed = errors.New("endpoint is closed")

// PathToken names one attempt to find a path. Only who knows it can get an
// answer from an endpoint, or have one believed, so it must be random. It is no
// secret from the hosts that were sent a check, nor from those on the way: what
// a check lets in still has to authenticate.
type PathToken = [16]byte

// PathCheckEvent is a path check that arrived with a token the endpoint expects.
type PathCheckEvent struct {
	Token PathToken
	// Peer is the address it came from.
	Peer netip.AddrPort
	// Response tells an answer to a request of ours from a request of the
	// peer's. The two fields below are set for an answer only.
	Response bool
	// Observed is our address as Peer says it saw it.
	Observed netip.AddrPort
	// RTT is the time from the request answered here to its answer.
	RTT time.Duration
}

// PathCheckConfig says what an endpoint does with the checks of one token.
type PathCheckConfig struct {
	// Until is when the token stops counting for anything.
	Until time.Time
	// Answer makes the endpoint answer requests that carry the token, and
	// remember where they came from for PathChecked. Without it the token only
	// serves requests of our own, as toward an observer.
	Answer bool
	// Events receives the checks that arrive. nil means nobody listens. One
	// that finds it full is lost, as a datagram may be; its answer is sent and
	// PathChecked counts it all the same.
	Events chan<- PathCheckEvent
}

type pathCheckState struct {
	cfg PathCheckConfig
	// asked holds, per address, when each request was sent; the index is seq.
	asked   map[netip.AddrPort][]time.Time
	checked map[netip.AddrPort]struct{}
}

// ExpectPathChecks makes the endpoint take part in the checks of token until
// cfg.Until. A second call for one token replaces cfg and keeps what is known.
func (s *endpoint) ExpectPathChecks(token PathToken, cfg PathCheckConfig) {
	now := time.Now()
	s.pathCheckLock.Lock()
	defer s.pathCheckLock.Unlock()
	for t, st := range s.pathChecks {
		if !now.Before(st.cfg.Until) {
			delete(s.pathChecks, t)
		}
	}
	if st, ok := s.pathChecks[token]; ok {
		st.cfg = cfg
		return
	}
	s.pathChecks[token] = &pathCheckState{
		cfg:     cfg,
		asked:   make(map[netip.AddrPort][]time.Time),
		checked: make(map[netip.AddrPort]struct{}),
	}
}

// ForgetPathChecks ends token before its time.
func (s *endpoint) ForgetPathChecks(token PathToken) {
	s.pathCheckLock.Lock()
	defer s.pathCheckLock.Unlock()
	delete(s.pathChecks, token)
}

// PathChecked reports whether a request with a live token that this endpoint
// answers came from addr.
func (s *endpoint) PathChecked(addr netip.AddrPort) bool {
	addr = unmapAddrPort(addr)
	now := time.Now()
	s.pathCheckLock.Lock()
	defer s.pathCheckLock.Unlock()
	for _, st := range s.pathChecks {
		if _, ok := st.checked[addr]; ok && st.cfg.Answer && now.Before(st.cfg.Until) {
			return true
		}
	}
	return false
}

// SendPathCheck sends one request to addr, on the endpoint's udp transport,
// which it must have. The endpoint must expect token: otherwise the answer would
// mean nothing to it. nil says that the request was queued, not that it left.
func (s *endpoint) SendPathCheck(addr netip.AddrPort, token PathToken) error {
	addr = unmapAddrPort(addr)
	if !addr.IsValid() {
		return fmt.Errorf("path check: invalid address")
	}
	if s.isClosed() {
		return ErrEndpointClosed
	}
	now := time.Now()
	s.pathCheckLock.Lock()
	st, ok := s.livePathCheckLocked(token, now)
	if !ok {
		s.pathCheckLock.Unlock()
		return fmt.Errorf("path check: the token is not expected here")
	}
	seq := len(st.asked[addr])
	if seq >= maxPathCheckRequests {
		s.pathCheckLock.Unlock()
		return fmt.Errorf("path check: %d requests were sent to %s already", seq, addr)
	}
	st.asked[addr] = append(st.asked[addr], now)
	s.pathCheckLock.Unlock()

	zeros := netip.AddrPortFrom(netip.IPv6Unspecified(), 0)
	if addr.Addr().Is4() {
		zeros = netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
	}
	return s.sendPathCheck(addr, packet.PathCheckKind_Request, uint8(seq), token, zeros)
}

func (s *endpoint) livePathCheckLocked(token PathToken, now time.Time) (*pathCheckState, bool) {
	st, ok := s.pathChecks[token]
	if !ok || !now.Before(st.cfg.Until) {
		return nil, false
	}
	return st, true
}

func (s *endpoint) sendPathCheck(to netip.AddrPort, kind packet.PathCheckKind, seq uint8, token PathToken, observed netip.AddrPort) error {
	pc := packet.PathCheck{Kind: kind, Seq: seq, Token: token, ObservedPort: observed.Port()}
	if !pc.ObservedIp.SetAddress(observed.Addr().AsSlice()) {
		return fmt.Errorf("path check: invalid address")
	}
	data, err := pc.Append(nil)
	if err != nil {
		return fmt.Errorf("failed to encode path check: %w", err)
	}
	pkt := &packet.Packet{
		Header: buildHeader(packet.PacketKind_PathCheck, 0, uint16(len(data)), 0),
		Data:   data,
	}
	pktData, err := pkt.Append(nil)
	if err != nil {
		return fmt.Errorf("failed to encode packet: %w", err)
	}
	s.sendPacket(NewConnectionID(pathCheckTransport, to, 0), packet.PacketKind_PathCheck, pktData)
	return nil
}

// receivePathCheck returns an error for what it drops; Receive logs it at debug
// and nothing goes back to the sender.
func (s *endpoint) receivePathCheck(cid ConnectionID, data []byte) error {
	if cid.Transport != pathCheckTransport || cid.ID != 0 {
		return fmt.Errorf("path check on %v", cid)
	}
	pc := &packet.PathCheck{}
	if err := pc.DecodeExact(data); err != nil {
		return fmt.Errorf("failed to decode path check: %w", err)
	}
	observed, ok := netip.AddrFromSlice(pc.ObservedIp.Address)
	// The length has to be the sender's own family's: a shorter request would
	// be answered with a longer packet.
	if !ok || observed.Is4() != cid.Addr.Addr().Is4() {
		return fmt.Errorf("path check with an address of the wrong family")
	}

	now := time.Now()
	ev := PathCheckEvent{Token: pc.Token, Peer: cid.Addr}
	s.pathCheckLock.Lock()
	st, ok := s.livePathCheckLocked(pc.Token, now)
	if !ok {
		s.pathCheckLock.Unlock()
		return fmt.Errorf("path check with an unknown token")
	}
	switch pc.Kind {
	case packet.PathCheckKind_Request:
		if !st.cfg.Answer {
			s.pathCheckLock.Unlock()
			return fmt.Errorf("path check request with a token that is not answered here")
		}
		if _, known := st.checked[cid.Addr]; !known && len(st.checked) >= maxCheckedAddresses {
			s.pathCheckLock.Unlock()
			return fmt.Errorf("path check from too many addresses with one token")
		}
		st.checked[cid.Addr] = struct{}{}
	case packet.PathCheckKind_Response:
		asked := st.asked[cid.Addr]
		if int(pc.Seq) >= len(asked) {
			s.pathCheckLock.Unlock()
			return fmt.Errorf("path check answer to a request that was not sent")
		}
		ev.Response = true
		ev.Observed = netip.AddrPortFrom(observed, pc.ObservedPort)
		ev.RTT = now.Sub(asked[pc.Seq])
	default:
		s.pathCheckLock.Unlock()
		return fmt.Errorf("unknown path check kind: %v", pc.Kind)
	}
	events := st.cfg.Events
	s.pathCheckLock.Unlock()

	if events != nil {
		select {
		case events <- ev:
		default:
			s.logger.Debug("path check event dropped, nobody took it", "peer", cid.Addr.String())
		}
	}
	if ev.Response {
		return nil
	}
	return s.sendPathCheck(cid.Addr, packet.PathCheckKind_Response, pc.Seq, pc.Token, cid.Addr)
}

// SetNewConnectionFilter makes the endpoint ask accept about every key exchange
// that would open a new connection, before any asymmetric work, and drop in
// silence those it refuses. A hello repeated for a connection that exists is
// answered without asking. nil accepts all, which is how an endpoint starts.
//
// accept runs on the goroutine that reads the socket and must not block.
func (s *endpoint) SetNewConnectionFilter(accept func(cid ConnectionID) bool) {
	if accept == nil {
		s.connFilter.Store(nil)
		return
	}
	s.connFilter.Store(&accept)
}

func (s *endpoint) acceptsNewConnection(cid ConnectionID) bool {
	f := s.connFilter.Load()
	return f == nil || (*f)(cid)
}

// Done is closed when the endpoint is.
func (s *endpoint) Done() <-chan struct{} { return s.closed }

func (s *endpoint) isClosed() bool {
	select {
	case <-s.closed:
		return true
	default:
		return false
	}
}

// Close ends every connection and pending handshake; none begins after it.
// Packets still queued are not sent: a caller with a last message to deliver
// waits before it calls this. It is safe to call more than once.
//
// Whoever adds to or moves between the tables checks isClosed once, under the
// write lock and before the first change. What passed that check is in a table
// again before the lock is free, and so before Close goes through them.
func (s *endpoint) Close() error {
	// closed goes first, without the lock: a sender holds the lock while it
	// waits for room in the queue, and this is what lets it go.
	s.closeOnce.Do(func() { close(s.closed) })
	s.endpointLock.Lock()
	defer s.endpointLock.Unlock()
	for cid, hs := range s.sentHandshake {
		s.deleteHandshake(cid)
		hs.closeUnlocked()
	}
	for cid, conn := range s.activeConnections {
		s.deleteActiveConnection(cid)
		conn.closeUnlocked()
	}
	return nil
}
