package objproto

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/on-keyday/objtrsf/objproto/packet"
)

type ConnectionID struct {
	Transport string
	Addr      netip.AddrPort
	ID        uint16
}

func (v *ConnectionID) UnmarshalText(text []byte) error {
	c, err := ParseConnectionID(string(text), 0)
	if err != nil {
		return err
	}
	*v = c
	return nil
}

func (v *ConnectionID) MarshalText() ([]byte, error) {
	if v == nil {
		return []byte{'*'}, nil
	}
	return []byte(v.String()), nil
}

func randomUint16() (uint16, error) {
	var b [2]byte
	_, err := rand.Read(b[:])
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b[:]), nil
}

func NewConnectionID(transport string, addr netip.AddrPort, id uint16) ConnectionID {
	return ConnectionID{
		Transport: transport,
		Addr:      addr,
		ID:        id,
	}
}

func NewRandomConnectionID(transport string, addr netip.AddrPort) (ConnectionID, error) {
	id, err := randomUint16()
	if err != nil {
		return ConnectionID{}, err
	}
	return ConnectionID{
		Transport: transport,
		Addr:      addr,
		ID:        uint16(id),
	}, nil
}

func (c ConnectionID) String() string {
	if c.Transport == TransportVsock {
		if cid, port, ok := VsockFromAddrPort(c.Addr); ok {
			return fmt.Sprintf("%s:%d:%d-%d", c.Transport, cid, port, c.ID)
		}
	}
	if isNamedTransport(c.Transport) {
		if key, ok := NamedFromAddrPort(c.Addr); ok {
			return fmt.Sprintf("%s:@%x-%d", c.Transport, key[:], c.ID)
		}
	}
	return fmt.Sprintf("%s:%s-%d", c.Transport, c.Addr.String(), c.ID)
}

type ParseOption int

func (o ParseOption) Has(flag ParseOption) bool {
	return o&flag != 0
}

const (
	ParseOption_AllowRandomID ParseOption = 1 << iota
	ParseOption_ResolveAddr
)

func ParseConnectionID(s string, opt ParseOption) (ConnectionID, error) {
	// The transport ends at the first ':' and the id begins after the LAST '-':
	// an id is decimal or '*', so it holds no '-', while a host name may
	// (ec2-1-2-3-4.compute.amazonaws.com). IP literals and vsock cid:port hold
	// none, so for them first and last are the same '-'.
	transport, rest, found := strings.Cut(s, ":")
	if !found {
		return ConnectionID{}, fmt.Errorf("invalid connection ID format")
	}
	sep := strings.LastIndexByte(rest, '-')
	if sep < 0 {
		return ConnectionID{}, fmt.Errorf("invalid connection ID format")
	}
	addrStr, idStr := rest[:sep], rest[sep+1:]
	var addr netip.AddrPort
	var err error
	if transport == TransportVsock {
		addr, err = parseVsockAddr(addrStr)
		if err != nil {
			return ConnectionID{}, err
		}
	} else if strings.HasPrefix(addrStr, "@") {
		addr, err = parseNamedAddr(transport, addrStr)
		if err != nil {
			return ConnectionID{}, err
		}
	} else if addr, err = netip.ParseAddrPort(addrStr); err != nil {
		if !opt.Has(ParseOption_ResolveAddr) {
			return ConnectionID{}, err
		}
		addrPort := strings.SplitN(addrStr, ":", 2)
		if len(addrPort) != 2 {
			return ConnectionID{}, fmt.Errorf("invalid address format: %s", addrStr)
		}
		var port uint16
		portV, err := strconv.ParseUint(addrPort[1], 10, 16)
		if err != nil {
			return ConnectionID{}, fmt.Errorf("invalid port number: %s", addrPort[1])
		}
		port = uint16(portV)
		ipAddrs, err := net.LookupIP(addrPort[0])
		if err != nil || len(ipAddrs) == 0 {
			return ConnectionID{}, err
		}
		addrR, ok := netip.AddrFromSlice(ipAddrs[0])
		if !ok {
			return ConnectionID{}, fmt.Errorf("invalid IP address: %s", ipAddrs[0])
		}
		addr = netip.AddrPortFrom(addrR, port)
	}
	var idN uint16
	if idStr == "*" && opt.Has(ParseOption_AllowRandomID) {
		idN, err = randomUint16()
		if err != nil {
			return ConnectionID{}, err
		}
	} else {
		id, err := strconv.ParseUint(idStr, 10, 16)
		if err != nil {
			return ConnectionID{}, err
		}
		idN = uint16(id)
	}
	return ConnectionID{
		Transport: transport,
		Addr:      addr,
		ID:        idN,
	}, nil
}

// for test convenience
func MustParseConnectionID(s string) ConnectionID {
	cid, err := ParseConnectionID(s, 0)
	if err != nil {
		panic(err)
	}
	return cid
}

type handshakeInfo struct {
	ConnectionID    ConnectionID
	KeyKind         packet.KeyKind
	PrivateKey      []byte
	LastTime        time.Time
	Transcript      []byte
	hsDone          chan Connection
	proxyConnection *activeConnection
}

func (h *handshakeInfo) closeUnlocked() {
	close(h.hsDone)
	clear(h.PrivateKey)
	if h.proxyConnection != nil {
		h.proxyConnection.closeUnlocked()
	}
}

type nonceRange struct {
	start    uint64
	end      uint64 // inclusive
	inserted time.Time
}

type receiveNonceTracker struct {
	largestNonce  uint64
	lastNonceUsed time.Time
	unusedRange   []nonceRange
}

func (r *receiveNonceTracker) Reset() {
	r.largestNonce = 0
	r.lastNonceUsed = time.Time{}
	r.unusedRange = nil
}

func (r *receiveNonceTracker) InsertNonce(nonce uint64, now time.Time, dryRun bool) bool {
	if nonce > r.largestNonce {
		if dryRun {
			return true
		}
		// add new unused range if there is a gap
		if nonce > r.largestNonce+1 {
			r.unusedRange = append(r.unusedRange, nonceRange{
				start:    r.largestNonce + 1,
				end:      nonce - 1,
				inserted: now,
			})
		}
		r.largestNonce = nonce
	} else {
		exists := false
		// remove from unused ranges
		for i := 0; i < len(r.unusedRange); i++ {
			if r.unusedRange[i].start <= nonce && r.unusedRange[i].end >= nonce {
				exists = true
				if dryRun {
					return true
				}
				// found the range that contains the nonce
				if r.unusedRange[i].start == nonce && r.unusedRange[i].end == nonce {
					// remove the range
					r.unusedRange = append(r.unusedRange[:i], r.unusedRange[i+1:]...)
				} else if r.unusedRange[i].start == nonce {
					// shrink the range
					r.unusedRange[i].start++
				} else if r.unusedRange[i].end == nonce {
					// shrink the range
					r.unusedRange[i].end--
				} else {
					// split the range
					newRange := nonceRange{
						start:    nonce + 1,
						end:      r.unusedRange[i].end,
						inserted: now,
					}
					r.unusedRange[i].end = nonce - 1
					r.unusedRange = append(r.unusedRange[:i+1], append([]nonceRange{newRange}, r.unusedRange[i+1:]...)...)
				}
				break
			}
		}
		if !exists {
			return false
		}
		// merge adjacent ranges
		for i := 0; i < len(r.unusedRange)-1; i++ {
			if r.unusedRange[i].end+1 == r.unusedRange[i+1].start {
				// merge the two ranges
				r.unusedRange[i].end = r.unusedRange[i+1].end
				r.unusedRange[i].inserted = r.unusedRange[i+1].inserted
				r.unusedRange = append(r.unusedRange[:i+1], r.unusedRange[i+2:]...)
				i-- // recheck the merged range
			}
		}
	}
	return true
}

type activeConnection struct {
	name              atomic.Value
	mu                sync.Mutex
	endpoint          *endpoint
	cid               ConnectionID
	connTime          time.Time
	lastTime          time.Time
	commonKeyKind     packet.CommonKeyKind
	connectionSecret  cipher.AEAD // self direction: Seal (send)
	peerSecret        cipher.AEAD // peer direction: Open (receive)
	selfIV            []byte
	peerIV            []byte
	selfHeaderProtect cipher.Block
	peerHeaderProtect cipher.Block
	msgs              *messageChannel
	sentCounter       atomic.Uint64
	recvTracker       receiveNonceTracker

	// Key phase state. Each direction ratchets independently: we advance our
	// own send phase on a trigger and the peer follows the phase bit. The
	// receive side keeps three phases live -- previous (for packets that were
	// overtaken by the advance), current, and a precomputed next -- so it can
	// follow one advance at a time without deriving anything on the hot path.
	sendSecret     []byte
	sendPhase      uint64
	sendPhaseFrom  PacketNumber
	sendPhaseAt    time.Time
	recvSecret     []byte
	recvPhase      uint64
	recvPhaseFrom  PacketNumber
	prevPeerSecret cipher.AEAD
	prevPeerIV     []byte
	prevExpiry     time.Time
	nextPeerSecret cipher.AEAD
	nextPeerIV     []byte
	nextRecvSecret []byte
	transcript     []byte
	closed         chan struct{}
	proxied        bool
}

func (a *activeConnection) SetName(name string) {
	a.name.Store(name)
}

func (a *activeConnection) Name() string {
	if v := a.name.Load(); v != nil {
		return v.(string)
	}
	return ""
}

func (a *activeConnection) ConnectionID() ConnectionID {
	return a.cid
}

func (a *activeConnection) SendMessageWithPacketNumber(data []byte, pn PacketNumber) (int, PacketNumber, error) {
	return a.endpoint.sendApplication(a.cid, data, a, &pn)
}

func (a *activeConnection) SendMessage(data []byte) (int, PacketNumber, error) {
	return a.endpoint.sendApplication(a.cid, data, a, nil)
}

func (a *activeConnection) ReceiveMessage() (*Message, error) {
	return a.msgs.ReceiveMessage()
}

func (a *activeConnection) ReceiveMessageTimeout(ctx context.Context, timeout time.Duration) (*Message, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, timeout, ErrTimeout)
	defer cancel()
	return a.msgs.ReceiveMessageContext(ctx)
}

func (a *activeConnection) ReceiveMessageContext(ctx context.Context) (*Message, error) {
	return a.msgs.ReceiveMessageContext(ctx)
}

func (a *activeConnection) GetTranscript() []byte {
	return a.transcript
}

func (a *activeConnection) ConnectedAt() time.Time {
	return a.connTime
}

func (a *activeConnection) LastTime() time.Time {
	return a.lastTime
}

func (a *activeConnection) Close() error {
	select {
	case <-a.closed:
		return nil // already closed
	default:
	}
	return a.endpoint.closeConnection(a)
}

func (a *activeConnection) closeUnlocked() {
	close(a.closed)
	a.msgs.CloseChannel()
}

func (a *activeConnection) IsActive() bool {
	select {
	case <-a.closed:
		return false
	default:
		return true
	}
}
func (a *activeConnection) Done() <-chan struct{} {
	return a.closed
}

// for proxy connections
func (a *activeConnection) RehandshakeForProxy(priv []byte, hs *Handshake) (*ChanWithTimeout[Connection], error) {
	return a.endpoint.sendRehandshakeForProxy(a, priv, hs)
}

func (a *activeConnection) IsProxied() bool {
	return a.proxied
}

func (a *activeConnection) ConsumePacketNumber() PacketNumber {
	return PacketNumber(a.sentCounter.Add(1)) // from 1
}

var _ Connection = (*activeConnection)(nil)

type PacketData struct {
	To   ConnectionID
	Kind packet.PacketKind
	Data []byte
}

type ProbeInfo struct {
	Sender     ConnectionID
	MacAddress [6]byte
	IpAddress  netip.AddrPort
}

type EndpointMode string

const (
	EndpointModeMutual EndpointMode = "mutual"
	EndpointModeServer EndpointMode = "server"
	EndpointModeClient EndpointMode = "client"
)

type proxySetting struct {
	peer1    ConnectionID
	peer2    ConnectionID
	lastUsed time.Time
}

func (p *proxySetting) getPeer(cid ConnectionID) (ConnectionID, bool) {
	if subtle.ConstantTimeCompare([]byte(p.peer1.String()), []byte(cid.String())) == 1 {
		return p.peer2, true
	}
	if subtle.ConstantTimeCompare([]byte(p.peer2.String()), []byte(cid.String())) == 1 {
		return p.peer1, true
	}
	return ConnectionID{}, false
}

type endpoint struct {
	endpointLock      sync.RWMutex
	sentHandshake     map[ConnectionID]*handshakeInfo
	activeConnections map[ConnectionID]*activeConnection
	probeInfo         chan *ProbeInfo
	pktQueue          chan *PacketData
	newActiveSess     chan Connection
	logger            *slog.Logger
	mode              EndpointMode

	proxyLock     sync.Mutex
	proxySettings map[ConnectionID]*proxySetting

	pathCheckLock sync.Mutex
	pathChecks    map[PathToken]*pathCheckState

	connFilter atomic.Pointer[func(ConnectionID) bool]

	closed    chan struct{}
	closeOnce sync.Once
}

func NewEndpoint(logger *slog.Logger, mode EndpointMode) RawEndpoint {
	if mode != EndpointModeMutual && mode != EndpointModeServer && mode != EndpointModeClient {
		panic("invalid endpoint mode")
	}
	return &endpoint{
		sentHandshake:     make(map[ConnectionID]*handshakeInfo),
		activeConnections: make(map[ConnectionID]*activeConnection),
		pktQueue:          make(chan *PacketData, 1024),
		newActiveSess:     make(chan Connection, 1024),
		probeInfo:         make(chan *ProbeInfo, 1024),
		logger:            logger,
		mode:              mode,
		proxySettings:     make(map[ConnectionID]*proxySetting),
		pathChecks:        make(map[PathToken]*pathCheckState),
		closed:            make(chan struct{}),
	}
}

// SetProxy registers a forwarding rule: any packet whose CID matches owned
// is rewritten to be sent toward allocate (and vice versa). owned and
// allocate are pure routing keys — neither needs to be an existing
// activeConnection at the call time. Post-SetProxy, the matching activeConn
// (if any) is referenced only by user code that holds a `*Connection`
// pointer; forwarding paths in receive() do not consult activeConnections.
// See docs/superpowers/specs/2026-05-23-chained-relay-design.md "Audit"
// section for the full trace.
//
// The `allocate must NOT exist as an activeConn` check is preserved to
// prevent ambiguous routing where an inbound activeConn would compete with
// the synthetic SetProxy entry.
func (s *endpoint) SetProxy(owned, allocate ConnectionID) error {
	s.endpointLock.Lock()
	defer s.endpointLock.Unlock()
	if _, exists := s.activeConnections[allocate]; exists {
		return fmt.Errorf("allocate connection already exists")
	}
	s.proxyLock.Lock()
	defer s.proxyLock.Unlock()
	setting := &proxySetting{
		peer1:    owned,
		peer2:    allocate,
		lastUsed: time.Now(),
	}
	s.proxySettings[owned] = setting
	s.proxySettings[allocate] = setting
	s.logger.Info("set proxy setting", "owned", owned.String(), "allocate", allocate.String())
	return nil
}

func (s *endpoint) DeleteProxy(peer ConnectionID) error {
	s.proxyLock.Lock()
	defer s.proxyLock.Unlock()
	if setting, exists := s.proxySettings[peer]; exists {
		delete(s.proxySettings, setting.peer1)
		delete(s.proxySettings, setting.peer2)
		s.logger.Info("deleted proxy setting", "peer1", setting.peer1.String(), "peer2", setting.peer2.String())
		return nil
	}
	return fmt.Errorf("proxy setting not found for %s", peer.String())
}

func (s *endpoint) EndpointMode() EndpointMode {
	return s.mode
}

func (s *endpoint) deleteActiveConnection(cid ConnectionID) {
	delete(s.activeConnections, cid)
}

func (s *endpoint) deleteHandshake(cid ConnectionID) {
	delete(s.sentHandshake, cid)
}

func (s *endpoint) closeConnection(a *activeConnection) error {
	s.endpointLock.Lock()
	defer s.endpointLock.Unlock()
	if conn, exists := s.activeConnections[a.cid]; exists && conn == a {
		s.deleteActiveConnection(a.cid)
		a.closeUnlocked()
		s.logger.Info("active connection closed", "cid", a.cid.String())
	}
	return nil
}

func (s *endpoint) mayCloseProxy(pkt *PacketData) bool {
	s.proxyLock.Lock()
	defer s.proxyLock.Unlock()
	setting, exists := s.proxySettings[pkt.To]
	if exists {
		delete(s.proxySettings, setting.peer1)
		delete(s.proxySettings, setting.peer2)
		return true
	}
	return false
}

func (s *endpoint) closeCannotSend(pkt *PacketData) {
	if pkt.Kind == packet.PacketKind_PathCheck {
		return // belongs to no connection, and an address that cannot be reached is an answer
	}
	if s.mayCloseProxy(pkt) {
		s.logger.Info("proxy connection closed due to cannot send", "cid", pkt.To.String())
		return
	}
	s.endpointLock.Lock()
	defer s.endpointLock.Unlock()
	switch pkt.Kind {
	case packet.PacketKind_Handshake:
		if sent, exists := s.sentHandshake[pkt.To]; exists {
			sent.closeUnlocked()
			s.deleteHandshake(pkt.To)
			s.logger.Info("sent handshake removed due to cannot send", "cid", pkt.To.String())
		} else {
			s.logger.Warn("cannot send for unknown handshake", "cid", pkt.To.String())
		}
	case packet.PacketKind_HandshakeAck, packet.PacketKind_Application:
		if conn, exists := s.activeConnections[pkt.To]; exists {
			s.deleteActiveConnection(pkt.To)
			conn.closeUnlocked()
			s.logger.Info("active connection closed due to cannot send", "cid", pkt.To.String())
		} else {
			s.logger.Warn("cannot send for unknown active connection", "cid", pkt.To.String())
		}
	case packet.PacketKind_Probe:
		// no action needed for probes
	default:
		s.logger.Warn("cannot send for unknown packet kind", "kind", pkt.Kind, "cid", pkt.To.String())
	}
}

func (s *endpoint) GetSenderChannel() <-chan *PacketData {
	return s.pktQueue
}

func (s *endpoint) sendPacket(cid ConnectionID, kind packet.PacketKind, data []byte) {
	pkt := &PacketData{
		To:   cid,
		Kind: kind,
		Data: data,
	}
	// With room in the queue, as nearly always, this is much cheaper than the
	// select below.
	select {
	case s.pktQueue <- pkt:
		return
	default:
	}
	// Once closed nothing drains the queue, and a sender would wait for good.
	select {
	case s.pktQueue <- pkt:
	case <-s.closed:
	}
}

func (s *endpoint) GetNewActiveConnectionChannel() <-chan Connection {
	return s.newActiveSess
}

func (s *endpoint) WaitNewActiveConnection(timeout time.Duration) (Connection, error) {
	select {
	case active := <-s.newActiveSess:
		return active, nil
	case <-time.After(timeout):
		return nil, fmt.Errorf("timeout waiting for new active connection")
	}
}

func (s *endpoint) WaitProbeInfo(timeout time.Duration) (*ProbeInfo, error) {
	select {
	case info := <-s.probeInfo:
		return info, nil
	case <-time.After(timeout):
		return nil, fmt.Errorf("timeout waiting for probe info")
	}
}

func (s *endpoint) GetConnection(cid ConnectionID) (Connection, bool) {
	s.endpointLock.RLock()
	defer s.endpointLock.RUnlock()
	conn, exists := s.activeConnections[cid]
	return conn, exists
}

type Handshake = packet.Handshake

func unmapAddrPort(addr netip.AddrPort) netip.AddrPort {
	// for unifying ipv4 and ipv6 addresses
	return netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
}

func (s *endpoint) sendHandshake(cid ConnectionID, priv []byte, hs *Handshake, conn *activeConnection) (*ChanWithTimeout[Connection], error) {
	data, err := hs.Append(nil)
	if err != nil {
		return nil, fmt.Errorf("failed to encode handshake: %w", err)
	}
	pkt := &packet.Packet{
		Header: buildHeader(packet.PacketKind_Handshake, cid.ID, uint16(len(data)), 0),
	}
	if !pkt.SetData(data) {
		return nil, fmt.Errorf("dictionary too large")
	}
	p, err := pkt.Append(nil)
	if err != nil {
		return nil, fmt.Errorf("failed to encode packet: %w", err)
	}
	hsDone := make(chan Connection, 1)
	sent, exists := s.sentHandshake[cid]
	if !exists {
		s.sentHandshake[cid] = &handshakeInfo{
			ConnectionID:    cid,
			KeyKind:         hs.KeyKind,
			PrivateKey:      priv,
			LastTime:        time.Now(),
			Transcript:      p,
			hsDone:          hsDone,
			proxyConnection: conn,
		}
	} else {
		close(sent.hsDone)
		clear(sent.PrivateKey)
		if sent.proxyConnection != nil {
			sent.proxyConnection.closeUnlocked()
		}
		sent.KeyKind = hs.KeyKind
		sent.PrivateKey = priv
		sent.LastTime = time.Now()
		sent.Transcript = p
		sent.hsDone = hsDone
		sent.proxyConnection = conn
	}
	s.sendPacket(cid, packet.PacketKind_Handshake, p)
	s.logger.Debug("sent handshake", "cid", cid.String())
	// objproto has no retransmission of its own anywhere else -- prevKeyRetention
	// defers to trsf, which does not exist yet at handshake time -- so one
	// dropped datagram used to cost the whole dial. The wait retransmits.
	return &ChanWithTimeout[Connection]{
		C:         hsDone,
		onTick:    func() { s.retransmitHandshake(cid) },
		tickAfter: initialHandshakeRetransmit,
	}, nil
}

func (s *endpoint) sendRehandshakeForProxy(a *activeConnection, priv []byte, hs *Handshake) (*ChanWithTimeout[Connection], error) {
	// deleting from active connections temporary
	s.endpointLock.Lock()
	defer s.endpointLock.Unlock()
	if s.isClosed() {
		return nil, ErrEndpointClosed
	}
	if c, exists := s.activeConnections[a.cid]; !exists || c != a {
		return nil, fmt.Errorf("active connection not found for rehandshake: %v", a.cid)
	}
	s.deleteActiveConnection(a.cid)
	return s.sendHandshake(a.cid, priv, hs, a)
}

func (s *endpoint) SendHandshake(cid ConnectionID, priv []byte, hs *Handshake) (*ChanWithTimeout[Connection], error) {
	if s.mode == EndpointModeServer {
		return nil, fmt.Errorf("cannot send handshake in server mode")
	}
	s.endpointLock.Lock()
	defer s.endpointLock.Unlock()
	if s.isClosed() {
		return nil, ErrEndpointClosed
	}
	cid.Addr = unmapAddrPort(cid.Addr)
	if _, exists := s.activeConnections[cid]; exists {
		return nil, fmt.Errorf("connection already exists for %v", cid)
	}
	return s.sendHandshake(cid, priv, hs, nil)
}

type HandshakeInfo struct {
	Addr     ConnectionID
	LastTime time.Time
}

func (s *endpoint) DeleteInactiveConnectionsBefore(limit time.Time) []Connection {
	s.endpointLock.Lock()
	defer s.endpointLock.Unlock()
	var deleted []Connection
	for addr, conn := range s.activeConnections {
		if conn.lastTime.Before(limit) {
			s.deleteActiveConnection(addr)
			conn.closeUnlocked()
			deleted = append(deleted, conn)
			s.logger.Info("deleting inactive connection", "cid", addr.String())
		}
	}
	return deleted
}

func (s *endpoint) DeleteHandshakeBefore(limit time.Time) []HandshakeInfo {
	s.endpointLock.Lock()
	defer s.endpointLock.Unlock()
	var deleted []HandshakeInfo
	for addr, probe := range s.sentHandshake {
		if probe.LastTime.Before(limit) {
			probe.closeUnlocked()
			s.deleteHandshake(addr)
			deleted = append(deleted, HandshakeInfo{
				Addr:     addr,
				LastTime: probe.LastTime,
			})
			s.logger.Info("deleting expired handshake", "cid", addr.String())
		}
	}
	return deleted
}

type ProxyInfo struct {
	Peer1    ConnectionID
	Peer2    ConnectionID
	LastTime time.Time
}

func (s *endpoint) DeleteProxyBefore(limit time.Time) []ProxyInfo {
	s.proxyLock.Lock()
	defer s.proxyLock.Unlock()
	var deleted []ProxyInfo
	seen := make(map[string]struct{})
	for _, setting := range s.proxySettings {
		if setting.lastUsed.Before(limit) {
			if _, ok := seen[setting.peer1.String()]; !ok {
				deleted = append(deleted, ProxyInfo{
					Peer1:    setting.peer1,
					Peer2:    setting.peer2,
					LastTime: setting.lastUsed,
				})
				seen[setting.peer1.String()] = struct{}{}
			}
			if _, ok := seen[setting.peer2.String()]; !ok {
				deleted = append(deleted, ProxyInfo{
					Peer1:    setting.peer1,
					Peer2:    setting.peer2,
					LastTime: setting.lastUsed,
				})
				seen[setting.peer2.String()] = struct{}{}
			}
			delete(s.proxySettings, setting.peer1)
			delete(s.proxySettings, setting.peer2)
			s.logger.Info("deleting expired proxy setting", "peer1", setting.peer1.String(), "peer2", setting.peer2.String())
		}
	}
	return deleted
}

type KeyInfo struct {
	// Direction-separated traffic secrets, not keys: the "hs" direction
	// (handshake initiator -> responder) and the "ack" direction (responder ->
	// initiator) get distinct secrets rather than sharing one separated only by
	// IV. derivePhaseKeys turns a secret into an AEAD key plus IV for one key
	// phase; ratchetSecret moves it to the next. The header-protection keys sit
	// outside the ratchet and never change.
	HSSecret         []byte
	AckSecret        []byte
	HsHeaderProtect  []byte
	AckHeaderProtect []byte
}

func keySchedule(secret []byte, integrityInfo []byte) (keyInfo KeyInfo, err error) {
	preMasterSecret, err := DeriveKey(secret, "ksdk-protocol-connection"+string(integrityInfo), 32)
	if err != nil {
		return KeyInfo{}, fmt.Errorf("failed to derive pre-master secret: %w", err)
	}
	hsMaster, err := DeriveKey(preMasterSecret, "ksdk-protocol-master-hs", 32)
	if err != nil {
		return KeyInfo{}, fmt.Errorf("failed to derive hs master secret: %w", err)
	}
	ackMaster, err := DeriveKey(preMasterSecret, "ksdk-protocol-master-ack", 32)
	if err != nil {
		return KeyInfo{}, fmt.Errorf("failed to derive ack master secret: %w", err)
	}
	ackHeaderProtect, err := DeriveKey(preMasterSecret, "ksdk-protocol-header-protect-ack", 32)
	if err != nil {
		return KeyInfo{}, fmt.Errorf("failed to derive ack header protect: %w", err)
	}
	hsHeaderProtect, err := DeriveKey(preMasterSecret, "ksdk-protocol-header-protect-hs", 32)
	if err != nil {
		return KeyInfo{}, fmt.Errorf("failed to derive hs header protect: %w", err)
	}
	return KeyInfo{
		HSSecret:         hsMaster,
		AckSecret:        ackMaster,
		HsHeaderProtect:  hsHeaderProtect,
		AckHeaderProtect: ackHeaderProtect,
	}, nil
}

func (s *endpoint) addActiveConnection(cid ConnectionID, selfSecret []byte, peerSecret []byte,
	commonKeyKind packet.CommonKeyKind,
	selfHeaderProtect []byte, peerHeaderProtect []byte,
	transcript []byte, hsDone chan Connection, proxyConn *activeConnection) error {
	sendKeys, err := derivePhaseKeys(selfSecret, commonKeyKind)
	if err != nil {
		return fmt.Errorf("failed to derive send keys: %w", err)
	}
	recvKeys, err := derivePhaseKeys(peerSecret, commonKeyKind)
	if err != nil {
		return fmt.Errorf("failed to derive receive keys: %w", err)
	}
	nextSecret, err := ratchetSecret(recvKeys.secret)
	if err != nil {
		return fmt.Errorf("failed to precompute next receive secret: %w", err)
	}
	nextKeys, err := derivePhaseKeys(nextSecret, commonKeyKind)
	if err != nil {
		return fmt.Errorf("failed to precompute next receive keys: %w", err)
	}
	var (
		selfHeaderProtectBlock cipher.Block
		peerHeaderProtectBlock cipher.Block
		err1, err2             error
	)
	switch commonKeyKind {
	case packet.CommonKeyKind_Aes128Gcm:
		selfHeaderProtectBlock, err1 = aes.NewCipher(selfHeaderProtect[:16])
		peerHeaderProtectBlock, err2 = aes.NewCipher(peerHeaderProtect[:16])
	case packet.CommonKeyKind_Aes192Gcm:
		selfHeaderProtectBlock, err1 = aes.NewCipher(selfHeaderProtect[:24])
		peerHeaderProtectBlock, err2 = aes.NewCipher(peerHeaderProtect[:24])
	case packet.CommonKeyKind_Aes256Gcm, packet.CommonKeyKind_Chacha20Poly1305:
		selfHeaderProtectBlock, err1 = aes.NewCipher(selfHeaderProtect[:32])
		peerHeaderProtectBlock, err2 = aes.NewCipher(peerHeaderProtect[:32])
	default:
		return fmt.Errorf("unsupported common key kind: %v", commonKeyKind)
	}
	if err1 != nil {
		return fmt.Errorf("failed to create self header protect cipher: %w", err1)
	}
	if err2 != nil {
		return fmt.Errorf("failed to create peer header protect cipher: %w", err2)
	}
	now := time.Now()
	var active *activeConnection
	if proxyConn != nil {
		proxyConn.mu.Lock()
		defer proxyConn.mu.Unlock()
		active = proxyConn
		active.endpoint = s
		active.connTime = now
		active.lastTime = now
		active.commonKeyKind = commonKeyKind
		active.connectionSecret = sendKeys.aead
		active.peerSecret = recvKeys.aead
		active.selfIV = sendKeys.iv
		active.peerIV = recvKeys.iv
		active.sendSecret = sendKeys.secret
		active.sendPhase = 0
		active.sendPhaseFrom = 0
		active.sendPhaseAt = now
		active.recvSecret = recvKeys.secret
		active.recvPhase = 0
		active.recvPhaseFrom = 0
		// A reused connection must not inherit a previous phase's key.
		active.prevPeerSecret = nil
		active.prevPeerIV = nil
		active.prevExpiry = time.Time{}
		active.nextPeerSecret = nextKeys.aead
		active.nextPeerIV = nextKeys.iv
		active.nextRecvSecret = nextSecret
		active.selfHeaderProtect = selfHeaderProtectBlock
		active.peerHeaderProtect = peerHeaderProtectBlock
		active.transcript = transcript
		active.recvTracker.Reset()
		active.sentCounter.Store(0)
		active.proxied = true
	} else {
		active = &activeConnection{
			endpoint:          s,
			cid:               cid,
			connTime:          now,
			lastTime:          now,
			commonKeyKind:     commonKeyKind,
			connectionSecret:  sendKeys.aead,
			peerSecret:        recvKeys.aead,
			selfIV:            sendKeys.iv,
			peerIV:            recvKeys.iv,
			sendSecret:        sendKeys.secret,
			sendPhaseAt:       now,
			recvSecret:        recvKeys.secret,
			nextPeerSecret:    nextKeys.aead,
			nextPeerIV:        nextKeys.iv,
			nextRecvSecret:    nextSecret,
			selfHeaderProtect: selfHeaderProtectBlock,
			peerHeaderProtect: peerHeaderProtectBlock,
			transcript:        transcript,
			// newly created
			msgs:   NewMessageChannel(messageChannelDepth, s.logger),
			closed: make(chan struct{}),
		}
	}
	s.activeConnections[cid] = active
	if hsDone != nil {
		hsDone <- active
	} else {
		select {
		case s.newActiveSess <- active:
		case <-s.closed: // Close waits for the lock held here, and ends active
		}
	}
	s.logger.Info("new active connection added", "cid", cid.String())
	return nil
}

// storedAckFor answers the duplicate question with a map lookup instead of a key
// exchange, and distinguishes the two duplicates the caller must treat
// differently. Three outcomes:
//
//	exists == false           no connection for this cid; do the handshake
//	exists, ack != nil        the SAME hello; replay ack, do not re-derive
//	exists, ack == nil        a DIFFERENT hello at a live cid; refuse
//
// The middle case is the retransmission one. It cannot be served by re-running
// the exchange: the ack is bound to the hello that produced it, through the
// peer's share in the ECDH and through integrityInfo in the key schedule, so a
// second hello with a fresh ephemeral key derives a secret the stored ack does
// not match. Replaying the stored flight is what DTLS 1.2 s4.2.4 requires for
// exactly this reason.
//
// The last case must keep being refused for the TRANSCRIPT as much as the keys:
// GetTranscript is the seam an application binds identity to, and letting a
// different hello take over a live cid would change those bytes underneath it.
func (s *endpoint) storedAckFor(cid ConnectionID, hello []byte) (ack []byte, exists bool) {
	s.endpointLock.RLock()
	active, ok := s.activeConnections[cid]
	s.endpointLock.RUnlock()
	if !ok {
		return nil, false
	}
	active.mu.Lock()
	transcript, connTime := active.transcript, active.connTime
	active.mu.Unlock()
	if time.Since(connTime) > handshakeReackWindow {
		return nil, true
	}
	// The transcript is the hello as received followed by the ack that answered
	// it, so the ack is its remainder -- and the comparison has to be exact.
	if len(transcript) <= len(hello) || !bytes.Equal(transcript[:len(hello)], hello) {
		return nil, true
	}
	return transcript[len(hello):], true
}

// retransmitHandshake re-sends a pending handshake, byte for byte.
//
// It must NOT go through sendHandshake: that function's else branch closes the
// old hsDone, clears the old private key and installs a new transcript, i.e. it
// ROTATES the ephemeral key -- after which the responder's stored ack can never
// match and storedAckFor's middle case is unreachable. A retransmission is the
// same datagram or it is not a retransmission.
func (s *endpoint) retransmitHandshake(cid ConnectionID) {
	s.endpointLock.RLock()
	sent, ok := s.sentHandshake[cid]
	var transcript []byte
	if ok {
		transcript = sent.Transcript
	}
	s.endpointLock.RUnlock()
	if !ok {
		return // answered, or abandoned; there is nothing pending to resend
	}
	s.sendPacket(cid, packet.PacketKind_Handshake, transcript)
	s.logger.Debug("retransmitted handshake", "cid", cid.String())
}

func (s *endpoint) receiveHandshake(cid ConnectionID, hs *packet.Handshake, originalPacket []byte) error {
	// EVERY cheap rejection happens before anything asymmetric. On the direct
	// data-plane path a responder answers arbitrary addresses, so each check
	// below is reachable by a datagram anyone can send for free -- and until
	// this was reordered, refusing one cost a keygen, an ECDH and five HKDF
	// derivations that were then discarded. The ordering is the mitigation, so
	// nothing expensive may move above this block.
	curve, err := CurveFromKeyKind(hs.KeyKind)
	if err != nil {
		s.logger.Error("failed to get curve from key kind", "cid", cid.String(), "error", err, "keyKind", hs.KeyKind)
		return fmt.Errorf("failed to get curve from key kind: %w", err)
	}
	if err := CommonKeyKindSupported(hs.CommonKeyKind); err != nil {
		s.logger.Warn("handshake names an unsupported aead", "cid", cid.String(), "error", err)
		return fmt.Errorf("handshake rejected: %w", err)
	}
	// A duplicate is a map lookup, and it used to be the LAST thing checked --
	// so a repeat bought the whole key exchange before being told it was one.
	// Now that a dialer retransmits, this is the NORMAL case and not the
	// attack. It goes above the share parse because a map lookup is cheaper
	// than validating a P521 point.
	if ack, exists := s.storedAckFor(cid, originalPacket); exists {
		if ack == nil {
			return fmt.Errorf("connection already exists for %v", cid)
		}
		s.sendPacket(cid, packet.PacketKind_HandshakeAck, ack)
		s.logger.Debug("replayed handshake ack for a retransmitted hello", "cid", cid.String())
		return nil
	}
	// Below the duplicate check: a connection that exists goes on being answered
	// after what let it in has expired.
	if !s.acceptsNewConnection(cid) {
		return fmt.Errorf("no connection is expected from %v", cid)
	}
	// Parsing the peer's share is what validates its length and that the point
	// is on the curve. Not free -- on P521 it allocates -- but far cheaper than
	// generating a key, and it used to run after one.
	peerPub, err := curve.NewPublicKey(hs.KeyShare)
	if err != nil {
		s.logger.Warn("handshake carries an invalid key share", "cid", cid.String(), "error", err)
		return fmt.Errorf("invalid peer key share: %w", err)
	}

	priv, response, err := NewECDHHandshake(curve, hs.CommonKeyKind)
	if err != nil {
		return fmt.Errorf("failed to create ECDH probe: %w", err)
	}
	sharedSecret, err := ecdhShared(curve, priv, peerPub)
	if err != nil {
		return fmt.Errorf("failed to derive shared secret: %w", err)
	}
	commonKeyKind := hs.CommonKeyKind
	hsIntegrityInfo := integrityInfo(cid, hs)
	keys, err := keySchedule(sharedSecret, hsIntegrityInfo)
	if err != nil {
		return fmt.Errorf("failed to perform key schedule: %w", err)
	}
	clear(priv)
	s.endpointLock.Lock()
	defer s.endpointLock.Unlock()
	if s.isClosed() {
		return ErrEndpointClosed
	}
	// Re-checked under the write lock. The cheap check above releases the read
	// lock before the key exchange, so two handshakes for one new cid can both
	// reach here; check-and-insert has to stay one atomic section, as it was
	// when the only check lived here.
	if _, exists := s.activeConnections[cid]; exists {
		s.logger.Warn("connection already exists for handshake", "cid", cid.String())
		return fmt.Errorf("connection already exists for %v", cid)
	}
	data, err := response.Append(nil)
	if err != nil {
		return fmt.Errorf("failed to encode handshake ack: %w", err)
	}
	ackPkt := &packet.Packet{
		Header: buildHeader(packet.PacketKind_HandshakeAck, cid.ID, uint16(len(data)), 0),
		Data:   data,
	}
	ackData, err := ackPkt.Append(nil)
	if err != nil {
		return fmt.Errorf("failed to encode packet: %w", err)
	}
	err = s.addActiveConnection(cid, keys.AckSecret, keys.HSSecret, commonKeyKind, keys.AckHeaderProtect, keys.HsHeaderProtect, append(originalPacket, ackData...), nil, nil)
	if err != nil {
		s.logger.Error("failed to add active connection", "cid", cid.String(), "error", err)
		return fmt.Errorf("failed to add active connection: %w", err)
	}
	s.sendPacket(cid, packet.PacketKind_HandshakeAck, ackData)
	s.logger.Debug("sent handshake ack", "cid", cid.String())
	return nil
}

func integrityInfo(cid ConnectionID, hs *packet.Handshake) []byte {
	appended := []byte{}
	appended = append(appended, byte(cid.ID>>8), byte(cid.ID))
	appended = append(appended, byte(hs.KeyKind>>8), byte(hs.KeyKind))
	appended = append(appended, byte(hs.CommonKeyKind>>8), byte(hs.CommonKeyKind))
	return appended
}

func (s *endpoint) receiveHandshakeAck(cid ConnectionID, hs *packet.Handshake, originalData []byte) (err error) {
	s.endpointLock.Lock()
	defer s.endpointLock.Unlock()
	if s.isClosed() {
		return ErrEndpointClosed
	}
	sentProbes, exists := s.sentHandshake[cid]
	if !exists {
		s.logger.Warn("no sent probe for handshake ack", "cid", cid.String())
		return fmt.Errorf("no sent probe for %v", cid)
	}
	defer func() {
		if err != nil {
			s.logger.Warn("invalid handshake for cid", "cid", cid.String(), "error", err.Error())
		}
	}()
	// Free, and it belongs before the ECDH for the same reason as on the
	// responder side. The big gate here is already early: an ack for a cid this
	// endpoint never dialed is refused by the sentHandshake lookup above,
	// before any crypto at all.
	if err := CommonKeyKindSupported(hs.CommonKeyKind); err != nil {
		return fmt.Errorf("handshake ack rejected: %w", err)
	}
	sharedSecret, commonKeyKind, err := ECDHFromHandshake(sentProbes.PrivateKey, hs)
	if err != nil {
		return fmt.Errorf("failed to derive shared secret: %w", err)
	}
	hsIntegrityInfo := integrityInfo(cid, hs)
	keys, err := keySchedule(sharedSecret, hsIntegrityInfo)
	if err != nil {
		return fmt.Errorf("failed to perform key schedule: %w", err)
	}
	clear(sentProbes.PrivateKey) // only clear private key
	s.deleteHandshake(cid)
	err = s.addActiveConnection(cid, keys.HSSecret, keys.AckSecret, commonKeyKind, keys.HsHeaderProtect, keys.AckHeaderProtect, append(sentProbes.Transcript, originalData...), sentProbes.hsDone, sentProbes.proxyConnection)
	if err != nil {
		s.logger.Error("failed to add active connection", "cid", cid.String(), "error", err)
		return fmt.Errorf("failed to add active connection: %w", err)
	}
	return nil
}

// messageChannelDepth is how many received messages may sit between the
// socket reader and the application before SendMessage has to fall back to a
// goroutine per message (see objproto/message.go).
//
// It was 10, and 10 is far too few for a bulk transfer: measured over one
// 16 MB transfer, 59.5% of messages took the goroutine path, the reorder
// buffer that exists to repair their ordering grew to 173 entries and was
// scanned 230,726 times, and **the process peaked at 523 goroutines** for a
// connection that structurally needs about nine. Nearly all of them were
// senders blocked on this channel, at 8 KB of stack apiece.
//
// At 256 the fallback stops being used at all -- 0.0% of messages, reorder
// buffer never past 17 -- and the peak drops to 14 goroutines. The channel
// holds at most 256 message references, so it keeps up to ~384 KB of payload
// alive per connection; that is an order of magnitude LESS than the ~4 MB of
// blocked-sender stacks it replaces, so raising it costs no memory, it saves
// it. Throughput is worth about +7% on the udp benchmark rung, which is only
// marginally above what that benchmark resolves -- the goroutine count is the
// solid part of this.
const messageChannelDepth = 256

func (s *endpoint) receiveApplication(cid ConnectionID, data []byte, hdr *packet.PacketHeader) error {
	s.endpointLock.RLock()
	defer s.endpointLock.RUnlock()
	activeConn, exists := s.activeConnections[cid]
	if !exists {
		s.logger.Warn("no active connection for application data", "cid", cid.String())
		return fmt.Errorf("no active connection for %v", cid)
	}
	activeConn.mu.Lock()
	defer activeConn.mu.Unlock()
	if len(data) < 8+16 {
		s.logger.Warn("application data too short for decryption", "cid", cid.String())
		return fmt.Errorf("data too short for decryption")
	}
	hdrData := hdr.MustAppend(nil)
	nonce := make([]byte, activeConn.peerSecret.NonceSize())
	var sample [16]byte
	copy(sample[:], data[8:8+16])
	mask := headerProtectionMask(sample, activeConn.peerHeaderProtect)
	subtle.XORBytes(data[:8], mask[:], data[:8])
	var prot packet.ProtectedHeader
	protOff := 0
	if err := prot.DecodeSlice(data[:8], &protOff); err != nil {
		return fmt.Errorf("failed to decode protected header: %w", err)
	}
	// NonceCounter() returns bits 0..62, so the control bit never reaches the
	// replay tracker. The nonce still folds in all 8 bytes, which is what
	// authenticates the bit.
	nonceCounter := prot.NonceCounter()
	if !activeConn.recvTracker.InsertNonce(nonceCounter, time.Now(), true) {
		s.logger.Warn("replay attack detected", "cid", cid.String(), "nonceCounter", nonceCounter, "lastCounter", activeConn.recvTracker.largestNonce)
		return fmt.Errorf("replay attack detected")
	}
	copy(nonce[4:], data[:8]) // Use first 8 bytes as nonce counter
	ciphertext := data[8:]

	// Select the key by the cleartext phase bit. Exactly one Open runs per
	// packet, which matters because Open decrypts in place: an out-of-phase
	// packet is a late one from the previous phase if its packet number
	// predates this phase, and otherwise is the peer advancing into the next.
	var bit byte
	if hdr.KeyPhase() {
		bit = 1
	}
	var (
		plaintext []byte
		err       error
		advanced  bool
	)
	switch {
	case bit == byte(activeConn.recvPhase&1):
		plaintext, err = openPhase(activeConn.peerSecret, activeConn.peerIV, nonce, ciphertext, hdrData)
	case nonceCounter < activeConn.recvPhaseFrom && activeConn.prevPeerSecret != nil && time.Now().Before(activeConn.prevExpiry):
		plaintext, err = openPhase(activeConn.prevPeerSecret, activeConn.prevPeerIV, nonce, ciphertext, hdrData)
	default:
		plaintext, err = openPhase(activeConn.nextPeerSecret, activeConn.nextPeerIV, nonce, ciphertext, hdrData)
		advanced = err == nil
	}
	if err != nil {
		s.logger.Warn("failed to decrypt application data", "cid", cid.String(), "error", err)
		return fmt.Errorf("failed to decrypt data: %w", err)
	}
	if advanced {
		if err := activeConn.commitRecvPhaseLocked(nonceCounter); err != nil {
			s.logger.Error("failed to commit key phase", "cid", cid.String(), "error", err)
			return err
		}
	}
	activeConn.recvTracker.InsertNonce(nonceCounter, time.Now(), false)
	activeConn.lastTime = time.Now()
	if prot.Control() {
		return s.handleControl(activeConn, plaintext)
	}
	activeConn.msgs.SendMessage(Message{
		From:         cid,
		PacketNumber: nonceCounter,
		Data:         plaintext,
	})
	return nil
}

func (s *endpoint) Receive(transport string, from netip.AddrPort, data []byte) error {
	// for unifying ipv4 and ipv6 addresses
	from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	if err := s.receive(transport, from, data); err != nil {
		s.logger.Debug("failed to receive packet", "from", from.String(), "error", err)
		return err
	}
	return nil
}

func (s *endpoint) receiveProbe(cid ConnectionID, data []byte) error {
	probe := &packet.Probe{}
	if err := probe.DecodeExact(data); err != nil {
		return fmt.Errorf("failed to decode probe: %w", err)
	}
	addr, ok := netip.AddrFromSlice(probe.IpAddress.Address)
	if !ok {
		return fmt.Errorf("invalid ip address in probe")
	}
	s.logger.Info("received probe", "cid", cid.String(), "mac", probe.MacAddress, "ip", addr.String())
	select {
	case s.probeInfo <- &ProbeInfo{
		MacAddress: probe.MacAddress.Address,
		IpAddress:  netip.AddrPortFrom(addr, probe.Port),
		Sender:     cid,
	}:
	default:
		s.logger.Warn("probe info channel full, dropping probe", "cid", cid.String())
	}
	return nil
}

func (s *endpoint) receive(transport string, from netip.AddrPort, data []byte) error {
	pkt := &packet.Packet{}
	if err := pkt.DecodeExact(data); err != nil {
		return fmt.Errorf("failed to decode packet: %w", err)
	}
	// kind and connection_id are XOR-masked on the wire. Recover them into
	// locals -- the decoded struct and the raw buffer both stay in wire form
	// so handshake transcripts stay byte-identical on both ends.
	kind := headerKind(&pkt.Header)
	cid := NewConnectionID(transport, from, headerConnID(&pkt.Header))
	if kind == packet.PacketKind_PathCheck {
		// Before the forwarding table: a check asks about this endpoint, never
		// about one behind it.
		return s.receivePathCheck(cid, pkt.Data)
	}
	s.proxyLock.Lock()
	proxyTo, exists := s.proxySettings[cid]
	if exists {
		proxyTo.lastUsed = time.Now()
	}
	s.proxyLock.Unlock()
	if exists {
		peer, ok := proxyTo.getPeer(cid)
		if !ok {
			s.logger.Error("failed to get proxy peer", "cid", cid.String())
			return fmt.Errorf("failed to get proxy peer for %v", cid)
		}
		s.sendPacket(peer, kind, data)
		s.logger.Debug("proxied packet", "from", cid.String(), "to", peer.String(), "kind", kind)
		return nil
	}
	switch kind {
	case packet.PacketKind_Handshake, packet.PacketKind_HandshakeAck:
		if s.mode == EndpointModeClient && kind == packet.PacketKind_Handshake {
			s.logger.Warn("client connection received handshake packet, ignoring", "cid", cid.String())
			return nil
		}
		if s.mode == EndpointModeServer && kind == packet.PacketKind_HandshakeAck {
			s.logger.Warn("server connection received handshake ack packet, ignoring", "cid", cid.String())
			return nil
		}
		hs := &packet.Handshake{}
		if err := hs.DecodeExact(pkt.Data); err != nil {
			return fmt.Errorf("failed to decode handshake: %w", err)
		}
		if kind == packet.PacketKind_HandshakeAck {
			return s.receiveHandshakeAck(cid, hs, data)
		}
		return s.receiveHandshake(cid, hs, data)
	case packet.PacketKind_Application:
		return s.receiveApplication(cid, pkt.Data, &pkt.Header)
	case packet.PacketKind_Probe:
		return s.receiveProbe(cid, pkt.Data)
	default:
		return fmt.Errorf("unknown packet kind: %v", kind)
	}
}

// Key-update policy. These are vars, not consts, because the real packet
// threshold is far too large for a test to reach.
//
// keyUpdatePackets is half of QUIC's 2^23 AES-GCM confidentiality limit. The
// two floors keep the sender from advancing twice inside the peer's reordering
// window: the receiver holds only prev/current/next and can follow one advance
// at a time, so a double advance would strand it.
var (
	keyUpdatePackets         uint64 = 1 << 22
	minPacketsBetweenUpdates uint64 = 1024
	minTimeBetweenUpdates           = 1 * time.Second
)

// initialHandshakeRetransmit is the first retransmission delay for a handshake,
// and it doubles after each one. 333ms is RFC 9002's kInitialRtt, which is also
// the srtt trsf starts a connection with -- at handshake time neither layer has
// an RTT estimate to derive anything better from.
const initialHandshakeRetransmit = 333 * time.Millisecond

// handshakeReackWindow bounds how long a responder will replay its stored ack
// for a hello it has already answered. The window only has to cover a dialer's
// retransmission schedule; bounding it stops a captured hello from being a
// permanent "make this peer emit a packet" primitive for the life of the
// connection.
const handshakeReackWindow = 10 * time.Second

// prevKeyRetention is how long the previous phase's receive key stays usable
// after an advance, for packets that the advance overtook. objproto has no PTO
// estimate to derive this from; packets later than this are dropped and trsf
// retransmits them.
const prevKeyRetention = 3 * time.Second

// openPhase decrypts with one phase's key. nonce carries the raw 8-byte
// counter in its last 8 bytes; the phase IV is folded in here so each branch
// uses its own without mutating the shared buffer.
func openPhase(aead cipher.AEAD, iv, nonce, ciphertext, aad []byte) ([]byte, error) {
	n := make([]byte, len(nonce))
	subtle.XORBytes(n, iv, nonce)
	return aead.Open(ciphertext[:0], n, ciphertext, aad)
}

// ratchetSendLocked advances this connection's own send phase. The caller must
// hold a.mu. The packet number space is deliberately untouched: trsf's loss
// detection reads it and depends on monotonicity.
func (a *activeConnection) ratchetSendLocked() error {
	next, err := ratchetSecret(a.sendSecret)
	if err != nil {
		return fmt.Errorf("failed to ratchet send secret: %w", err)
	}
	keys, err := derivePhaseKeys(next, a.commonKeyKind)
	if err != nil {
		return err
	}
	clear(a.sendSecret)
	a.sendSecret = next
	a.connectionSecret = keys.aead
	a.selfIV = keys.iv
	a.sendPhase++
	a.sendPhaseFrom = a.sentCounter.Load()
	a.sendPhaseAt = time.Now()
	return nil
}

func (a *activeConnection) canUpdateLocked() bool {
	if a.sentCounter.Load() < a.sendPhaseFrom+minPacketsBetweenUpdates {
		return false
	}
	return time.Since(a.sendPhaseAt) >= minTimeBetweenUpdates
}

// UpdateKey advances this connection's send key immediately. The peer follows
// on the next packet it receives.
func (a *activeConnection) UpdateKey() error {
	a.mu.Lock()
	if a.sendPhase > 0 && !a.canUpdateLocked() {
		a.mu.Unlock()
		return fmt.Errorf("key update refused: previous update was too recent")
	}
	if err := a.ratchetSendLocked(); err != nil {
		a.mu.Unlock()
		return err
	}
	a.mu.Unlock()
	// An idle connection has no data packet to carry the new phase bit, so
	// emit one. sendControl takes a.mu itself, hence the explicit unlock.
	return a.endpoint.sendControl(a.cid, a, packet.ControlKind_Ping)
}

// KeyPhaseAt reports when the current send phase began, for AutoKeyUpdate.
func (a *activeConnection) KeyPhaseAt() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sendPhaseAt
}

// commitRecvPhaseLocked promotes the precomputed next phase. Only ever called
// after a successful decryption, so a forged phase bit costs one AEAD open and
// changes nothing.
func (a *activeConnection) commitRecvPhaseLocked(pn PacketNumber) error {
	a.prevPeerSecret = a.peerSecret
	a.prevPeerIV = a.peerIV
	a.prevExpiry = time.Now().Add(prevKeyRetention)
	a.peerSecret = a.nextPeerSecret
	a.peerIV = a.nextPeerIV
	clear(a.recvSecret)
	a.recvSecret = a.nextRecvSecret
	a.recvPhase++
	a.recvPhaseFrom = pn

	next, err := ratchetSecret(a.recvSecret)
	if err != nil {
		return fmt.Errorf("failed to precompute next receive secret: %w", err)
	}
	keys, err := derivePhaseKeys(next, a.commonKeyKind)
	if err != nil {
		return err
	}
	a.nextRecvSecret = next
	a.nextPeerSecret = keys.aead
	a.nextPeerIV = keys.iv
	return nil
}

func headerProtectionMask(sample [16]byte, headerProtectKey cipher.Block) [16]byte {
	var mask [16]byte
	headerProtectKey.Encrypt(mask[:], sample[:])
	return mask
}

func (s *endpoint) sendApplication(cid ConnectionID, data []byte, a *activeConnection, pn *PacketNumber) (int, PacketNumber, error) {
	return s.sendApplicationFrame(cid, data, a, pn, false)
}

// sendApplicationFrame seals one application packet. control marks the payload
// as an objproto-internal frame rather than application data; both share the
// packet number space and the key phase.
func (s *endpoint) sendApplicationFrame(cid ConnectionID, data []byte, a *activeConnection, pn *PacketNumber, control bool) (int, PacketNumber, error) {
	s.endpointLock.RLock()
	defer s.endpointLock.RUnlock()
	activeConn, exists := s.activeConnections[cid]
	if !exists {
		return 0, 0, fmt.Errorf("no active connection for %v", cid)
	}
	if activeConn != a {
		return 0, 0, fmt.Errorf("active connection mismatch for %v", cid)
	}
	activeConn.mu.Lock()
	defer activeConn.mu.Unlock()
	var count uint64
	if pn != nil {
		count = uint64(*pn)
	} else {
		count = uint64(activeConn.sentCounter.Add(1)) // from 1
	}
	// The trigger must run before the header is built: buildHeader stamps the
	// phase the packet is sealed under, so ratcheting afterwards would seal
	// with the new key under a header claiming the old phase.
	if count-activeConn.sendPhaseFrom >= keyUpdatePackets && activeConn.canUpdateLocked() {
		if err := activeConn.ratchetSendLocked(); err != nil {
			return 0, 0, err
		}
	}
	pktLen := 8 + len(data) + activeConn.connectionSecret.Overhead()
	if pktLen > 0xffff {
		return 0, 0, fmt.Errorf("data too large to send")
	}
	pkt := &packet.Packet{
		Header: buildHeader(packet.PacketKind_Application, cid.ID, uint16(pktLen), activeConn.sendPhase),
	}
	plaintext := data
	nonce := make([]byte, activeConn.connectionSecret.NonceSize())
	var prot packet.ProtectedHeader
	prot.SetControl(control)
	prot.SetNonceCounter(count)
	protBytes := prot.MustAppend(nil) // 8 bytes: control:u1 || nonce_counter:u63
	copy(nonce[4:], protBytes)
	hdrData := pkt.Header.MustAppend(nil)
	finalData := make([]byte, pktLen)
	copy(finalData[:8], protBytes)
	subtle.XORBytes(nonce[:], activeConn.selfIV, nonce)
	activeConn.connectionSecret.Seal(finalData[8:8], nonce, plaintext, hdrData)
	sample := [16]byte{}
	copy(sample[:], finalData[8:8+16])
	mask := headerProtectionMask(sample, activeConn.selfHeaderProtect)
	subtle.XORBytes(finalData[:8], mask[:], finalData[:8])
	pkt.Data = finalData
	pktData, err := pkt.Append(nil)
	if err != nil {
		return 0, 0, fmt.Errorf("failed to encode packet: %w", err)
	}
	pktLength := len(pktData)
	s.sendPacket(cid, packet.PacketKind_Application, pktData)
	// Guarded: this runs once per application packet, and cid.String() is a
	// fmt.Sprintf plus an AddrPort.String, evaluated at the call site whether
	// or not anything logs it. That was 10.2% of the process's allocations
	// with a discarding handler installed.
	if s.logger.Enabled(context.Background(), slog.LevelDebug) {
		s.logger.Debug("sent application packet", "cid", cid.String())
	}
	return pktLength, count, nil
}

func (s *endpoint) SendProbe(cid ConnectionID, macAddr [6]byte, ipAddr netip.AddrPort) error {
	data, err := s.makeProbe(cid.ID, macAddr, ipAddr)
	if err != nil {
		return fmt.Errorf("failed to make probe response: %w", err)
	}
	s.sendPacket(cid, packet.PacketKind_Probe, data)
	s.logger.Debug("sent probe", "cid", cid.String())
	return nil
}

func (s *endpoint) makeProbe(probeID uint16, mac [6]byte, ipAddr netip.AddrPort) ([]byte, error) {
	probe := &packet.Probe{}
	probe.MacAddress = packet.MacAddress{Address: mac}
	if !probe.IpAddress.SetAddress(ipAddr.Addr().AsSlice()) {
		return nil, fmt.Errorf("invalid ip address")
	}
	probe.Port = ipAddr.Port()
	data, err := probe.Append(nil)
	if err != nil {
		return nil, fmt.Errorf("failed to encode probe: %w", err)
	}
	pkt := &packet.Packet{
		Header: buildHeader(packet.PacketKind_Probe, probeID, uint16(len(data)), 0),
		Data:   data,
	}
	pktData, err := pkt.Append(nil)
	if err != nil {
		return nil, fmt.Errorf("failed to encode packet: %w", err)
	}
	return pktData, nil
}

func (s *endpoint) GetProbeInfoChannel() <-chan *ProbeInfo {
	return s.probeInfo
}

func (s *endpoint) ListActiveConnections() []Connection {
	s.endpointLock.RLock()
	defer s.endpointLock.RUnlock()
	connections := make([]Connection, 0, len(s.activeConnections))
	for _, conn := range s.activeConnections {
		connections = append(connections, conn)
	}
	return connections
}

// transport detected that the packet cannot be sent
func (s *endpoint) CannotSend(pkt *PacketData) {
	s.closeCannotSend(pkt)
}
func (s *endpoint) ListHandshakes() []HandshakeInfo {
	s.endpointLock.RLock()
	defer s.endpointLock.RUnlock()
	var list []HandshakeInfo
	for addr, probe := range s.sentHandshake {
		list = append(list, HandshakeInfo{
			Addr:     addr,
			LastTime: probe.LastTime,
		})
	}
	return list
}

func (s *endpoint) ListProxies() []ProxyInfo {
	s.proxyLock.Lock()
	defer s.proxyLock.Unlock()
	seen := make(map[string]struct{})
	var list []ProxyInfo
	for _, setting := range s.proxySettings {
		if _, ok := seen[setting.peer1.String()]; !ok {
			list = append(list, ProxyInfo{
				Peer1:    setting.peer1,
				Peer2:    setting.peer2,
				LastTime: setting.lastUsed,
			})
			seen[setting.peer1.String()] = struct{}{}
			seen[setting.peer2.String()] = struct{}{}
		}
		if _, ok := seen[setting.peer2.String()]; !ok {
			list = append(list, ProxyInfo{
				Peer1:    setting.peer1,
				Peer2:    setting.peer2,
				LastTime: setting.lastUsed,
			})
			seen[setting.peer2.String()] = struct{}{}
			seen[setting.peer1.String()] = struct{}{}
		}
	}
	return list
}
