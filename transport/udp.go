package transport

import (
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"

	"github.com/on-keyday/objtrsf/objproto"
	"github.com/on-keyday/objtrsf/objproto/packet"
)

// udpReadBufferBytes is what the receive buffer is asked for, against a kernel
// default (net.core.rmem_default) that is commonly 208 KB.
//
// 208 KB is not enough for a sustained transfer, and the reason is the reader
// loop below: it hands each datagram to sess.Receive SYNCHRONOUSLY, so while
// that call decrypts and demultiplexes, nothing is draining the socket and
// arrivals queue behind it. Full queue means the kernel drops them — and the
// drop is invisible to tc, because it happens past the qdisc, in the socket.
// The transport then sees a real gap and answers it by cutting the congestion
// window, so a buffer sizing question surfaces as a congestion-control one.
//
// Measured before this line existed: one 50 MB push across a link that dropped
// nothing at the qdisc produced 7245 RcvbufErrors on the server's socket
// (`ss -u -m` reported rb212992 and d18264 cumulative), 5396 packets declared
// lost by the transport, and 695 congestion responses — none of them spurious.
//
// A failure to grow it is logged and ignored: this is throughput, not
// correctness, and net.core.rmem_max caps what can be granted anyway — raising
// that ceiling is the operator's call, not this library's.
const udpReadBufferBytes = 4 << 20

// UDPEndpoint binds a UDP socket at bind and serves an endpoint over it.
//
// bind is the local address, as net.ListenUDP takes it: a specific address
// receives only what is sent to that address, while an unspecified one —
// 0.0.0.0, ::, or the zero netip.Addr — takes every interface and both address
// families (Go binds [::] dual-stack for any of the three). Port 0 lets the OS
// choose, which is what an endpoint that only dials wants: netip.AddrPort{}.
func UDPEndpoint(logger *slog.Logger, bind netip.AddrPort, mode objproto.EndpointMode) (objproto.Endpoint, error) {
	sess := objproto.NewEndpoint(logger, mode)
	return UDPEndpointEx(sess, logger, bind, sess.GetSenderChannel())
}

// UDPSocket is an endpoint over one UDP socket that can be closed, for a socket
// that is opened for a purpose and not for the life of the process.
type UDPSocket struct {
	objproto.Endpoint
	raw   objproto.RawEndpoint
	conn  *net.UDPConn
	loops sync.WaitGroup
}

// OpenUDPSocket is UDPEndpoint for a socket that will be closed.
func OpenUDPSocket(logger *slog.Logger, bind netip.AddrPort, mode objproto.EndpointMode) (*UDPSocket, error) {
	sess := objproto.NewEndpoint(logger, mode)
	return attachUDP(sess, logger, bind, sess.GetSenderChannel())
}

// LocalPort is the port the socket is bound to, which bind may have left to the
// OS.
func (u *UDPSocket) LocalPort() uint16 {
	return uint16(u.conn.LocalAddr().(*net.UDPAddr).Port)
}

// Close ends every connection on the socket, closes it, and returns once
// nothing reads or writes it any more. What is still queued is not sent.
func (u *UDPSocket) Close() error {
	_ = u.raw.Close()
	err := u.conn.Close()
	u.loops.Wait()
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// UDPEndpointEx attaches a UDP socket bound at bind (see UDPEndpoint) to sess.
func UDPEndpointEx(sess objproto.RawEndpoint, logger *slog.Logger, bind netip.AddrPort, sendTo <-chan *objproto.PacketData) (objproto.Endpoint, error) {
	if _, err := attachUDP(sess, logger, bind, sendTo); err != nil {
		return nil, err
	}
	return sess, nil
}

func attachUDP(sess objproto.RawEndpoint, logger *slog.Logger, bind netip.AddrPort, sendTo <-chan *objproto.PacketData) (*UDPSocket, error) {
	udpConn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(bind))
	if err != nil {
		logger.Error("failed to listen on udp", slog.String("bind", bind.String()), slog.String("error", err.Error()))
		return nil, err
	}
	if err := tunePMTUDProbe(udpConn); err != nil {
		logger.Debug("pmtud probe-mode tuning skipped", slog.String("error", err.Error()))
	}
	if err := udpConn.SetReadBuffer(udpReadBufferBytes); err != nil {
		logger.Debug("could not enlarge the udp receive buffer; the kernel default applies",
			slog.Int("wanted", udpReadBufferBytes), slog.String("error", err.Error()))
	}

	u := &UDPSocket{Endpoint: sess, raw: sess, conn: udpConn}
	u.loops.Go(func() {
		for {
			var pkt *objproto.PacketData
			ok := true
			select {
			case pkt, ok = <-sendTo: // while packets wait, cheaper than the select below
			default:
				select {
				case <-sess.Done():
					return
				case pkt, ok = <-sendTo:
				}
			}
			if !ok {
				return
			}
			select {
			case <-sess.Done(): // closed, with packets still queued
				return
			default:
			}
			if pkt.To.Transport != "udp" {
				logger.Error("unsupported transport for udp session", slog.String("transport", pkt.To.Transport))
				continue
			}
			_, err := udpConn.WriteToUDP(pkt.Data, &net.UDPAddr{
				IP:   pkt.To.Addr.Addr().AsSlice(),
				Port: int(pkt.To.Addr.Port()),
			})
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				if isMessageTooBig(err) {
					// Dropped, and NOT reported upward: this must not reach
					// CannotSend, which closes the connection. The upper layer
					// runs its own PLPMTUD and will conclude the same thing
					// from the probe going unacknowledged (trsf's PROBE_TIMER),
					// just a round trip later than the kernel already knows it.
					//
					// Handing the size verdict up instead is not the obvious
					// win it looks like, because "EMSGSIZE" is not one fact.
					// Probe-mode Linux (IP_PMTUDISC_PROBE) ignores the path-MTU
					// cache, so it raises this ONLY above the local interface
					// MTU; Windows and Darwin/FreeBSD have no probe mode and
					// set the bare DF bit, so their kernels' own path-MTU
					// knowledge is in play as well. The same probe size can
					// therefore fail locally on one host and go out on the
					// wire from another, which would make the estimate depend
					// on the sender's OS. And on the path this discovery
					// exists FOR -- a tunnel narrower than the interface, say
					// a 1280-byte one -- Linux raises nothing at all, so the
					// timeout path has to work regardless.
					logger.Debug("udp packet size too large, cannot send", slog.String("to", pkt.To.String()), slog.Int("size", len(pkt.Data)))
					continue
				}
				if pkt.Kind == packet.PacketKind_PathCheck {
					// Sent to find out whether the address can be reached.
					logger.Debug("path check not sent", slog.String("to", pkt.To.String()), slog.String("error", err.Error()))
					continue
				}
				logger.Error("failed to send udp packet", slog.String("to", pkt.To.String()), slog.String("error", err.Error()))
				sess.CannotSend(pkt)
			}
		}
	})

	u.loops.Go(func() { readLoop(udpConn, sess, logger) })
	return u, nil
}
