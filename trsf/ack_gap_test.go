package trsf

import (
	"fmt"
	"log/slog"
	"math/rand"
	"slices"
	"testing"
	"time"

	"github.com/on-keyday/objtrsf/trsf/congestion"
	"github.com/on-keyday/objtrsf/trsf/mtu"
	"github.com/on-keyday/objtrsf/trsf/wire"
)

// decodeACKs reads ACK packets as the peer does, from their bytes. Reading the
// struct back instead once hid that no ACK of two ranges could be encoded.
func decodeACKs(t *testing.T, packets [][]byte) [][]Range {
	t.Helper()
	var out [][]Range
	for _, b := range packets {
		var pkt wire.StreamAppPacket
		if err := pkt.DecodeExact(b); err != nil {
			t.Fatalf("decode %x: %v", b, err)
		}
		r, _, err := ParseTransferACK(pkt.StreamAck())
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func TestTrackerRecordsEveryPacket(t *testing.T) {
	const ack = 1000 // added to a number that arrives as an ACK
	for _, tc := range []struct {
		in   []uint64
		want []Range
	}{
		{[]uint64{1, 2, 3}, []Range{{1, 4}}},
		{[]uint64{1, 3}, []Range{{1, 2}, {3, 4}}},
		{[]uint64{1, 3, 4, 8}, []Range{{1, 2}, {3, 5}, {8, 9}}},
		{[]uint64{5, 7, 6, 8}, []Range{{5, 9}}},
		{[]uint64{3, 1}, []Range{{1, 2}, {3, 4}}},
		{[]uint64{1, 3, 3, 1}, []Range{{1, 2}, {3, 4}}},
		{[]uint64{1, 2 + ack, 3}, []Range{{1, 4}}},                  // no gap where an ACK was
		{[]uint64{1, 2 + ack, 5 + ack}, []Range{{1, 2}}},            // nothing above the last data
		{[]uint64{1, 4, 3 + ack, 5 + ack}, []Range{{1, 2}, {3, 5}}}, // cut inside a range
		{[]uint64{1 + ack, 2 + ack}, nil},                           // an ACK asks for none
	} {
		p := NewPacketNumTracker()
		for _, n := range tc.in {
			if n > ack {
				p.InsertSeen(n - ack)
			} else {
				p.InsertUnacked(n)
			}
		}
		got, _ := p.GenerateACK()
		if !slices.Equal(got, tc.want) {
			t.Errorf("%v: got %v, want %v", tc.in, got, tc.want)
		}
		if again, _ := p.GenerateACK(); again != nil {
			t.Errorf("%v: acknowledged twice: %v", tc.in, again)
		}
	}
}

func TestSeenPacketWakesNobody(t *testing.T) {
	p := NewPacketNumTracker()
	for pn := uint64(1); pn < 100; pn += 2 {
		p.InsertSeen(pn)
	}
	if len(p.unackedRanges) != 0 {
		t.Errorf("%d ranges kept for an ACK that nothing will cause", len(p.unackedRanges))
	}
	select {
	case <-p.NotifyReceive():
		t.Error("an ACK asked for an ACK")
	default:
	}
	p.InsertUnacked(100)
	select {
	case <-p.NotifyReceive():
	default:
		t.Error("data asked for no ACK")
	}
}

func TestEncodeACKs(t *testing.T) {
	var many []Range
	for i := uint64(0); i < 150; i++ {
		many = append(many, Range{1<<40 + i*10, 1<<40 + i*10 + 3})
	}
	for _, tc := range []struct {
		name    string
		in      []Range
		packets int
	}{
		{"one range", []Range{{1, 4}}, 1},
		{"gap of two", []Range{{1, 2}, {4, 5}}, 1},
		{"three ranges", []Range{{0, 10}, {20, 50}, {60, 100}}, 1},
		{"gap of one", []Range{{1, 2}, {3, 4}}, 2},
		{"gaps of one and more", []Range{{1, 2}, {5, 6}, {7, 9}, {20, 30}}, 2},
		{"more than fit", many, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			packets, err := encodeACKs(tc.in, time.Millisecond)
			if err != nil {
				t.Fatal(err)
			}
			if len(packets) != tc.packets {
				t.Errorf("%d packets, want %d", len(packets), tc.packets)
			}
			for _, b := range packets {
				if len(b)+fixedOverhead > DefaultInitialMTU {
					t.Errorf("a packet of %d bytes does not fit", len(b))
				}
			}
			if got := slices.Concat(decodeACKs(t, packets)...); !slices.Equal(got, tc.in) {
				t.Errorf("read back %v, want %v", got, tc.in)
			}
		})
	}
}

// Whatever arrives, in whatever order and between whatever ACKs, is taken out
// of the sender's books, and only that. Losing a received packet here halves
// the congestion window for nothing.
func TestEveryReceivedPacketIsAcknowledged(t *testing.T) {
	for seed := int64(0); seed < 200; seed++ {
		rng := rand.New(rand.NewSource(seed))
		logger := slog.New(slog.DiscardHandler)
		rtt := congestion.NewRTTStats(333 * time.Millisecond)
		tracker := mtu.NewMTUTracker(DefaultInitialMTU, DefaultMaxMTU, time.Minute)
		sender := NewSentPacketHandler(logger, rtt, congestion.NewNewReno(tracker, rtt, logger))
		receiver := NewPacketNumTracker()

		type packet struct {
			pn   uint64
			data bool
		}
		now := time.Now()
		var arriving []packet
		unacked := map[uint64]bool{}
		for pn := uint64(1); pn <= 60; pn++ {
			data := rng.Intn(3) > 0
			if data {
				sender.OnSent(&SentPacket{PacketNumber: pn, PacketSize: 100, SentTime: now,
					PathEvidence: true, Retransmittable: true,
					OnACK: func(time.Time) { delete(unacked, pn) }, OnLost: func(time.Time) {}})
				unacked[pn] = true
			}
			if rng.Intn(10) > 0 { // else lost on the way
				arriving = append(arriving, packet{pn, data})
			}
		}
		for i := range arriving { // a little out of order
			j := min(i+rng.Intn(3), len(arriving)-1)
			arriving[i], arriving[j] = arriving[j], arriving[i]
		}
		want := map[uint64]bool{}
		for pn := range unacked {
			want[pn] = true
		}
		for i, p := range arriving {
			if p.data {
				receiver.InsertUnacked(p.pn)
				delete(want, p.pn)
			} else {
				receiver.InsertSeen(p.pn)
			}
			if rng.Intn(6) > 0 && i < len(arriving)-1 {
				continue
			}
			ranges, held := receiver.GenerateACK()
			packets, err := encodeACKs(ranges, held)
			if err != nil {
				t.Fatalf("seed %d: %v: %v", seed, ranges, err)
			}
			for _, r := range decodeACKs(t, packets) {
				if err := sender.ReceiveACK(now.Add(time.Microsecond), r, 0); err != nil {
					t.Fatalf("seed %d: %v", seed, err)
				}
			}
		}
		if fmt.Sprint(unacked) != fmt.Sprint(want) {
			t.Fatalf("seed %d: still unacknowledged %v, want only what was lost %v", seed, unacked, want)
		}
	}
}
