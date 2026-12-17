package congestion

import (
	"sync/atomic"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/qlogwriter"
)

// NewSendAlgorithm returns the Reno sender behind a switch: while *noCC is true
// it is bypassed for a no-op controller that never limits or paces sending and
// ignores loss. The switch exists so a tunnel that does its own loss recovery
// above QUIC (tsubasa carried in DATAGRAM frames) is not throttled by QUIC's
// congestion control, which otherwise collapses the datagram send rate under path
// loss and hides that loss from the tunnel -- while other connections of the
// same process (an HTTP/3 site served to probers) keep ordinary congestion
// control. noCC is read atomically on every call, so it may be flipped from any
// goroutine. This is a local patch for the tsubasa
// disguise research fork; upstream quic-go exposes no such switch.
func NewSendAlgorithm(rttStats *utils.RTTStats, initialMaxDatagramSize protocol.ByteCount, qlogger qlogwriter.Recorder, noCC *atomic.Bool) SendAlgorithm {
	return &switchableSender{cc: NewRenoSender(rttStats, initialMaxDatagramSize, qlogger), none: &noCCSender{}, noCC: noCC}
}

// switchableSender sends through cc, or through none while *noCC is set. The
// switch is meant to be thrown once, to off (a connection found to be a
// tunnel): cc is not fed while it is bypassed, so turned back on it resumes
// from the state it had, which the traffic sent meanwhile has made stale.
type switchableSender struct {
	cc   SendAlgorithm
	none *noCCSender
	noCC *atomic.Bool
}

var _ SendAlgorithm = &switchableSender{}

func (s *switchableSender) cur() SendAlgorithm {
	if s.noCC.Load() {
		return s.none
	}
	return s.cc
}

func (s *switchableSender) TimeUntilSend() monotime.Time { return s.cur().TimeUntilSend() }
func (s *switchableSender) HasPacingBudget(now monotime.Time) bool {
	return s.cur().HasPacingBudget(now)
}
func (s *switchableSender) OnPacketSent(t monotime.Time, pn protocol.PacketNumber, b protocol.ByteCount, r bool) {
	s.cur().OnPacketSent(t, pn, b, r)
}
func (s *switchableSender) CanSend(inFlight protocol.ByteCount) bool {
	return s.cur().CanSend(inFlight)
}
func (s *switchableSender) GetCongestionWindow() protocol.ByteCount {
	return s.cur().GetCongestionWindow()
}
func (s *switchableSender) MaybeExitSlowStart() { s.cur().MaybeExitSlowStart() }
func (s *switchableSender) OnPacketAcked(pn protocol.PacketNumber, prior protocol.ByteCount) {
	s.cur().OnPacketAcked(pn, prior)
}
func (s *switchableSender) OnCongestionEvent(pn protocol.PacketNumber) { s.cur().OnCongestionEvent(pn) }
func (s *switchableSender) OnSpuriousLoss(pn protocol.PacketNumber)    { s.cur().OnSpuriousLoss(pn) }

// SetMaxDatagramSize goes to cc whichever is selected, so it is right-sized
// if it is selected again; none has no use for it.
func (s *switchableSender) SetMaxDatagramSize(size protocol.ByteCount) { s.cc.SetMaxDatagramSize(size) }

// noCCSender satisfies SendAlgorithm with no congestion control: always ready to
// send, an effectively infinite window, no pacing, and loss ignored.
type noCCSender struct{}

var _ SendAlgorithm = &noCCSender{}

func (s *noCCSender) TimeUntilSend() monotime.Time                                                { return monotime.Time(0) }
func (s *noCCSender) HasPacingBudget(monotime.Time) bool                                          { return true }
func (s *noCCSender) OnPacketSent(monotime.Time, protocol.PacketNumber, protocol.ByteCount, bool) {}
func (s *noCCSender) CanSend(protocol.ByteCount) bool                                             { return true }
func (s *noCCSender) GetCongestionWindow() protocol.ByteCount                                     { return protocol.MaxByteCount }
func (s *noCCSender) MaybeExitSlowStart()                                                         {}
func (s *noCCSender) OnPacketAcked(protocol.PacketNumber, protocol.ByteCount)                     {}
func (s *noCCSender) OnCongestionEvent(protocol.PacketNumber)                                     {}
func (s *noCCSender) OnSpuriousLoss(protocol.PacketNumber)                                        {}
func (s *noCCSender) SetMaxDatagramSize(protocol.ByteCount)                                       {}
