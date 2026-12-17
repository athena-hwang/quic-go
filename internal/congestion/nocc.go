package congestion

import (
	"os"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/qlogwriter"
)

// NewSendAlgorithm returns the Reno sender, or — when the environment variable
// TSUBASA_QUIC_NO_CC is "1" — a no-op controller that never limits or paces
// sending and ignores loss. It exists so a tunnel that does its own loss recovery
// above QUIC (tsubasa carried in DATAGRAM frames) is not throttled by QUIC's
// congestion control, which otherwise collapses the datagram send rate under path
// loss and hides that loss from the tunnel. This is a local patch for the tsubasa
// disguise research fork; upstream quic-go exposes no such switch.
func NewSendAlgorithm(rttStats *utils.RTTStats, initialMaxDatagramSize protocol.ByteCount, qlogger qlogwriter.Recorder) SendAlgorithm {
	if os.Getenv("TSUBASA_QUIC_NO_CC") == "1" {
		return &noCCSender{maxDatagramSize: initialMaxDatagramSize}
	}
	return NewRenoSender(rttStats, initialMaxDatagramSize, qlogger)
}

// noCCSender satisfies SendAlgorithm with no congestion control: always ready to
// send, an effectively infinite window, no pacing, and loss ignored.
type noCCSender struct{ maxDatagramSize protocol.ByteCount }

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
func (s *noCCSender) SetMaxDatagramSize(size protocol.ByteCount)                                  { s.maxDatagramSize = size }
