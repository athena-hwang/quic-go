package congestion

import (
	"sync/atomic"
	"testing"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

// TestSwitchableSender checks the tsubasa switch: Reno limits sending while the
// switch is off, and the no-op controller lifts every limit while it is on.
func TestSwitchableSender(t *testing.T) {
	noCC := new(atomic.Bool)
	s := NewSendAlgorithm(utils.NewRTTStats(), protocol.InitialPacketSize, nil, noCC)
	huge := protocol.ByteCount(1 << 30)
	if s.CanSend(huge) {
		t.Fatal("with congestion control on, a huge flight should be refused")
	}
	if w := s.GetCongestionWindow(); w == protocol.MaxByteCount {
		t.Fatal("with congestion control on, the window should be Reno's")
	}
	noCC.Store(true)
	if !s.CanSend(huge) || s.GetCongestionWindow() != protocol.MaxByteCount || !s.HasPacingBudget(0) {
		t.Fatal("with congestion control off, sending should be unlimited")
	}
	s.OnCongestionEvent(1) // loss is ignored
	if !s.CanSend(huge) {
		t.Fatal("loss should not limit the no-op controller")
	}
	noCC.Store(false)
	if s.CanSend(huge) {
		t.Fatal("switching back should restore Reno")
	}
}
