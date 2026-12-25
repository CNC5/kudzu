package diag

import (
	"strings"
	"testing"
	"time"

	"kudzu/internal/router"
)

// A snapshot keeps the structured evidence, caps flows and probes, and
// names neither the host's address nor the server's.
func TestSnapshot(t *testing.T) {
	ev := Evidence{Trigger: "stall", Hop: 1, Hops: 2,
		Local:   &LocalEvidence{Checked: true, Iface: "wlan0", Src: "192.168.1.23", Gateway: "192.168.1.1", GatewayRTT: 1500 * time.Microsecond},
		Server:  &ServerEvidence{Addr: "203.0.113.9:443", Via: 0, TCP: OK, TLSReal: Reset, TLSBenign: OK},
		Prefix:  []ProbeResult{{OK: true, Stage: StageDone, TTFB: 80 * time.Millisecond}, {Stage: StageTLS, Outcome: Reset}},
		Signals: map[string]int{"tls": 2}}
	for i := 0; i < 40; i++ {
		ev.Flows = append(ev.Flows, router.Flow{Up: int64(i), Down: 16 << 10, Dur: time.Second})
	}
	s := SnapshotOf(ev)
	if len(s.Flows) != snapshotFlows || s.Flows[len(s.Flows)-1].Up != 39 {
		t.Fatalf("flows: %d, last %+v", len(s.Flows), s.Flows[len(s.Flows)-1])
	}
	j := s.JSON()
	for _, leak := range []string{"192.168.1.23", "203.0.113.9"} {
		if strings.Contains(j, leak) {
			t.Errorf("snapshot names %s: %s", leak, j)
		}
	}
	back, err := ParseSnapshot(j)
	if err != nil {
		t.Fatal(err)
	}
	if back.Trigger != "stall" || back.Server.TLSReal != Reset || back.Prefix[1].Stage != StageTLS || back.Local.GatewayRTTms != 1.5 || back.Signals["tls"] != 2 {
		t.Fatalf("round trip: %+v", back)
	}
}
