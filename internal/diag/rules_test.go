package diag

import (
	"strings"
	"testing"
	"time"

	"kudzu/internal/router"
)

func yes() *bool { b := true; return &b }
func no() *bool  { b := false; return &b }

// healthyLocal is a working wired uplink with a live gateway.
func healthyLocal() *LocalEvidence {
	return &LocalEvidence{Checked: true, Iface: "eth0", Gateway: "192.168.1.1", Oper: "up", Carrier: yes(),
		Quality: -1, Neigh: "REACHABLE", GatewayProbe: OK, GatewayRTT: 2 * time.Millisecond}
}

func frozenSet(n int, down int64) []router.Flow {
	var fl []router.Flow
	for i := 0; i < n; i++ {
		fl = append(fl, router.Flow{Up: 900, Down: down + int64(i*512), Unanswered: 120, Idle: 10 * time.Second, Dur: 12 * time.Second})
	}
	return fl
}

func silent(n int) []router.Flow {
	var fl []router.Flow
	for i := 0; i < n; i++ {
		fl = append(fl, router.Flow{Up: 517, Unanswered: 517, Idle: 5 * time.Second, Dur: 5 * time.Second})
	}
	return fl
}

func TestAnalyze(t *testing.T) {
	controlOK := &ControlEvidence{TCP: []Outcome{OK, OK}, TLS: OK}
	cases := []struct {
		name string
		ev   Evidence
		want Cause
		hop  int
		conf Confidence
	}{
		{"no route", Evidence{Local: &LocalEvidence{Checked: true, NoRoute: true}}, NoRoute, -1, High},
		{"cable out", Evidence{Local: &LocalEvidence{Checked: true, Iface: "eth0", Oper: "down"}}, LinkDown, -1, High},
		{"no carrier", Evidence{Local: &LocalEvidence{Checked: true, Iface: "eth0", Oper: "up", Carrier: no()}}, LinkDown, -1, High},
		{"wifi not associated", Evidence{Local: &LocalEvidence{Checked: true, Iface: "wlan0", Wireless: true, Oper: "dormant"}}, LinkDown, -1, High},
		{"router dead", Evidence{Local: &LocalEvidence{Checked: true, Iface: "wlan0", Wireless: true, Oper: "up",
			Gateway: "192.168.1.1", Neigh: "FAILED", GatewayProbe: Unreachable}}, GatewayUnreachable, -1, High},
		{"router dead, passive", Evidence{Local: &LocalEvidence{Checked: true, Iface: "wlan0", Oper: "up",
			Gateway: "192.168.1.1", Neigh: "INCOMPLETE"}}, GatewayUnreachable, -1, Medium},
		{"router hangs", Evidence{Local: &LocalEvidence{Checked: true, Iface: "eth0", Oper: "up",
			Gateway: "192.168.1.1", Neigh: "REACHABLE", GatewayProbe: Timeout}}, GatewayUnreachable, -1, Medium},
		{"isp down", Evidence{Local: healthyLocal(), Control: &ControlEvidence{TCP: []Outcome{Timeout, Timeout}, TLS: Timeout}}, UpstreamDown, -1, High},
		{"local dns", Evidence{Local: func() *LocalEvidence { l := healthyLocal(); l.DNS = DNS; return l }(), Control: controlOK}, LocalDNS, -1, High},
		{"server refused", Evidence{Local: healthyLocal(), Control: controlOK, Server: &ServerEvidence{Via: -1, TCP: Refused}}, ServerRefused, 0, High},
		{"server blackholed", Evidence{Local: healthyLocal(), Control: controlOK, Server: &ServerEvidence{Via: -1, TCP: Timeout}}, ServerUnreachable, 0, High},
		{"sni filter", Evidence{Local: healthyLocal(), Control: controlOK,
			Server: &ServerEvidence{Via: -1, TCP: OK, TLSReal: Reset, TLSBenign: OK}}, DPISNIFilter, 0, High},
		{"sni block page", Evidence{Local: healthyLocal(), Control: controlOK,
			Server: &ServerEvidence{Via: -1, TCP: OK, TLSReal: Bogus, TLSBenign: Alert}}, DPISNIFilter, 0, High},
		{"tls block", Evidence{Local: healthyLocal(), Control: controlOK,
			Server: &ServerEvidence{Via: -1, TCP: OK, TLSReal: Timeout, TLSBenign: Timeout}}, DPITLSBlock, 0, Medium},
		{"protocol detected", Evidence{Hop: 0, Trigger: "rst", Local: healthyLocal(), Control: controlOK,
			Server: &ServerEvidence{Via: -1, TCP: OK, TLSReal: OK, TLSBenign: OK}, Flows: silent(4)}, DPIProtocol, 0, Medium},
		{"volume cutoff", Evidence{Local: healthyLocal(), Flows: frozenSet(4, 16<<10)}, DPIVolumeCutoff, 0, Medium},
		{"auth", Evidence{Hop: 1, Signals: map[string]int{"auth": 2}}, AuthRejected, 1, High},
		{"crash", Evidence{Hop: 0, Trigger: "unit-exits", UnitExits: 3}, CoreCrash, 0, High},
		{"exit egress", Evidence{Hop: 1, Hops: 2, Prefix: []ProbeResult{{OK: true}},
			Exit: []ProbeResult{{Dest: "a", SOCKSCode: 4}, {Dest: "b", SOCKSCode: 5}}}, ExitEgress, 1, Medium},
		{"hop 1 unreachable through hop 0", Evidence{Hop: 1, Hops: 2,
			Server: &ServerEvidence{Via: 0, TCP: OK, TLSReal: EOF, TLSBenign: EOF}}, ServerUnreachable, 1, Low},
		{"hop 1 sni through hop 0", Evidence{Hop: 1, Hops: 2,
			Server: &ServerEvidence{Via: 0, TCP: OK, TLSReal: Reset, TLSBenign: OK}}, DPISNIFilter, 1, Medium},
		{"udp server, core says timeout", Evidence{Server: &ServerEvidence{Via: -1, UDP: true},
			Signals: map[string]int{"timeout": 3}}, ServerUnreachable, 0, Low},
		{"nothing known", Evidence{}, Unknown, 0, Low},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := Analyze(c.ev)
			if d.Cause != c.want || d.Hop != c.hop || d.Confidence != c.conf {
				t.Errorf("got %s hop %d (%s), want %s hop %d (%s)\n%v", d.Cause, d.Hop, d.Confidence, c.want, c.hop, c.conf, d.Evidence)
			}
		})
	}
}

// Keep-alive flows idle after their answer are not a cut-off beside a flow
// that carried far more; frozen ones far apart in size are not one budget.
func TestNoFalseCutoff(t *testing.T) {
	now := time.Now()
	idle := []router.Flow{{End: now, Up: 3 << 10, Down: 2 << 20, Idle: 30 * time.Second, Dur: 50 * time.Second}}
	for i := 0; i < 6; i++ {
		idle = append(idle, router.Flow{End: now, Up: 800, Down: 20 << 10, Idle: 60 * time.Second, Dur: 61 * time.Second})
	}
	if d := Analyze(Evidence{Flows: idle}); d.Cause == DPIVolumeCutoff {
		t.Error("idle keep-alives read as a cut-off")
	}
	spread := []router.Flow{
		{Up: 1, Down: 5 << 10, Unanswered: 1, Idle: 5 * time.Second, Dur: 6 * time.Second},
		{Up: 1, Down: 20 << 10, Unanswered: 1, Idle: 5 * time.Second, Dur: 9 * time.Second},
		{Up: 1, Down: 60 << 10, Unanswered: 1, Idle: 5 * time.Second, Dur: 7 * time.Second},
	}
	if d := Analyze(Evidence{Flows: spread}); d.Cause == DPIVolumeCutoff {
		t.Error("unrelated sizes read as a cut-off")
	}
}

func TestDescribeHidesServerAddress(t *testing.T) {
	d := Analyze(Evidence{Local: healthyLocal(), Server: &ServerEvidence{Addr: "203.0.113.9:443", Via: -1, TCP: Timeout}})
	if d.Addr != "203.0.113.9:443" {
		t.Errorf("addr = %q", d.Addr)
	}
	for _, e := range d.Evidence {
		if strings.Contains(e, "203.0.113.9") {
			t.Errorf("evidence names the server: %q", e)
		}
	}
}

func TestCauseNames(t *testing.T) {
	for i, n := range Causes() {
		c, ok := ParseCause(n)
		if !ok || int(c) != i || c.String() != n {
			t.Errorf("%d %s", i, n)
		}
	}
	if !GatewayUnreachable.Local() || !UpstreamDown.Local() || DPISNIFilter.Local() {
		t.Error("Local()")
	}
}

// The cut-offs the 16-20 KB freeze shows as: uploads as well as downloads,
// flows still open when diagnosed, a multiplexed tunnel freezing all its
// flows at once, and probes whose body stops.
func TestVolumeCutoffShapes(t *testing.T) {
	now := time.Now()
	reachable := &ServerEvidence{Via: -1, TCP: OK}
	var uploads, open []router.Flow
	for i := 0; i < 3; i++ {
		uploads = append(uploads, router.Flow{End: now, Up: 18<<10 + int64(i*700), Down: 300, Unanswered: 9 << 10, Idle: 20 * time.Second, Dur: 25 * time.Second})
		// Downloads frozen mid-response: the client waits, sending nothing.
		open = append(open, router.Flow{End: now, Open: true, Up: 900, Down: 15<<10 + int64(i*900), Idle: 4 * time.Second, Dur: 6 * time.Second})
	}
	// A mux tunnel: three flows of unrelated sizes go quiet within half a
	// second; one opened after gets data on the tunnel's next connection.
	mux := []router.Flow{
		{End: now, Open: true, Up: 2 << 10, Down: 3 << 10, Unanswered: 40, Idle: 10 * time.Second, Dur: 30 * time.Second},
		{End: now, Open: true, Up: 900, Down: 200 << 10, Unanswered: 40, Idle: 9800 * time.Millisecond, Dur: 20 * time.Second},
		{End: now, Open: true, Up: 70 << 10, Down: 600, Unanswered: 9 << 10, Idle: 9600 * time.Millisecond, Dur: 12 * time.Second},
	}
	later := router.Flow{End: now, Up: 800, Down: 12 << 10, Idle: time.Second, Dur: 4 * time.Second}
	stalled := []ProbeResult{
		{Dest: "a", Stage: StageBody, Outcome: Timeout, Body: 14 << 10},
		{Dest: "b", Stage: StageBody, Outcome: Timeout, Body: 17 << 10},
	}
	for name, ev := range map[string]Evidence{
		"uploads":          {Server: reachable, Flows: uploads},
		"open flows":       {Server: reachable, Flows: open},
		"tunnel freeze":    {Server: reachable, Flows: append(append([]router.Flow(nil), mux...), later)},
		"probe body stall": {Server: reachable, Hops: 1, Exit: stalled},
	} {
		if d := Analyze(ev); d.Cause != DPIVolumeCutoff || d.Confidence != Medium {
			t.Errorf("%s: %s (%s) %v", name, d.Cause, d.Confidence, d.Evidence)
		}
	}

	// A server that died freezes its flows at once too, but nothing after
	// it works; a body that stalls far past any budget is no cut-off.
	if d := Analyze(Evidence{Server: reachable, Flows: mux}); d.Cause == DPIVolumeCutoff {
		t.Errorf("a freeze nothing outlived read as a cut-off: %v", d.Evidence)
	}
	late := []ProbeResult{
		{Dest: "a", Stage: StageBody, Outcome: Timeout, Body: 500 << 10},
		{Dest: "b", Stage: StageBody, Outcome: Timeout, Body: 700 << 10},
	}
	if d := Analyze(Evidence{Server: reachable, Hops: 1, Exit: late}); d.Cause == DPIVolumeCutoff {
		t.Errorf("a late body stall read as a cut-off")
	}
	d := Analyze(Evidence{Server: reachable, Flows: append(append([]router.Flow(nil), mux...), later), Exit: stalled})
	text := strings.Join(d.Evidence, "\n")
	for _, want := range []string{"froze together", "probes froze in the body after 14-17 KB", "3 still open"} {
		if !strings.Contains(text, want) {
			t.Errorf("evidence lacks %q:\n%s", want, text)
		}
	}
}

// A probe that read past the budget since the flows froze vetoes the flow
// patterns, not probes that froze themselves.
func TestDeepProbeVetoesFlowCutoff(t *testing.T) {
	now := time.Now()
	var fl []router.Flow
	for i := 0; i < 3; i++ {
		fl = append(fl, router.Flow{End: now, Open: true, Up: 700, Down: 15<<10 + int64(i*600), Idle: 5 * time.Second, Dur: 7 * time.Second})
	}
	deep := ProbeResult{At: now, OK: true, Stage: StageDone, Body: 128 << 10}
	if d := Analyze(Evidence{Flows: fl}); d.Cause != DPIVolumeCutoff {
		t.Fatalf("frozen flows: %s", d.Cause)
	}
	d := Analyze(Evidence{Flows: fl, Exit: []ProbeResult{deep}})
	if d.Cause == DPIVolumeCutoff {
		t.Error("a deep probe did not veto the flows")
	}
	if !strings.Contains(strings.Join(d.Evidence, "\n"), "a probe read 128 KB since") {
		t.Errorf("evidence %q", d.Evidence)
	}
	stale := deep
	stale.At = now.Add(-cutoffRecent - time.Second)
	if d := Analyze(Evidence{Flows: fl, Exit: []ProbeResult{stale}}); d.Cause != DPIVolumeCutoff {
		t.Errorf("an old deep probe vetoed: %s", d.Cause)
	}
	frozen := ProbeResult{At: now, Stage: StageBody, Outcome: Timeout, Body: 16 << 10}
	if d := Analyze(Evidence{Exit: []ProbeResult{deep, frozen, frozen}}); d.Cause != DPIVolumeCutoff {
		t.Errorf("frozen probes: %s", d.Cause)
	}
}
