package cores

import (
	"fmt"
	"net"
	"regexp"
	"slices"

	"kudzu/internal/cores/schema"
)

// LogSignals are what a core's log line can tell fault diagnosis
// (CoreConfig diagnose.logs).
var LogSignals = []string{"auth", "tls", "reset", "timeout", "refused", "dns", "unreachable"}

// Diagnose is what fault diagnosis reads off a CoreConfig: which outbounds
// start with a TLS ClientHello (and the name in it), which reach their
// server over UDP (so a TCP check says nothing), and what the core's log
// lines mean.
type Diagnose struct {
	TLS  *DiagnoseTLS   `yaml:"tls,omitempty"`
	UDP  []DiagnoseWhen `yaml:"udp,omitempty"`
	Logs []LogSignal    `yaml:"logs,omitempty"`

	matchers []*regexp.Regexp
}

// DiagnoseTLS names the TLS outbounds: those with one of SecurityTypes
// (whose serverName role is the SNI, else a name dial address), and
// OutboundTypes, each with the settings keys holding the SNI, first
// non-empty wins.
type DiagnoseTLS struct {
	SecurityTypes []string            `yaml:"securityTypes,omitempty"`
	OutboundTypes map[string][]string `yaml:"outboundTypes,omitempty"`
}

// DiagnoseWhen matches an outbound type, when Key is set only with that
// setting at one of Values.
type DiagnoseWhen struct {
	OutboundType string   `yaml:"outboundType"`
	Key          string   `yaml:"key,omitempty"`
	Values       []string `yaml:"values,omitempty"`
}

// LogSignal raises Signal for a log line Match (a Go regexp) finds; the
// first entry matching a line wins.
type LogSignal struct {
	Match  string `yaml:"match"`
	Signal string `yaml:"signal"`
}

func (d *Diagnose) validate(s *CoreConfigSpec) error {
	if t := d.TLS; t != nil {
		for _, st := range t.SecurityTypes {
			if s.SecurityTypes[st] == nil {
				return fmt.Errorf("spec.diagnose.tls.securityTypes: %q is not one of spec.securityTypes", st)
			}
		}
		for ot, keys := range t.OutboundTypes {
			ts := s.OutboundTypes[ot]
			if ts == nil {
				return fmt.Errorf("spec.diagnose.tls.outboundTypes: %q is not one of spec.outboundTypes", ot)
			}
			if len(keys) == 0 {
				return fmt.Errorf("spec.diagnose.tls.outboundTypes.%s: name the settings holding the SNI", ot)
			}
			for _, k := range keys {
				if ts.SettingsSchema.Properties[k] == nil {
					return fmt.Errorf("spec.diagnose.tls.outboundTypes.%s: %q is not a setting", ot, k)
				}
			}
		}
	}
	for i, w := range d.UDP {
		ts := s.OutboundTypes[w.OutboundType]
		if ts == nil {
			return fmt.Errorf("spec.diagnose.udp[%d]: %q is not one of spec.outboundTypes", i, w.OutboundType)
		}
		if w.Key != "" && ts.SettingsSchema.Properties[w.Key] == nil {
			return fmt.Errorf("spec.diagnose.udp[%d]: %q is not a setting of %s", i, w.Key, w.OutboundType)
		}
		if (w.Key == "") != (len(w.Values) == 0) {
			return fmt.Errorf("spec.diagnose.udp[%d]: key and values go together", i)
		}
	}
	d.matchers = nil
	for i, l := range d.Logs {
		if !slices.Contains(LogSignals, l.Signal) {
			return fmt.Errorf("spec.diagnose.logs[%d].signal %q: want one of %v", i, l.Signal, LogSignals)
		}
		re, err := regexp.Compile(l.Match)
		if err != nil || l.Match == "" {
			return fmt.Errorf("spec.diagnose.logs[%d].match: %v", i, err)
		}
		d.matchers = append(d.matchers, re)
	}
	return nil
}

// LogSignal is the signal a line of core e's log raises, or "".
func (e *Entry) LogSignal(line string) string {
	d := e.Config.Diagnose
	if d == nil {
		return ""
	}
	for i, re := range d.matchers {
		if re.MatchString(line) {
			return d.Logs[i].Signal
		}
	}
	return ""
}

// Handshake is how the outbound reaches its server, for diagnosis: the TLS
// server name its connection opens with (empty: not TLS, or not known), and
// whether it goes over UDP.
func (p *Placed) Handshake() (sni string, udp bool) {
	d := p.Entry.Config.Diagnose
	if d == nil {
		return "", false
	}
	for _, w := range d.UDP {
		if w.OutboundType == p.Type && (w.Key == "" || slices.Contains(w.Values, str(p.settings[w.Key]))) {
			return "", true
		}
	}
	t := d.TLS
	if t == nil {
		return "", false
	}
	if p.Security != "" && slices.Contains(t.SecurityTypes, p.Security) {
		if n := schema.RoleString(p.secSchema, p.secSettings, schema.RoleServerName); n != "" {
			return n, false
		}
		if host, _ := p.Server(); net.ParseIP(host) == nil {
			return host, false
		}
		return "", false
	}
	for _, k := range t.OutboundTypes[p.Type] {
		if v := str(p.settings[k]); v != "" {
			return v, false
		}
	}
	return "", false
}
