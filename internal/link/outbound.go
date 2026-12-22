package link

// Outbound is a link as a typed outbound resource, in the vocabulary of the
// CoreConfig whose link template parsed it: the outbound type a core must
// declare, its settings, and the security it dials with. A core that
// declares the same type takes the same settings.
type Outbound struct {
	Type     string
	Settings map[string]any
	// Security is "" (none) or a security type the core declares (tls,
	// reality); SecuritySettings are that security type's settings.
	Security         string
	SecuritySettings map[string]any
}
