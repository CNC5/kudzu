package link

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// OpenConnectParams holds an openconnect:// link's fields beyond the
// endpoint.
type OpenConnectParams struct {
	// Hostname is the server's name (TLS and the URL openconnect asks);
	// the link's Host is where it dials, which an address= overrides.
	Hostname   string
	Path       string
	Protocol   string
	Group      string
	ServerCert string
	Password   string
}

// openconnectProtocols are openconnect's --protocol values.
var openconnectProtocols = map[string]bool{
	"anyconnect": true, "gp": true, "nc": true, "pulse": true, "f5": true, "fortinet": true, "array": true,
}

// parseOpenConnect decodes
// openconnect://[user:pass@]host[:port][/path]?protocol=&group=&servercert=&address=
// (oc:// alike): an ocserv/AnyConnect server or another openconnect speaks.
func parseOpenConnect(raw string) (*ProxyLink, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse url: %w", err)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("openconnect link without a server")
	}
	port := 443
	if u.Port() != "" {
		if port, err = strconv.Atoi(u.Port()); err != nil || port <= 0 || port > 65535 {
			return nil, fmt.Errorf("openconnect port %q", u.Port())
		}
	}
	q := u.Query()
	oc := &OpenConnectParams{
		Hostname:   u.Hostname(),
		Path:       strings.Trim(u.Path, "/"),
		Protocol:   q.Get("protocol"),
		Group:      q.Get("group"),
		ServerCert: q.Get("servercert"),
	}
	if oc.Protocol == "" {
		oc.Protocol = "anyconnect"
	}
	if !openconnectProtocols[oc.Protocol] {
		return nil, fmt.Errorf("openconnect protocol %q", oc.Protocol)
	}
	l := &ProxyLink{Protocol: "openconnect", Host: oc.Hostname, Port: port, OpenConnect: oc}
	if a := q.Get("address"); a != "" {
		l.Host = a
	}
	if u.User != nil {
		l.User = u.User.Username()
		oc.Password, _ = u.User.Password()
	}
	return l, nil
}
