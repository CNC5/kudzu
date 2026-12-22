package link

import (
	"net/url"
	"strconv"
	"strings"
)

// URI is a proxy link split the way a CoreConfig's link template reads it.
// When the link is not a URL (a vmess:// or tt:// body, say), only Scheme,
// Body, Name and Raw are set.
type URI struct {
	Scheme   string
	User     string
	Password string
	Host     string
	// Port is 0 without one; HasPort tells an explicit 0 from none.
	Port    int
	HasPort bool
	Path    string
	// Query has every value of a key; Q its first.
	Query url.Values
	Q     map[string]string
	// Body is everything after "://" up to the #fragment.
	Body string
	// Name is the #fragment, unescaped.
	Name string
	// Raw is the link as given.
	Raw string
}

// ParseURI splits raw. ok is false when raw has no scheme.
func ParseURI(raw string) (u *URI, ok bool) {
	raw = strings.TrimSpace(raw)
	u = &URI{Raw: raw, Query: url.Values{}, Q: map[string]string{}}
	rest := raw
	if i := strings.LastIndex(rest, "#"); i >= 0 {
		u.Name, _ = url.PathUnescape(rest[i+1:])
		rest = rest[:i]
	}
	scheme, body, found := strings.Cut(rest, "://")
	if !found || scheme == "" {
		return u, false
	}
	u.Scheme, u.Body = scheme, body
	pu, err := url.Parse(rest)
	if err != nil {
		return u, true
	}
	if pu.User != nil {
		u.User = pu.User.Username()
		u.Password, _ = pu.User.Password()
	}
	u.Host = pu.Hostname()
	if p := pu.Port(); p != "" {
		u.Port, _ = strconv.Atoi(p)
		u.HasPort = true
	}
	u.Path = pu.Path
	u.Query = pu.Query()
	for k, v := range u.Query {
		if len(v) > 0 {
			u.Q[k] = v[0]
		}
	}
	return u, true
}
