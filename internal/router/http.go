package router

import (
	"bufio"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"
)

// ServeHTTP accepts HTTP proxy clients on ln until the router closes: CONNECT
// tunnels, and absolute-URI requests forwarded one per connection, through the
// target via.
func (r *Router) ServeHTTP(ln net.Listener, via string) error {
	if err := r.addCloser(ln); err != nil {
		return err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go r.httpProxy(c, via)
		}
	}()
	return nil
}

func (r *Router) httpProxy(c net.Conn, via string) {
	defer recoverFlow("http", c)
	c.SetDeadline(time.Now().Add(dialTimeout))
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		c.Close()
		return
	}
	connect := req.Method == http.MethodConnect
	var dst Addr
	if connect {
		dst, err = splitAddr(req.Host, "443")
	} else if req.URL.IsAbs() && req.URL.Scheme == "http" {
		dst, err = splitAddr(req.URL.Host, "80")
	} else {
		httpError(c, http.StatusBadRequest)
		return
	}
	if err != nil {
		httpError(c, http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	up, err := r.Dial(ctx, User, via, dst)
	cancel()
	if err != nil {
		slog.Debug("http proxy dial failed", "dst", dst.String(), "err", err)
		httpError(c, http.StatusBadGateway)
		return
	}
	c.SetDeadline(time.Time{})

	if connect {
		c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		pipe(&bufConn{Conn: c, r: br}, up)
		return
	}
	// Forward this one request in origin form; the connection then carries
	// its response and closes, so a keep-alive client reconnects (and is
	// routed again) for the next.
	for k := range req.Header {
		if strings.HasPrefix(strings.ToLower(k), "proxy-") {
			req.Header.Del(k)
		}
	}
	req.Header.Set("Connection", "close")
	req.RequestURI = ""
	if err := req.Write(up); err != nil {
		up.Close()
		c.Close()
		return
	}
	pipe(&bufConn{Conn: c, r: br}, up)
}

func httpError(c net.Conn, code int) {
	fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", code, http.StatusText(code))
	c.Close()
}
