package server

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"sing-box-control/internal/core"
)

const (
	redirectHeaderLimit = 16 << 10
	redirectProbeLimit  = 128
	redirectIOTimeout   = 5 * time.Second
	tlsHandshakeRecord  = 22
)

type peekConnection struct {
	net.Conn
	reader *bufio.Reader
}

func (c *peekConnection) Read(b []byte) (int, error) { return c.reader.Read(b) }

type httpsListener struct {
	net.Listener
	tls       *tls.Config
	origin    func() string
	ready     chan net.Conn
	failed    chan error
	done      chan struct{}
	closeOnce sync.Once
}

func newHTTPSListener(listener net.Listener, config *tls.Config, origin func() string) net.Listener {
	l := &httpsListener{
		Listener: listener, tls: config, origin: origin,
		ready: make(chan net.Conn), failed: make(chan error, 1), done: make(chan struct{}),
	}
	go l.dispatch()
	return l
}

func (l *httpsListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return l.Listener.Close()
}

func (l *httpsListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ready:
		return c, nil
	case err := <-l.failed:
		return nil, err
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *httpsListener) dispatch() {
	slots := make(chan struct{}, redirectProbeLimit)
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			if transient, ok := err.(net.Error); ok && transient.Temporary() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			l.failed <- err
			return
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				l.route(c)
			}()
		default:
			_ = c.Close()
		}
	}
}

func (l *httpsListener) route(c net.Conn) {
	if err := c.SetReadDeadline(time.Now().Add(redirectIOTimeout)); err != nil {
		_ = c.Close()
		return
	}
	reader := bufio.NewReader(c)
	first, err := reader.Peek(1)
	if err != nil {
		_ = c.Close()
		return
	}
	if first[0] != tlsHandshakeRecord {
		defer c.Close()
		writeHTTPSRedirect(c, reader, l.origin)
		return
	}
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		_ = c.Close()
		return
	}
	select {
	case l.ready <- tls.Server(&peekConnection{Conn: c, reader: reader}, l.tls):
	case <-l.done:
		_ = c.Close()
	}
}

func writeHTTPSRedirect(c net.Conn, reader *bufio.Reader, origin func() string) {
	request, err := http.ReadRequest(bufio.NewReader(io.LimitReader(reader, redirectHeaderLimit)))
	if err != nil {
		return
	}
	if err := c.SetWriteDeadline(time.Now().Add(redirectIOTimeout)); err != nil {
		return
	}

	// Build the location from the configured origin. Never trust the incoming Host.
	path := "/" + strings.TrimLeft(request.URL.EscapedPath(), "/")
	if request.URL.ForceQuery || request.URL.RawQuery != "" {
		path += "?" + request.URL.RawQuery
	}
	response := &http.Response{
		StatusCode: http.StatusPermanentRedirect, ProtoMajor: 1, ProtoMinor: 1,
		Header:        http.Header{"Location": {core.URL(origin(), path)}},
		ContentLength: 0, Close: true,
	}
	if err := response.Write(c); err != nil {
		return
	}
}
