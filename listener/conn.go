// Package listener hands out already-decrypted connections, so the http.Server must enable UnencryptedHTTP2.
package listener

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bebbanburg/fingerprint"
	"github.com/bebbanburg/fingerprint/tcp"
)

type TLSInfo struct {
	JA4     fingerprint.JA4      `json:"ja4"`
	ALPN    string               `json:"alpn"`
	SNI     string               `json:"sni"`
	Version uint16               `json:"version"`
	Keys    fingerprint.KeyTells `json:"keys"`

	Handshake time.Duration `json:"handshake"`
	// A SOCKS or CONNECT proxy ends TCP but not TLS, so Handshake far exceeds TCPRTT (Linux only).
	TCPRTT time.Duration `json:"tcp_rtt"`
}

type State struct {
	Remote netip.AddrPort
	tls    atomic.Pointer[TLSInfo]
	http   atomic.Pointer[fingerprint.HTTP]
	follow atomic.Pointer[[]string]
	syn    *tcp.SYN // set at accept, immutable
	accept time.Time

	TCPMatch atomic.Pointer[tcp.Match]
}

func (s *State) SYN() *tcp.SYN { return s.syn }

func (s *State) TLS() *TLSInfo { return s.tls.Load() }

func (s *State) HTTP() *fingerprint.HTTP { return s.http.Load() }

// FollowedOrder is the header order of the latest HTTP/2 request on this
// connection to the listener's FollowPath, or nil.
func (s *State) FollowedOrder() []string {
	if p := s.follow.Load(); p != nil {
		return *p
	}
	return nil
}

type ctxKey struct{}

func WithState(ctx context.Context, c net.Conn) context.Context {
	if cc, ok := c.(*Conn); ok {
		return context.WithValue(ctx, ctxKey{}, cc.st)
	}
	return ctx
}

func FromContext(ctx context.Context) *State {
	s, _ := ctx.Value(ctxKey{}).(*State)
	return s
}

// Lets GetConfigForClient find the connection it fingerprints via ClientHelloInfo.Conn.
type helloConn struct {
	net.Conn
	ja4  fingerprint.JA4
	sni  string
	keys fingerprint.KeyTells
	raw  []byte // the stream up to the ClientHello, which ClientHelloInfo lacks
	done bool
}

// Holds a ClientHello with any post-quantum key share.
const maxHello = 32 << 10

func (h *helloConn) Read(b []byte) (int, error) {
	n, err := h.Conn.Read(b)
	if !h.done && len(h.raw)+n <= maxHello {
		h.raw = append(h.raw, b[:n]...)
	}
	return n, err
}

// Accept never blocks on client I/O: the handshake runs on first Read, under
// the deadlines the http.Server sets.
type Listener struct {
	net.Listener
	cfg *tls.Config

	// Admit runs before any TLS work, so banned clients cost almost nothing.
	Admit func(ip netip.Addr, open int) bool

	// HTTP/2 requests to this path prefix get their header order recorded
	// (State.FollowedOrder); "" = only the first request is fingerprinted.
	FollowPath string

	mu    sync.Mutex
	open  map[string]int
	hsSem chan struct{}
}

// Beyond this, new connections are shed: handshakes are the expensive part of a flood.
const MaxHandshakes = 1024

// IPv6 by /64: one subscriber gets a whole /64.
func ClientKey(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.Is6() {
		if p, err := ip.Prefix(64); err == nil {
			return p.String()
		}
	}
	return ip.String()
}

func (l *Listener) SetSessionTicketKeys(keys [][32]byte) { l.cfg.SetSessionTicketKeys(keys) }

func (l *Listener) release(key string) {
	l.mu.Lock()
	if l.open[key]--; l.open[key] <= 0 {
		delete(l.open, key)
	}
	l.mu.Unlock()
}

func New(inner net.Listener, cfg *tls.Config) *Listener {
	c := cfg.Clone()
	orig := c.GetConfigForClient
	c.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if hc, ok := h.Conn.(*helloConn); ok {
			hc.ja4 = fingerprint.Compute(fingerprint.HelloFromInfo(h))
			hc.sni = h.ServerName
			hc.keys, _ = fingerprint.ParseKeyTells(fingerprint.ClientHelloMsg(hc.raw))
			hc.keys.ECHEnc = nil
			hc.raw, hc.done = nil, true
		}
		if orig != nil {
			return orig(h)
		}
		return nil, nil
	}
	if len(c.NextProtos) == 0 {
		c.NextProtos = []string{"h2", "http/1.1"}
	}
	return &Listener{Listener: inner, cfg: c, open: map[string]int{}, hsSem: make(chan struct{}, MaxHandshakes)}
}

// Bounds the handshake plus the first request head; lifted once the head
// arrives unless the http.Server has set its own deadline by then.
const HandshakeTimeout = 10 * time.Second

func (l *Listener) Accept() (net.Conn, error) {
	for {
		raw, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		st := &State{accept: time.Now()}
		if ap, err := netip.ParseAddrPort(raw.RemoteAddr().String()); err == nil {
			st.Remote = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		}
		key := ClientKey(st.Remote.Addr())
		l.mu.Lock()
		open := l.open[key]
		l.mu.Unlock()
		if l.Admit != nil && st.Remote.IsValid() && !l.Admit(st.Remote.Addr(), open) {
			_ = raw.Close()
			continue
		}
		l.mu.Lock()
		l.open[key]++
		l.mu.Unlock()
		return l.wrap(raw, st, key), nil
	}
}

func (l *Listener) wrap(raw net.Conn, st *State, key string) net.Conn {
	if b := savedSYN(raw); b != nil {
		if syn, err := tcp.Parse(b); err == nil {
			st.syn = syn
		}
	}
	_ = raw.SetDeadline(time.Now().Add(HandshakeTimeout))
	hc := &helloConn{Conn: raw}
	sn := &fingerprint.Sniffer{FollowPath: l.FollowPath}
	if l.FollowPath != "" {
		sn.OnFollow = func(order []string) { st.follow.Store(&order) }
	}
	return &Conn{tc: tls.Server(hc, l.cfg), hc: hc, st: st, sn: sn, l: l, key: key}
}

// Conn hides ConnectionState so net/http treats it as plain and serves h2 via
// UnencryptedHTTP2; its single reader means the sniffer needs no lock.
type Conn struct {
	tc *tls.Conn
	hc *helloConn
	st *State
	hs bool
	sn *fingerprint.Sniffer

	l      *Listener
	key    string
	closed sync.Once

	dmu       sync.Mutex
	userRead  bool
	userWrite bool
}

func (c *Conn) State() *State { return c.st }

func (c *Conn) Read(p []byte) (int, error) {
	if !c.hs {
		if c.l != nil {
			select {
			case c.l.hsSem <- struct{}{}:
			default:
				return 0, errShed
			}
		}
		err := c.tc.HandshakeContext(context.Background())
		if c.l != nil {
			<-c.l.hsSem
		}
		if err != nil {
			return 0, err
		}
		cs := c.tc.ConnectionState()
		c.st.tls.Store(&TLSInfo{JA4: c.hc.ja4, ALPN: cs.NegotiatedProtocol, SNI: c.hc.sni, Version: cs.Version, Keys: c.hc.keys,
			Handshake: time.Since(c.st.accept), TCPRTT: tcpRTT(c.hc.Conn)})
		c.hs = true
	}
	n, err := c.tc.Read(p)
	if n > 0 && c.sn != nil {
		if r, done := c.sn.Feed(p[:n]); done {
			if r != nil {
				c.st.http.Store(r)
				c.liftHandshakeDeadline()
			}
			if !c.sn.Following() {
				c.sn = nil
			}
		}
	}
	return n, err
}

func (c *Conn) liftHandshakeDeadline() {
	c.dmu.Lock()
	defer c.dmu.Unlock()
	if !c.userRead {
		_ = c.tc.SetReadDeadline(time.Time{})
	}
	if !c.userWrite {
		_ = c.tc.SetWriteDeadline(time.Time{})
	}
}

func (c *Conn) Write(p []byte) (int, error) { return c.tc.Write(p) }
func (c *Conn) Close() error {
	c.closed.Do(func() {
		if c.l != nil {
			c.l.release(c.key)
		}
	})
	return c.tc.Close()
}

var errShed = errors.New("listener: too many concurrent TLS handshakes")

func (c *Conn) LocalAddr() net.Addr  { return c.tc.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr { return c.tc.RemoteAddr() }

func (c *Conn) SetDeadline(t time.Time) error {
	c.dmu.Lock()
	defer c.dmu.Unlock()
	c.userRead, c.userWrite = true, true
	return c.tc.SetDeadline(t)
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.dmu.Lock()
	defer c.dmu.Unlock()
	c.userRead = true
	return c.tc.SetReadDeadline(t)
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.dmu.Lock()
	defer c.dmu.Unlock()
	c.userWrite = true
	return c.tc.SetWriteDeadline(t)
}
