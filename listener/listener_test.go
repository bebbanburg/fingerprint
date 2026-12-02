package listener

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func testCert(t *testing.T) tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func TestListenerAdmit(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := New(inner, &tls.Config{Certificates: []tls.Certificate{testCert(t)}})
	var refuse atomic.Bool
	var lastOpen atomic.Int64
	l.Admit = func(ip netip.Addr, open int) bool {
		lastOpen.Store(int64(open))
		return !refuse.Load()
	}
	defer l.Close()
	conns := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			conns <- c
			go func() { b := make([]byte, 1); c.Read(b) }() // drive the handshake
		}
	}()
	dial := func() (*tls.Conn, error) {
		return tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", inner.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	}
	c1, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	s1 := <-conns
	c2, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	<-conns
	if lastOpen.Load() != 1 {
		t.Fatalf("second connection should see 1 open, saw %d", lastOpen.Load())
	}
	s1.Close()
	c1.Close()
	time.Sleep(50 * time.Millisecond)
	c3, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	<-conns
	if lastOpen.Load() != 1 {
		t.Fatalf("closed connection not released: open=%d", lastOpen.Load())
	}
	refuse.Store(true)
	if _, err := dial(); err == nil {
		t.Fatal("refused client completed a TLS handshake")
	}
	c2.Close()
	c3.Close()
}

func TestClientKey(t *testing.T) {
	if ClientKey(netip.MustParseAddr("2001:db8:1:2:3::4")) != "2001:db8:1:2::/64" || ClientKey(netip.MustParseAddr("::ffff:1.2.3.4")) != "1.2.3.4" {
		t.Fatal("client key")
	}
}

func TestListenerKeyTells(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := New(inner, &tls.Config{Certificates: []tls.Certificate{testCert(t)}})
	defer l.Close()
	for _, c := range []struct {
		curves []tls.CurveID
		shared bool
	}{{nil, true}, {[]tls.CurveID{tls.X25519}, false}} {
		done := make(chan *TLSInfo, 1)
		go func() {
			s, err := l.Accept()
			if err != nil {
				return
			}
			s.Read(make([]byte, 1))
			done <- s.(*Conn).State().TLS()
		}()
		tc, err := tls.Dial("tcp", inner.Addr().String(), &tls.Config{InsecureSkipVerify: true, CurvePreferences: c.curves})
		if err != nil {
			t.Fatal(err)
		}
		tc.Write([]byte("x"))
		info := <-done
		tc.Close()
		if info == nil || info.Keys.SharedX25519 != c.shared {
			t.Fatalf("curves %v: %+v", c.curves, info)
		}
	}
}
