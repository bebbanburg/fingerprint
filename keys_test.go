package fingerprint

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"net"
	"testing"
)

// Go's own client sends X25519MLKEM768 and X25519 shares from one X25519 key.
func goClientHello(t *testing.T) []byte {
	t.Helper()
	c, s := net.Pipe()
	go tls.Client(c, &tls.Config{ServerName: "a.test", InsecureSkipVerify: true}).Handshake()
	defer c.Close()
	defer s.Close()
	var stream []byte
	buf := make([]byte, 4096)
	for {
		n, err := s.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		stream = append(stream, buf[:n]...)
		if m := ClientHelloMsg(stream); m != nil {
			return stream
		}
	}
}

func TestGoClientSharesX25519(t *testing.T) {
	stream := goClientHello(t)
	kt, err := ParseKeyTells(ClientHelloMsg(stream))
	if err != nil || !kt.SharedX25519 {
		t.Fatalf("%+v %v", kt, err)
	}
	// The same hello split into two records.
	msg := ClientHelloMsg(stream)
	split := append(record(msg[:100]), record(msg[100:])...)
	if got := ClientHelloMsg(split); !bytes.Equal(got, msg) {
		t.Fatal("split records not joined")
	}
	if ClientHelloMsg(split[:len(split)-1]) != nil {
		t.Fatal("incomplete hello returned")
	}
}

// Every length residue: "4 + a<<16 | b<<8 | c" once dropped the 4.
func TestClientHelloMsgLengths(t *testing.T) {
	for pad := range 16 {
		h := hello(ext(0x0015, make([]byte, pad)))
		if got := ClientHelloMsg(record(h)); !bytes.Equal(got, h) {
			t.Fatalf("pad %d: got %d bytes, want %d", pad, len(got), len(h))
		}
	}
}

func record(b []byte) []byte {
	return append([]byte{22, 3, 1, byte(len(b) >> 8), byte(len(b))}, b...)
}

func vec16(b ...[]byte) []byte {
	j := bytes.Join(b, nil)
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(j))), j...)
}

func ext(typ uint16, body []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, typ), vec16(body)...)
}

func share(g uint16, k []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, g), vec16(k)...)
}

func hello(exts ...[]byte) []byte {
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0)                            // session id
	body = append(body, vec16([]byte{0x13, 0x01})...) // ciphers
	body = append(body, 1, 0)                         // compression
	body = append(body, vec16(exts...)...)
	return append([]byte{1, 0, byte(len(body) >> 8), byte(len(body))}, body...)
}

func echOuter(enc []byte) []byte {
	b := []byte{0, 0, 1, 0, 1, 42}
	b = append(b, vec16(enc)...)
	return append(b, vec16(make([]byte, 144))...)
}

func TestKeyTells(t *testing.T) {
	key, _ := ecdh.X25519().GenerateKey(rand.Reader)
	pub := key.PublicKey().Bytes()
	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	mlkem := make([]byte, 1184)
	bad := bytes.Clone(pub)
	bad[31] |= 0x80
	p := append([]byte{0xed}, bytes.Repeat([]byte{0xff}, 30)...)
	p = append(p, 0x7f)

	for _, c := range []struct {
		name          string
		exts          [][]byte
		shared, split bool
		echBad        bool
		hybrid        uint16
	}{
		{"BoringSSL: two keys", [][]byte{ext(extKeyShare, vec16(share(0x0a0a, []byte{0}), share(groupX25519MLKEM, append(mlkem, other.PublicKey().Bytes()...)), share(groupX25519, pub)))}, false, true, false, groupX25519MLKEM},
		{"uTLS: one key", [][]byte{ext(extKeyShare, vec16(share(groupX25519MLKEM, append(mlkem, pub...)), share(groupX25519, pub)))}, true, false, false, groupX25519MLKEM},
		{"Kyber draft order", [][]byte{ext(extKeyShare, vec16(share(groupX25519Kyber, append(bytes.Clone(pub), mlkem...)), share(groupX25519, pub)))}, true, false, false, groupX25519Kyber},
		{"hybrid only", [][]byte{ext(extKeyShare, vec16(share(groupX25519MLKEM, append(mlkem, pub...))))}, false, false, false, groupX25519MLKEM},
		{"short hybrid share", [][]byte{ext(extKeyShare, vec16(share(groupX25519MLKEM, pub), share(groupX25519, pub)))}, false, false, false, 0},
		{"X25519 only", [][]byte{ext(extKeyShare, vec16(share(groupX25519, pub)))}, false, false, false, 0},
		{"valid GREASE ECH", [][]byte{ext(extECH, echOuter(pub))}, false, false, false, 0},
		{"top bit set", [][]byte{ext(extECH, echOuter(bad))}, false, false, true, 0},
		{"zero enc", [][]byte{ext(extECH, echOuter(make([]byte, 32)))}, false, false, true, 0},
		{"enc = p", [][]byte{ext(extECH, echOuter(p))}, false, false, true, 0},
		{"inner ECH ignored", [][]byte{ext(extECH, []byte{1})}, false, false, false, 0},
	} {
		kt, err := ParseKeyTells(hello(c.exts...))
		if err != nil || kt.SharedX25519 != c.shared || kt.SplitX25519 != c.split || kt.ECHEncBad != c.echBad || kt.Hybrid != c.hybrid {
			t.Errorf("%s: %+v %v", c.name, kt, err)
		}
	}
	if kt, _ := ParseKeyTells(ClientHelloMsg(goClientHello(t))); kt.Hybrid != groupX25519MLKEM {
		t.Errorf("Go client hybrid = %#x", kt.Hybrid)
	}
	if kt, _ := ParseKeyTells(hello(ext(extECH, echOuter(pub)))); !bytes.Equal(kt.ECHEnc, pub) {
		t.Error("enc not returned")
	}
	for _, b := range [][]byte{nil, {1, 0, 0}, hello()[:20], hello(ext(extKeyShare, []byte{0, 9, 0}))} {
		if _, err := ParseKeyTells(b); err == nil && len(b) < 40 {
			t.Errorf("%x parsed", b)
		}
	}
}

func FuzzParseKeyTells(f *testing.F) {
	f.Add(hello(ext(extKeyShare, vec16(share(groupX25519, make([]byte, 32)))), ext(extECH, echOuter(make([]byte, 32)))))
	f.Fuzz(func(t *testing.T, b []byte) {
		ParseKeyTells(b)
		ClientHelloMsg(b)
	})
}
