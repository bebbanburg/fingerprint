package fingerprint

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

type Hello struct {
	QUIC       bool
	Versions   []uint16
	Ciphers    []uint16
	Extensions []uint16
	SigAlgs    []uint16
	ALPN       []string

	Curves               []uint16
	Points               []uint8
	HasSupportedVersions bool
}

func HelloFromInfo(h *tls.ClientHelloInfo) Hello {
	out := Hello{
		Versions:   h.SupportedVersions,
		Ciphers:    h.CipherSuites,
		Extensions: h.Extensions,
		ALPN:       h.SupportedProtos,
		SigAlgs:    make([]uint16, len(h.SignatureSchemes)),
		Points:     h.SupportedPoints,
	}
	for _, c := range h.SupportedCurves {
		out.Curves = append(out.Curves, uint16(c))
	}
	for _, e := range h.Extensions {
		if e == 0x002b {
			out.HasSupportedVersions = true
		}
	}
	for i, s := range h.SignatureSchemes {
		out.SigAlgs[i] = uint16(s)
	}
	return out
}

const (
	extSNI       = 0x0000
	extALPN      = 0x0010
	extPadding   = 0x0015
	extPSK       = 0x0029
	extEarlyData = 0x002a
	extTicket    = 0x0023 // session_ticket: Firefox drops it when resuming
)

func unstable(e uint16) bool {
	return e == extPadding || e == extPSK || e == extEarlyData || e == extTicket
}

type JA4 struct {
	// Full is the spec JA4 (FoxIO, BSD-3).
	Full string `json:"ja4"`
	// Stable drops pre_shared_key, early_data, padding and session_ticket so a resumed
	// session matches a fresh one (Firefox swaps 0x0023 for 0x0029 when resuming).
	Stable string `json:"ja4_stable"`

	Raw string `json:"ja4_r"`

	JA3 string `json:"ja3"`
}

func Compute(h Hello) JA4 {
	exts := noGrease(h.Extensions)
	stable := make([]uint16, 0, len(exts))
	for _, e := range exts {
		if !unstable(e) {
			stable = append(stable, e)
		}
	}
	_, ja3 := JA3(h)
	return JA4{
		Full:   build(h, exts, false),
		Stable: build(h, stable, false),
		Raw:    build(h, exts, true),
		JA3:    ja3,
	}
}

func build(h Hello, exts []uint16, raw bool) string {
	ciphers := noGrease(h.Ciphers)
	proto := 't'
	if h.QUIC {
		proto = 'q'
	}
	sni := 'i'
	for _, e := range exts {
		if e == extSNI {
			sni = 'd'
			break
		}
	}
	a := fmt.Sprintf("%c%s%c%02d%02d%s", proto, version(h.Versions), sni,
		min(len(ciphers), 99), min(len(exts), 99), alpnCode(h.ALPN))

	cs := hexList(ciphers)
	sort.Strings(cs)

	var es []string
	for _, e := range exts {
		if e != extSNI && e != extALPN {
			es = append(es, hex4(e))
		}
	}
	sort.Strings(es)

	c := strings.Join(es, ",")
	if sig := hexList(noGrease(h.SigAlgs)); len(sig) > 0 {
		c += "_" + strings.Join(sig, ",")
	}

	if raw {
		return a + "_" + strings.Join(cs, ",") + "_" + c
	}
	b := "000000000000"
	if len(cs) > 0 {
		b = hash12(strings.Join(cs, ","))
	}
	cHash := "000000000000"
	if len(es) > 0 {
		cHash = hash12(c)
	}
	return a + "_" + b + "_" + cHash
}

func isGrease(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

func noGrease(in []uint16) []uint16 {
	out := make([]uint16, 0, len(in))
	for _, v := range in {
		if !isGrease(v) {
			out = append(out, v)
		}
	}
	return out
}

func version(vs []uint16) string {
	var best uint16
	for _, v := range vs {
		if !isGrease(v) && versionRank(v) > versionRank(best) {
			best = v
		}
	}
	switch best {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	case 0x0002: // SSL 2.0 as the spec writes it
		return "s2"
	case 0xfeff:
		return "d1"
	case 0xfefd:
		return "d2"
	case 0xfefc:
		return "d3"
	}
	return "00"
}

// DTLS version numbers count down.
func versionRank(v uint16) int {
	if v >= 0xfe00 {
		return int(0xffff - v)
	}
	return int(v)
}

func alpnCode(alpn []string) string {
	if len(alpn) == 0 || alpn[0] == "" {
		return "00"
	}
	v := alpn[0]
	f, l := v[0], v[len(v)-1]
	if isAlnum(f) && isAlnum(l) {
		return string([]byte{f, l})
	}
	hx := hex.EncodeToString([]byte(v))
	return string([]byte{hx[0], hx[len(hx)-1]})
}

func isAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func hex4(v uint16) string { return fmt.Sprintf("%04x", v) }

func hexList(in []uint16) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = hex4(v)
	}
	return out
}

func hash12(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}
