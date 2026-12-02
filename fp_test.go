package fingerprint

import (
	"bytes"
	"math/rand/v2"
	"strings"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// Values from FoxIO technical_details/JA4.md "Example".
func specHello() Hello {
	return Hello{
		Versions:   []uint16{0x0a0a, 0x0304, 0x0303},
		Ciphers:    []uint16{0x1a1a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035},
		Extensions: []uint16{0x2a2a, 0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015},
		SigAlgs:    []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601},
		ALPN:       []string{"h2", "http/1.1"},
	}
}

func TestJA4SpecExample(t *testing.T) {
	got := Compute(specHello())
	if want := "t13d1516h2_8daaf6152771_e5627efa2ab1"; got.Full != want {
		t.Fatalf("JA4 = %s, want %s", got.Full, want)
	}
	wantRaw := "t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01_0403,0804,0401,0503,0805,0501,0806,0601"
	if got.Raw != wantRaw {
		t.Fatalf("JA4_r = %s", got.Raw)
	}
}

func TestJA4StableIgnoresResumption(t *testing.T) {
	fresh := specHello()
	resumed := specHello()
	resumed.Extensions = append(append([]uint16{}, resumed.Extensions...), extPSK, extEarlyData)
	a, b := Compute(fresh), Compute(resumed)
	if a.Full == b.Full {
		t.Fatal("full JA4 should differ on resumption")
	}
	// padding (0x0015) is in the spec example, so compare stable forms only.
	if a.Stable != b.Stable {
		t.Fatalf("stable JA4 differs: %s vs %s", a.Stable, b.Stable)
	}
}

func TestJA4Edges(t *testing.T) {
	cases := []struct {
		alpn []string
		want string
	}{
		{nil, "00"},
		{[]string{"h"}, "hh"},
		{[]string{"http/1.1"}, "h1"},
		{[]string{"\xab\xcd"}, "ad"},
	}
	for _, c := range cases {
		if got := alpnCode(c.alpn); got != c.want {
			t.Errorf("alpn %q = %s want %s", c.alpn, got, c.want)
		}
	}
	empty := Compute(Hello{Versions: []uint16{0x0303}})
	if empty.Full != "t12i000000_000000000000_000000000000" {
		t.Errorf("empty hello = %s", empty.Full)
	}
}

func chromeLikeH2(t *testing.T) []byte {
	var buf bytes.Buffer
	buf.WriteString(h2Preface)
	fr := http2.NewFramer(&buf, nil)
	fr.WriteSettings(
		http2.Setting{ID: 1, Val: 65536}, http2.Setting{ID: 2, Val: 0},
		http2.Setting{ID: 4, Val: 6291456}, http2.Setting{ID: 6, Val: 262144})
	fr.WriteWindowUpdate(0, 15663105)
	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	for _, f := range [][2]string{{":method", "GET"}, {":authority", "x"}, {":scheme", "https"}, {":path", "/"}, {"sec-ch-ua", "x"}, {"user-agent", "y"}} {
		enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]})
	}
	fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: hb.Bytes(), EndHeaders: true, EndStream: true,
		Priority: http2.PriorityParam{Weight: 255, Exclusive: true}})
	return buf.Bytes()
}

func TestSnifferH2ByteAtATime(t *testing.T) {
	data := chromeLikeH2(t)
	var s Sniffer
	var res *HTTP
	for i := range data {
		if r, done := s.Feed(data[i : i+1]); done {
			res = r
			break
		}
	}
	if res == nil {
		t.Fatal("no result")
	}
	want := "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"
	if res.Akamai != want || res.Partial {
		t.Fatalf("akamai = %q partial=%v", res.Akamai, res.Partial)
	}
	if len(res.HeaderOrder) != 2 || res.HeaderOrder[0] != "sec-ch-ua" {
		t.Fatalf("header order = %v", res.HeaderOrder)
	}
	if res.HeadersPrio != "1:0:256" { // exclusive, depends on 0, weight 255+1 (Chrome)
		t.Fatalf("headers priority = %q", res.HeadersPrio)
	}
}

func TestSnifferH1(t *testing.T) {
	var s Sniffer
	r, done := s.Feed([]byte("GET / HTTP/1.1\r\nHost: x\r\nUser-Agent: curl/8\r\nAccept: */*\r\n\r\n"))
	if !done || r.Proto != "h1" || len(r.HeaderOrder) != 3 || r.HeaderOrder[1] != "user-agent" {
		t.Fatalf("got %+v", r)
	}
}

func TestSnifferGarbageBounded(t *testing.T) {
	var s Sniffer
	big := bytes.Repeat([]byte("A"), maxSniff+10)
	if r, done := s.Feed(big); !done || !r.Partial {
		t.Fatal("oversized input must finish as partial")
	}
}

// Known JA3 vector (salesforce/ja3 README example string).
func TestJA3(t *testing.T) {
	h := Hello{
		HasSupportedVersions: false,
		Versions:             []uint16{0x0303},
		Ciphers:              []uint16{0x0a0a, 4865, 4866},
		Extensions:           []uint16{0x1a1a, 0, 23, 65281, 10, 11},
		Curves:               []uint16{0x2a2a, 29, 23, 24},
		Points:               []uint8{0},
	}
	s, _ := JA3(h)
	if want := "771,4865-4866,0-23-65281-10-11,29-23-24,0"; s != want {
		t.Fatalf("JA3 string %q want %q", s, want)
	}
}

func TestFromRaw(t *testing.T) {
	want := Compute(specHello())
	full, stable, err := FromRaw(want.Raw)
	if err != nil {
		t.Fatal(err)
	}
	if full != want.Full || stable != want.Stable {
		t.Fatalf("FromRaw: %s / %s, want %s / %s", full, stable, want.Full, want.Stable)
	}

	if f, _, err := FromRaw("t13d3110_002f,0035_000a,000d_0403"); err != nil || f[:10] != "t13d311000" {
		t.Fatalf("repair: %s %v", f, err)
	}
}

func TestH2GreaseStripped(t *testing.T) {
	if got := NormalizeAkamai("1:65536;2:0;4:6291456;6:262144;60010:637|15663105|0|m,a,s,p"); got != "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p" {
		t.Fatalf("normalize: %s", got)
	}
	var buf bytes.Buffer
	buf.WriteString(h2Preface)
	fr := http2.NewFramer(&buf, nil)
	fr.WriteSettings(http2.Setting{ID: 1, Val: 65536}, http2.Setting{ID: 0x2a4a, Val: 229}, http2.Setting{ID: 4, Val: 6291456})
	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	for _, f := range [][2]string{{":method", "GET"}, {":authority", "x"}, {":scheme", "https"}, {":path", "/"}} {
		enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]})
	}
	fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: hb.Bytes(), EndHeaders: true, EndStream: true})
	var s Sniffer
	r, _ := s.Feed(buf.Bytes())
	if r == nil || r.Akamai != "1:65536;4:6291456|00|0|m,a,s,p" {
		t.Fatalf("sniffer kept GREASE: %+v", r)
	}
}

// Resuming, Firefox swaps session_ticket (0x0023) for PSK (0x0029); Chrome keeps 0x0023 and adds 0x0029.
func TestStableAcrossResumption(t *testing.T) {
	mk := func(exts ...uint16) Hello {
		return Hello{Versions: []uint16{0x0304, 0x0303}, Ciphers: []uint16{0x1301, 0x1303, 0x1302, 0xc02b},
			Extensions: exts, SigAlgs: []uint16{0x0403, 0x0804}, ALPN: []string{"h2", "http/1.1"}}
	}
	ffFresh := mk(0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005, 0x0022, 0x0012, 0x0033, 0x002b, 0x000d, 0x002d, 0x001c, 0x001b, 0xfe0d)
	ffResumed := mk(0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0010, 0x0005, 0x0022, 0x0012, 0x0033, 0x002b, 0x000d, 0x002d, 0x001c, 0x001b, 0xfe0d, 0x0029)
	a, b := Compute(ffFresh), Compute(ffResumed)
	if a.Stable != b.Stable {
		t.Fatalf("firefox fresh %s vs resumed %s", a.Stable, b.Stable)
	}
	if a.Full == b.Full {
		t.Fatal("full JA4 should still differ (spec)")
	}
	full, stable, err := FromRaw(b.Raw)
	if err != nil || full != b.Full || stable != b.Stable {
		t.Fatalf("FromRaw disagrees: %s %s %v", full, stable, err)
	}
	crFresh := mk(0x0000, 0x0005, 0x002b, 0x000b, 0x002d, 0x0010, 0x0012, 0x001b, 0x44cd, 0x0023, 0x0017, 0x000d, 0x000a, 0xff01, 0xfe0d, 0x0033)
	crResumed := mk(0x0000, 0x000d, 0x000b, 0x0017, 0x0005, 0x0012, 0x0010, 0x0023, 0x002b, 0x002d, 0xfe0d, 0x000a, 0x0033, 0xff01, 0x44cd, 0x001b, 0x0029)
	if Compute(crFresh).Stable != Compute(crResumed).Stable {
		t.Fatal("chrome fresh vs resumed")
	}
}

// Later requests share the connection's HPACK table, arrive in arbitrary
// chunks, and are separated by DATA frames larger than any read.
func TestSnifferFollowsLaterRequests(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString(h2Preface)
	fr := http2.NewFramer(&buf, nil)
	fr.WriteSettings(http2.Setting{ID: 1, Val: 65536})
	fr.WriteWindowUpdate(0, 15663105)
	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	write := func(sid uint32, fields [][2]string, split bool) {
		hb.Reset()
		for _, f := range fields {
			enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]})
		}
		b := append([]byte(nil), hb.Bytes()...)
		if !split {
			fr.WriteHeaders(http2.HeadersFrameParam{StreamID: sid, BlockFragment: b, EndHeaders: true, PadLength: 3})
			return
		}
		fr.WriteHeaders(http2.HeadersFrameParam{StreamID: sid, BlockFragment: b[:len(b)/2]})
		fr.WriteContinuation(sid, true, b[len(b)/2:])
	}
	common := [][2]string{{"user-agent", "x"}, {"accept-language", "en"}, {"cookie", strings.Repeat("c", 300)}}
	write(1, append([][2]string{{":method", "GET"}, {":authority", "a"}, {":scheme", "https"}, {":path", "/"}}, common...), false)
	firstEnd := buf.Len()
	fr.WriteData(1, true, make([]byte, 10000))
	post := append([][2]string{{":method", "POST"}, {":authority", "a"}, {":scheme", "https"}, {":path", "/.bebbanburg/verify"},
		{"content-length", "2"}, {"content-type", "application/json"}}, common...)
	write(3, post, true)
	fr.WriteData(3, true, []byte("{}"))
	write(5, append([][2]string{{":method", "GET"}, {":authority", "a"}, {":scheme", "https"}, {":path", "/other"}}, common...), false)
	write(7, post, false) // now mostly indexed from the dynamic table

	rnd := rand.New(rand.NewPCG(1, 2))
	for range 50 {
		var got [][]string
		s := &Sniffer{FollowPath: "/.bebbanburg/verify", OnFollow: func(o []string) { got = append(got, o) }}
		b := buf.Bytes()
		var first *HTTP
		for len(b) > 0 {
			n := min(1+rnd.IntN(700), len(b))
			if r, done := s.Feed(b[:n]); done && r != nil {
				first = r
			}
			b = b[n:]
		}
		if first == nil || strings.Join(first.HeaderOrder, ",") != "user-agent,accept-language,cookie" {
			t.Fatalf("first request: %+v", first)
		}
		want := "content-length,content-type,user-agent,accept-language,cookie"
		if len(got) != 2 || strings.Join(got[0], ",") != want || strings.Join(got[1], ",") != want {
			t.Fatalf("followed: %v", got)
		}
		if !s.Following() {
			t.Fatal("stopped following")
		}
	}

	s := &Sniffer{FollowPath: "/x", OnFollow: func([]string) {}}
	if r, done := s.Feed(buf.Bytes()[:firstEnd]); !done || r == nil || !s.Following() {
		t.Fatal("first request not read")
	}
	s.Feed([]byte{0, 0, 1, 0x9, 0x4, 0, 0, 0, 9, 0})
	if s.Following() {
		t.Fatal("CONTINUATION without HEADERS must stop following")
	}
}

func TestSnifferRequestType(t *testing.T) {
	var s Sniffer
	r, _ := s.Feed([]byte("GET / HTTP/1.1\r\nHost: x\r\nSec-Purpose: prefetch\r\nSec-Fetch-Mode: Navigate\r\nSec-Fetch-Dest: document\r\n\r\n"))
	if r == nil || r.FetchMode != "navigate" || r.FetchDest != "document" || !r.Prefetch {
		t.Fatalf("got %+v", r)
	}
	var s2 Sniffer
	r, _ = s2.Feed([]byte("GET / HTTP/1.1\r\nHost: x\r\nSec-Fetch-Dest: iframe\r\n\r\n"))
	if r == nil || r.FetchDest != "iframe" || r.Prefetch {
		t.Fatalf("got %+v", r)
	}
}
