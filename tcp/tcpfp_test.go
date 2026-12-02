package tcp

import (
	"encoding/binary"
	"testing"
)

func syn4(ttl uint8, ipid uint16, df bool, window uint16, opts []byte) []byte {
	for len(opts)%4 != 0 {
		opts = append(opts, 0)
	}
	ip := make([]byte, 20)
	ip[0] = 0x45
	tcpLen := 20 + len(opts)
	binary.BigEndian.PutUint16(ip[2:], uint16(20+tcpLen))
	binary.BigEndian.PutUint16(ip[4:], ipid)
	if df {
		binary.BigEndian.PutUint16(ip[6:], 0x4000)
	}
	ip[8], ip[9] = ttl, 6
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint32(tcp[4:], 0x12345678) // seq
	tcp[12] = byte(tcpLen/4) << 4
	tcp[13] = 0x02 // SYN
	binary.BigEndian.PutUint16(tcp[14:], window)
	return append(append(ip, tcp...), opts...)
}

var (
	// Linux 5.x/6.x: mss 1460, sok, ts, nop, ws 7; window 64240 (mss*44).
	linuxOpts = []byte{2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7}
	// Windows 10/11: mss 1460, nop, ws 8, nop, nop, sok; window 64240.
	winOpts = []byte{2, 4, 0x05, 0xb4, 1, 3, 3, 8, 1, 1, 4, 2}
	// Nmap SYN scan: mss 1460 only, window 1024, no DF.
	nmapOpts = []byte{2, 4, 0x05, 0xb4}
)

const testP0f = `
[tcp:request]
label = g:unix:Linux:2.2.x-3.x
sig   = *:64:0:*:*,*:mss,sok,ts,nop,ws:df,id+:0
label = g:win:Windows:NT kernel
sig   = *:128:0:*:*,*:mss,nop,nop,sok:df,id+:0
sig   = *:128:0:*:*,*:mss,nop,ws,nop,nop,sok:df,id+:0
label = s:!:NMap:SYN scan
sys   = @unix
sig   = *:64-:0:1460:1024,0:mss::0
[http:request]
label = s:!:Firefox:2.x
sig   = *:Host,User-Agent::Firefox/
`

func index(t *testing.T) *Index {
	sigs, err := ParseP0f([]byte(testP0f))
	if err != nil {
		t.Fatal(err)
	}
	if len(sigs) != 4 {
		t.Fatalf("want 4 tcp:request sigs (http section ignored), got %d", len(sigs))
	}
	x := &Index{satori: map[string]Signature{}}
	for _, s := range sigs {
		p, err := parseP0fSig(s.Sig)
		if err != nil {
			t.Fatalf("%s: %v", s.Sig, err)
		}
		x.p0f = append(x.p0f, struct {
			s Signature
			p p0fSig
		}{s, p})
	}
	return x
}

func TestClassify(t *testing.T) {
	x := index(t)
	cases := []struct {
		name   string
		pkt    []byte
		os     string
		tool   bool
		ja4t   string
		satori string
	}{
		{"linux", syn4(52, 0x1234, true, 64240, linuxOpts), "linux", false, "64240_2-4-8-1-3_1460_7", "64240:64:1:60:M1460,S,T,N,W7:."},
		{"windows", syn4(117, 0x4321, true, 64240, winOpts), "windows", false, "64240_2-1-3-1-1-4_1460_8", "64240:128:1:52:M1460,N,W8,N,N,S:."},
		{"nmap", syn4(49, 0x1111, false, 1024, nmapOpts), "", true, "1024_2_1460_00", "1024:64:0:44:M1460:."},
	}
	for _, c := range cases {
		s, err := Parse(c.pkt)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		m := x.Classify(s)
		if m.OS != c.os || m.Tool != c.tool {
			t.Errorf("%s: got os=%q tool=%v label=%q (layout %s quirks %v)", c.name, m.OS, m.Tool, m.Label, s.P0fLayout(), s.P0fQuirks())
		}
		if m.JA4T != c.ja4t {
			t.Errorf("%s: JA4T %s want %s", c.name, m.JA4T, c.ja4t)
		}
		if got := s.SatoriSig(s.ITTL()); got != c.satori {
			t.Errorf("%s: satori %s want %s", c.name, got, c.satori)
		}
	}
}

func TestSatoriMatch(t *testing.T) {
	sigs, err := ParseSatori([]byte(`[{"name":"Windows 10","os_name":"Windows 10","os_class":"Windows","tests":[
	 {"weight":"5","matchtype":"exact","tcpflag":"S","tcpsig":"64240:128:1:52:M1460,N,W8,N,N,S:."},
	 {"weight":"5","matchtype":"exact","tcpflag":"SA","tcpsig":"65535:128:1:52:M1460,N,W8,N,N,S:."}]}]`))
	if err != nil || len(sigs) != 1 {
		t.Fatalf("parse: %v %d", err, len(sigs))
	}
	x := &Index{satori: map[string]Signature{sigs[0].Sig: sigs[0]}}
	s, _ := Parse(syn4(120, 7, true, 64240, winOpts))
	if m := x.Classify(s); m.OS != "windows" || m.Engine != "satori" {
		t.Fatalf("satori classify: %+v", m)
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	for _, b := range [][]byte{nil, {0x45}, make([]byte, 30), {0x75, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}} {
		if _, err := Parse(b); err == nil {
			t.Errorf("accepted %x", b)
		}
	}
}
