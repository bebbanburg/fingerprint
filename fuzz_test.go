package fingerprint

import "testing"

// The sniffer sees attacker-controlled bytes: it must never panic and must
// always finish within maxSniff.
func FuzzSniffer(f *testing.F) {
	f.Add([]byte(h2Preface + "\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x01\x00\x00\x10\x00"))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	f.Add([]byte(h2Preface + "\x00\x00\x05\x01\x2c\x00\x00\x00\x01\x09\x00\x00\x00\x00"))
	f.Fuzz(func(t *testing.T, b []byte) {
		var s Sniffer
		for i := 0; i < len(b); i += 7 {
			end := min(i+7, len(b))
			if _, done := s.Feed(b[i:end]); done {
				return
			}
		}
	})
}

func FuzzFromRaw(f *testing.F) {
	f.Add("t13d1516h2_002f,0035_0005,000a_0403")
	f.Add("t13d3110_002f_000a")
	f.Fuzz(func(t *testing.T, s string) { FromRaw(s) })
}

func FuzzNormalizeAkamai(f *testing.F) {
	f.Add("1:65536;2:0;60010:637|15663105|0|m,a,s,p")
	f.Fuzz(func(t *testing.T, s string) { NormalizeAkamai(s) })
}
