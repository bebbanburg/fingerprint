package tcp

import "testing"

func FuzzParseSYN(f *testing.F) {
	f.Add(syn4(64, 1, true, 64240, linuxOpts))
	f.Add(syn4(128, 1, true, 64240, winOpts))
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := Parse(b)
		if err == nil {
			s.JA4T()
			s.P0fLayout()
			s.P0fQuirks()
			s.SatoriSig(s.ITTL())
		}
	})
}
