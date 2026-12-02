package tcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

type Signature struct {
	Engine   string
	Sig      string
	Label    string
	OS       string
	Tool     bool
	Specific bool
}

func OSFamily(name string) string {
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "windows"), n == "win":
		return "windows"
	case strings.Contains(n, "android"), strings.Contains(n, "linux"), strings.Contains(n, "chrome os"), strings.Contains(n, "chromeos"):
		return "linux"
	case strings.Contains(n, "mac os"), strings.Contains(n, "macos"), strings.Contains(n, "ios"), strings.Contains(n, "apple"), strings.Contains(n, "darwin"):
		return "apple"
	case strings.Contains(n, "bsd"):
		return "bsd"
	case n == "":
		return ""
	}
	return "other"
}

func ParseP0f(body []byte) ([]Signature, error) {
	var out []Signature
	section, label := "", ""
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" || strings.HasPrefix(ln, ";") {
			continue
		}
		if strings.HasPrefix(ln, "[") {
			section = ln
			continue
		}
		if section != "[tcp:request]" {
			continue
		}
		k, v, ok := strings.Cut(ln, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "label":
			label = v
		case "sig":
			if _, err := parseP0fSig(v); err != nil {
				continue
			}
			f := strings.SplitN(label, ":", 4)
			s := Signature{Engine: "p0f", Sig: v, Label: label}
			if len(f) == 4 {
				s.Specific = f[0] == "s"
				s.Tool = f[1] == "!"
				if !s.Tool {
					switch f[1] {
					case "win":
						s.OS = "windows"
					default:
						s.OS = OSFamily(f[2])
					}
				}
			}
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no [tcp:request] signatures")
	}
	return out, sc.Err()
}

func ParseSatori(body []byte) ([]Signature, error) {
	var in []struct {
		Name    string `json:"name"`
		OSName  string `json:"os_name"`
		OSClass string `json:"os_class"`
		Tests   []struct {
			Match string `json:"matchtype"`
			Flag  string `json:"tcpflag"`
			Sig   string `json:"tcpsig"`
		} `json:"tests"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, err
	}
	var out []Signature
	for _, e := range in {
		label := e.OSName
		if label == "" {
			label = e.Name
		}
		for _, t := range e.Tests {
			if t.Flag != "S" || t.Match != "exact" || strings.Count(t.Sig, ":") != 5 {
				continue
			}
			out = append(out, Signature{Engine: "satori", Sig: t.Sig, Label: label,
				OS: OSFamily(e.OSClass + " " + e.OSName), Specific: true})
		}
	}
	return out, nil
}

type p0fSig struct {
	ver      string
	ittl     int
	olen     int
	mss      int
	wsKind   string
	wsVal    int
	scale    int
	olayout  string
	quirks   map[string]bool
	pclassNZ int
}

func parseP0fSig(s string) (p0fSig, error) {
	f := strings.Split(s, ":")
	if len(f) != 8 {
		return p0fSig{}, fmt.Errorf("p0f sig: %d fields", len(f))
	}
	var p p0fSig
	p.ver = f[0]
	ittl, err := strconv.Atoi(strings.TrimRight(strings.Split(f[1], "+")[0], "-"))
	if err != nil {
		return p, err
	}
	p.ittl = ittl
	if p.olen, err = strconv.Atoi(f[2]); err != nil {
		return p, err
	}
	p.mss = -1
	if f[3] != "*" {
		if p.mss, err = strconv.Atoi(f[3]); err != nil {
			return p, err
		}
	}
	ws, sc, _ := strings.Cut(f[4], ",")
	switch {
	case ws == "*":
		p.wsKind = "*"
	case strings.HasPrefix(ws, "mss*"):
		p.wsKind, p.wsVal = "mss", atoi(ws[4:])
	case strings.HasPrefix(ws, "mtu*"):
		p.wsKind, p.wsVal = "mtu", atoi(ws[4:])
	case strings.HasPrefix(ws, "%"):
		p.wsKind, p.wsVal = "mod", atoi(ws[1:])
	default:
		p.wsKind, p.wsVal = "=", atoi(ws)
	}
	p.scale = -1
	if sc != "*" && sc != "" {
		p.scale = atoi(sc)
	}
	p.olayout = f[5]
	p.quirks = map[string]bool{}
	for _, q := range strings.Split(f[6], ",") {
		if q != "" {
			p.quirks[q] = true
		}
	}
	switch f[7] {
	case "0":
		p.pclassNZ = 0
	case "+":
		p.pclassNZ = 1
	default:
		p.pclassNZ = -1
	}
	return p, nil
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

func (p p0fSig) match(s *SYN, layout string, quirks map[string]bool) bool {
	if p.ver != "*" && p.ver != strconv.Itoa(s.IPVer) {
		return false
	}
	if s.TTL > p.ittl || p.ittl-s.TTL > 35 {
		return false
	}
	if p.olen != s.IPOptLen || p.olayout != layout {
		return false
	}
	if p.mss >= 0 && p.mss != s.MSS {
		return false
	}
	if p.scale >= 0 && p.scale != max(s.WScale, 0) { // absent option = scale 0
		return false
	}
	switch p.wsKind {
	case "=":
		if s.Window != p.wsVal {
			return false
		}
	case "mss":
		if s.MSS <= 0 || s.Window != s.MSS*p.wsVal {
			return false
		}
	case "mtu":
		hdr := 40
		if s.IPVer == 6 {
			hdr = 60
		}
		if s.MSS <= 0 || s.Window != (s.MSS+hdr)*p.wsVal {
			return false
		}
	case "mod":
		if p.wsVal == 0 || s.Window%p.wsVal != 0 {
			return false
		}
	}
	if len(p.quirks) != len(quirks) {
		return false
	}
	for q := range p.quirks {
		if !quirks[q] {
			return false
		}
	}
	if p.pclassNZ == 0 && s.Payload != 0 || p.pclassNZ == 1 && s.Payload == 0 {
		return false
	}
	return true
}

type Match struct {
	JA4T   string `json:"ja4t"`
	TTL    int    `json:"ttl"`
	Hops   int    `json:"hops"`
	OS     string `json:"os,omitempty"`
	Label  string `json:"label,omitempty"`
	Engine string `json:"engine,omitempty"`
	Tool   bool   `json:"tool,omitempty"`
}

type Index struct {
	p0f []struct {
		s Signature
		p p0fSig
	}
	satori map[string]Signature
	n      int
}

func NewIndex(sigs []Signature) *Index {
	x := &Index{satori: map[string]Signature{}}
	for _, s := range sigs {
		switch s.Engine {
		case "p0f":
			p, err := parseP0fSig(s.Sig)
			if err != nil {
				continue
			}
			x.p0f = append(x.p0f, struct {
				s Signature
				p p0fSig
			}{s, p})
		case "satori":
			if _, dup := x.satori[s.Sig]; !dup {
				x.satori[s.Sig] = s
			}
		}
		x.n++
	}
	return x
}

func (x *Index) Len() int {
	if x == nil {
		return 0
	}
	return x.n
}

func (x *Index) Classify(s *SYN) Match {
	m := Match{JA4T: s.JA4T(), TTL: s.TTL, Hops: s.Hops()}
	if x == nil {
		return m
	}
	layout, quirks := s.P0fLayout(), s.P0fQuirks()
	var generic *Signature
	for i := range x.p0f {
		e := &x.p0f[i]
		if !e.p.match(s, layout, quirks) {
			continue
		}
		if e.s.Specific || e.s.Tool {
			m.OS, m.Label, m.Engine, m.Tool = e.s.OS, e.s.Label, "p0f", e.s.Tool
			return m
		}
		if generic == nil {
			generic = &e.s
		}
	}
	for _, ittl := range []int{s.ITTL(), 60} {
		for _, df := range []bool{true, false} {
			sig := s.SatoriSig(ittl)
			if !df {
				parts := strings.Split(sig, ":")
				parts[2] = "*"
				sig = strings.Join(parts, ":")
			}
			if e, ok := x.satori[sig]; ok && e.OS != "" {
				m.OS, m.Label, m.Engine = e.OS, e.Label, "satori"
				return m
			}
		}
	}
	if generic != nil {
		m.OS, m.Label, m.Engine = generic.OS, generic.Label, "p0f"
	}
	return m
}
