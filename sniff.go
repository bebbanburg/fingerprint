package fingerprint

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"

	"golang.org/x/net/http2/hpack"
)

type HTTP struct {
	Proto string `json:"proto"`

	Akamai      string   `json:"akamai,omitempty"`
	PseudoOrder string   `json:"pseudo_order,omitempty"`
	HeaderOrder []string `json:"header_order"`
	// Header order and HEADERS priority differ by request type.
	FetchMode string `json:"fetch_mode,omitempty"`
	FetchDest string `json:"fetch_dest,omitempty"`
	Prefetch  bool   `json:"prefetch,omitempty"` // Sec-Purpose or Purpose sent: lower priority than a navigation
	// Kept out of Akamai so stored tuples stay comparable (Safari sends none).
	HeadersPrio string `json:"headers_prio,omitempty"`
	Partial     bool   `json:"partial,omitempty"`
}

const (
	h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	maxSniff  = 64 << 10
	maxPrios  = 32
)

type Sniffer struct {
	// On HTTP/2, keep reading after the first request and pass OnFollow the
	// header order of each later request whose :path starts with FollowPath.
	// net/http keeps no header order.
	FollowPath string
	OnFollow   func(order []string)

	buf  []byte
	off  int
	done bool

	dec       *hpack.Decoder
	following bool
	skip      int

	settings     string
	haveSettings bool
	wu           uint32
	haveWU       bool
	prios        []string
	block        []byte
	inHeaders    bool
	headersPrio  string
}

// After the first result Feed keeps returning (nil, true); keep calling it
// while Following reports true.
func (s *Sniffer) Feed(p []byte) (*HTTP, bool) {
	if s.done {
		if s.following {
			s.follow(p)
		}
		return nil, true
	}
	s.buf = append(s.buf, p...)
	if len(s.buf) > maxSniff {
		return s.finish(&HTTP{Proto: s.proto(), Partial: true})
	}
	if len(s.buf) < len(h2Preface) && strings.HasPrefix(h2Preface, string(s.buf)) {
		return nil, false
	}
	if !bytes.HasPrefix(s.buf, []byte(h2Preface)) {
		return s.feedH1()
	}
	if s.off == 0 {
		s.off = len(h2Preface)
	}
	return s.feedH2()
}

func (s *Sniffer) proto() string {
	if bytes.HasPrefix(s.buf, []byte(h2Preface)) {
		return "h2"
	}
	return "h1"
}

func (s *Sniffer) finish(f *HTTP) (*HTTP, bool) {
	s.done = true
	s.buf, s.block, s.prios = nil, nil, nil
	return f, true
}

func (s *Sniffer) feedH1() (*HTTP, bool) {
	end := bytes.Index(s.buf, []byte("\r\n\r\n"))
	if end < 0 {
		return nil, false
	}
	lines := strings.Split(string(s.buf[:end]), "\r\n")
	f := &HTTP{Proto: "h1"}
	for _, ln := range lines[1:] {
		if i := strings.IndexByte(ln, ':'); i > 0 {
			name := strings.ToLower(strings.TrimSpace(ln[:i]))
			f.HeaderOrder = append(f.HeaderOrder, name)
			f.requestType(name, strings.TrimSpace(ln[i+1:]))
		}
	}
	return s.finish(f)
}

func (s *Sniffer) feedH2() (*HTTP, bool) {
	for {
		if len(s.buf)-s.off < 9 {
			return nil, false
		}
		h := s.buf[s.off:]
		length := int(h[0])<<16 | int(h[1])<<8 | int(h[2])
		typ, flags := h[3], h[4]
		sid := binary.BigEndian.Uint32(h[5:9]) & 0x7fffffff
		if len(h)-9 < length {
			return nil, false
		}
		payload := h[9 : 9+length]
		s.off += 9 + length

		switch typ {
		case 0x4: // SETTINGS
			if flags&0x1 == 0 && !s.haveSettings && length%6 == 0 {
				var parts []string
				for i := 0; i+6 <= length; i += 6 {
					id := binary.BigEndian.Uint16(payload[i:])
					val := binary.BigEndian.Uint32(payload[i+2:])
					if isGreaseSetting(id) {
						continue
					}
					parts = append(parts, fmt.Sprintf("%d:%d", id, val))
				}
				s.settings, s.haveSettings = strings.Join(parts, ";"), true
			}
		case 0x8: // WINDOW_UPDATE
			if sid == 0 && !s.haveWU && length == 4 {
				s.wu, s.haveWU = binary.BigEndian.Uint32(payload)&0x7fffffff, true
			}
		case 0x2: // PRIORITY
			if length == 5 && len(s.prios) < maxPrios {
				dep := binary.BigEndian.Uint32(payload) & 0x7fffffff
				excl := payload[0] >> 7
				s.prios = append(s.prios, fmt.Sprintf("%d:%d:%d:%d", sid, excl, dep, int(payload[4])+1))
			}
		case 0x1: // HEADERS
			if s.inHeaders {
				return s.finish(&HTTP{Proto: "h2", Partial: true})
			}
			p := payload
			if flags&0x8 != 0 { // PADDED
				if len(p) < 1 || int(p[0]) > len(p)-1 {
					return s.finish(&HTTP{Proto: "h2", Partial: true})
				}
				p = p[1 : len(p)-int(p[0])]
			}
			if flags&0x20 != 0 { // PRIORITY
				if len(p) < 5 {
					return s.finish(&HTTP{Proto: "h2", Partial: true})
				}
				s.headersPrio = fmt.Sprintf("%d:%d:%d", p[0]>>7, binary.BigEndian.Uint32(p)&0x7fffffff, int(p[4])+1)
				p = p[5:]
			}
			s.block = append(s.block[:0], p...)
			s.inHeaders = true
			if flags&0x4 != 0 {
				return s.finishH2(s.h2Result())
			}
		case 0x9: // CONTINUATION
			if s.inHeaders {
				s.block = append(s.block, payload...)
				if flags&0x4 != 0 {
					return s.finishH2(s.h2Result())
				}
			}
		}
	}
}

func (s *Sniffer) h2Result() *HTTP {
	f := &HTTP{Proto: "h2", HeadersPrio: s.headersPrio}
	var pseudo []string
	seen := map[string]bool{}
	dec := s.decoder()
	dec.SetEmitFunc(func(hf hpack.HeaderField) {
		if strings.HasPrefix(hf.Name, ":") {
			switch hf.Name {
			case ":method", ":authority", ":scheme", ":path":
				if seen[hf.Name] { // invalid request: don't let it shape the fingerprint
					f.Partial = true
					return
				}
				seen[hf.Name] = true
				pseudo = append(pseudo, hf.Name[1:2])
			}
			return
		}
		if len(f.HeaderOrder) >= maxHeaderOrder {
			f.Partial = true
			return
		}
		f.HeaderOrder = append(f.HeaderOrder, hf.Name)
		f.requestType(hf.Name, hf.Value)
	})
	if _, err := dec.Write(s.block); err != nil || dec.Close() != nil {
		f.Partial = true
	}
	f.PseudoOrder = strings.Join(pseudo, ",")

	wu := "00"
	if s.haveWU {
		wu = fmt.Sprint(s.wu)
	}
	pr := "0"
	if len(s.prios) > 0 {
		pr = strings.Join(s.prios, ",")
	}
	f.Akamai = s.settings + "|" + wu + "|" + pr + "|" + f.PseudoOrder
	if len(f.Akamai) > maxAkamai {
		f.Akamai, f.Partial = f.Akamai[:maxAkamai], true
	}
	return f
}

const maxHeaderOrder, maxAkamai = 64, 512

func (f *HTTP) requestType(name, value string) {
	switch name {
	case "sec-fetch-mode":
		f.FetchMode = strings.ToLower(value)
	case "sec-fetch-dest":
		f.FetchDest = strings.ToLower(value)
	case "sec-purpose", "purpose":
		f.Prefetch = true
	}
}

func (s *Sniffer) decoder() *hpack.Decoder {
	if s.dec == nil {
		s.dec = hpack.NewDecoder(4096, nil)
		s.dec.SetMaxStringLength(16 << 10)
	}
	return s.dec
}

func (s *Sniffer) Following() bool { return s.following }

// The HPACK table spans the whole connection, so following needs the decoder
// that read the first request.
func (s *Sniffer) finishH2(f *HTTP) (*HTTP, bool) {
	rest := s.buf[s.off:]
	s.done = true
	s.block, s.prios, s.inHeaders = nil, nil, false
	if s.FollowPath == "" || s.OnFollow == nil || f.Partial {
		s.buf, s.dec = nil, nil
		return f, true
	}
	s.following = true
	s.buf = append([]byte(nil), rest...)
	s.frames()
	return f, true
}

func (s *Sniffer) stopFollow() {
	s.following = false
	s.buf, s.block, s.dec = nil, nil, nil
}

func (s *Sniffer) follow(p []byte) {
	if s.skip > 0 {
		n := min(s.skip, len(p))
		s.skip -= n
		p = p[n:]
	}
	if len(p) == 0 {
		return
	}
	s.buf = append(s.buf, p...)
	s.frames()
}

// frames consumes whole frames, skips the payloads of frames other than
// HEADERS and CONTINUATION without buffering them, and keeps any partial frame.
func (s *Sniffer) frames() {
	off := 0
	for s.following {
		h := s.buf[off:]
		if len(h) < 9 {
			break
		}
		length := int(h[0])<<16 | int(h[1])<<8 | int(h[2])
		typ, flags := h[3], h[4]
		if typ != 0x1 && typ != 0x9 {
			if len(h)-9 >= length {
				off += 9 + length
				continue
			}
			s.skip = length - (len(h) - 9)
			off = len(s.buf)
			break
		}
		if length > maxSniff || len(s.block)+length > maxSniff {
			s.stopFollow()
			return
		}
		if len(h)-9 < length {
			break
		}
		off += 9 + length
		s.followHeaders(typ, flags, h[9:9+length])
	}
	if s.following {
		s.buf = append(s.buf[:0], s.buf[off:]...)
	}
}

func (s *Sniffer) followHeaders(typ, flags byte, p []byte) {
	if typ == 0x1 {
		if flags&0x8 != 0 { // PADDED
			if len(p) < 1 || int(p[0]) > len(p)-1 {
				s.stopFollow()
				return
			}
			p = p[1 : len(p)-int(p[0])]
		}
		if flags&0x20 != 0 { // PRIORITY
			if len(p) < 5 {
				s.stopFollow()
				return
			}
			p = p[5:]
		}
		s.block = append(s.block[:0], p...)
		s.inHeaders = true
	} else {
		if !s.inHeaders {
			s.stopFollow()
			return
		}
		s.block = append(s.block, p...)
	}
	if flags&0x4 == 0 {
		return
	}
	s.inHeaders = false
	var order []string
	match := false
	dec := s.dec
	dec.SetEmitFunc(func(hf hpack.HeaderField) {
		switch {
		case hf.Name == ":path":
			match = strings.HasPrefix(hf.Value, s.FollowPath)
		case strings.HasPrefix(hf.Name, ":"):
		case match && len(order) < maxHeaderOrder:
			order = append(order, hf.Name)
		}
	})
	if _, err := dec.Write(s.block); err != nil || dec.Close() != nil {
		s.stopFollow()
		return
	}
	if match {
		s.OnFollow(order)
	}
}
