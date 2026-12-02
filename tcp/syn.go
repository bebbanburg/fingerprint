package tcp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	optEOL  = 0
	optNOP  = 1
	optMSS  = 2
	optWS   = 3
	optSACK = 4
	optTS   = 8
)

type SYN struct {
	IPVer      int    `json:"ip_ver"`
	TTL        int    `json:"ttl"`
	IPOptLen   int    `json:"ip_opt_len"`
	TotalLen   int    `json:"total_len"`
	DF         bool   `json:"df"`
	IPID       uint16 `json:"ip_id"`
	ECN        bool   `json:"ecn"`
	Reserved   bool   `json:"-"`
	FlowLabel  uint32 `json:"-"`
	Window     int    `json:"window"`
	Kinds      []int  `json:"option_kinds"`
	MSS        int    `json:"mss"`
	WScale     int    `json:"wscale"`
	SACK       bool   `json:"sack"`
	TS         bool   `json:"ts"`
	TSval      uint32 `json:"-"`
	TSecr      uint32 `json:"-"`
	EOLPad     int    `json:"-"`
	PadNonZero bool   `json:"-"`
	Seq, Ack   uint32 `json:"-"`
	Flags      uint8  `json:"flags"`
	Urg        uint16 `json:"-"`
	Payload    int    `json:"payload"`
	BadOpts    bool   `json:"-"`
	Unknown    []int  `json:"-"`
}

func Parse(b []byte) (*SYN, error) {
	if len(b) < 20 {
		return nil, errors.New("tcp: short packet")
	}
	s := &SYN{MSS: -1, WScale: -1}
	var tcp []byte
	switch b[0] >> 4 {
	case 4:
		ihl := int(b[0]&0x0f) * 4
		if ihl < 20 || len(b) < ihl+20 {
			return nil, errors.New("tcp: bad IPv4 header")
		}
		s.IPVer = 4
		s.ECN = b[1]&0x03 != 0
		s.TotalLen = int(binary.BigEndian.Uint16(b[2:4]))
		s.IPID = binary.BigEndian.Uint16(b[4:6])
		fl := binary.BigEndian.Uint16(b[6:8])
		s.DF = fl&0x4000 != 0
		s.Reserved = fl&0x8000 != 0
		s.TTL = int(b[8])
		s.IPOptLen = ihl - 20
		tcp = b[ihl:]
	case 6:
		if len(b) < 40+20 {
			return nil, errors.New("tcp: bad IPv6 header")
		}
		s.IPVer = 6
		tc := (binary.BigEndian.Uint32(b[0:4]) >> 20) & 0xff
		s.ECN = tc&0x03 != 0
		s.FlowLabel = binary.BigEndian.Uint32(b[0:4]) & 0xfffff
		s.TotalLen = 40 + int(binary.BigEndian.Uint16(b[4:6]))
		s.TTL = int(b[7])
		tcp = b[40:]
	default:
		return nil, fmt.Errorf("tcp: IP version %d", b[0]>>4)
	}
	if len(tcp) < 20 {
		return nil, errors.New("tcp: short TCP header")
	}
	s.Seq = binary.BigEndian.Uint32(tcp[4:8])
	s.Ack = binary.BigEndian.Uint32(tcp[8:12])
	doff := int(tcp[12]>>4) * 4
	s.Flags = tcp[13]
	if tcp[13]&0xc0 != 0 || tcp[12]&0x0f != 0 { // ECE/CWR (or NS)
		s.ECN = true
	}
	s.Window = int(binary.BigEndian.Uint16(tcp[14:16]))
	s.Urg = binary.BigEndian.Uint16(tcp[18:20])
	if doff < 20 || doff > len(tcp) {
		return nil, errors.New("tcp: bad data offset")
	}
	s.Payload = len(tcp) - doff
	s.parseOptions(tcp[20:doff])
	return s, nil
}

func (s *SYN) parseOptions(o []byte) {
	for i := 0; i < len(o); {
		k := int(o[i])
		s.Kinds = append(s.Kinds, k)
		switch k {
		case optEOL:
			rest := o[i+1:]
			s.EOLPad = len(rest)
			for _, c := range rest {
				if c != 0 {
					s.PadNonZero = true
				}
			}
			return
		case optNOP:
			i++
			continue
		}
		if i+1 >= len(o) {
			s.BadOpts = true
			return
		}
		l := int(o[i+1])
		if l < 2 || i+l > len(o) {
			s.BadOpts = true
			return
		}
		v := o[i+2 : i+l]
		switch k {
		case optMSS:
			if len(v) == 2 {
				s.MSS = int(binary.BigEndian.Uint16(v))
			} else {
				s.BadOpts = true
			}
		case optWS:
			if len(v) == 1 {
				s.WScale = int(v[0])
			} else {
				s.BadOpts = true
			}
		case optSACK:
			s.SACK = true
		case optTS:
			if len(v) == 8 {
				s.TS = true
				s.TSval = binary.BigEndian.Uint32(v[0:4])
				s.TSecr = binary.BigEndian.Uint32(v[4:8])
			} else {
				s.BadOpts = true
			}
		default:
			s.Unknown = append(s.Unknown, k)
		}
		i += l
	}
}

func (s *SYN) ITTL() int {
	for _, c := range []int{32, 64, 128, 255} {
		if s.TTL <= c {
			return c
		}
	}
	return 255
}

func (s *SYN) Hops() int { return s.ITTL() - s.TTL }

// JA4T is FoxIO's TCP fingerprint: window_options_mss_wscale.
func (s *SYN) JA4T() string {
	ks := make([]string, 0, len(s.Kinds))
	for _, k := range s.Kinds {
		ks = append(ks, strconv.Itoa(k))
	}
	opts := strings.Join(ks, "-")
	if opts == "" {
		opts = "00"
	}
	mss, ws := "00", "00"
	if s.MSS >= 0 {
		mss = strconv.Itoa(s.MSS)
	}
	if s.WScale >= 0 {
		ws = strconv.Itoa(s.WScale)
	}
	return fmt.Sprintf("%d_%s_%s_%s", s.Window, opts, mss, ws)
}

func (s *SYN) P0fLayout() string {
	var parts []string
	for _, k := range s.Kinds {
		switch k {
		case optEOL:
			parts = append(parts, "eol+"+strconv.Itoa(s.EOLPad))
		case optNOP:
			parts = append(parts, "nop")
		case optMSS:
			parts = append(parts, "mss")
		case optWS:
			parts = append(parts, "ws")
		case optSACK:
			parts = append(parts, "sok")
		case optTS:
			parts = append(parts, "ts")
		case 5:
			parts = append(parts, "sack")
		default:
			parts = append(parts, "?"+strconv.Itoa(k))
		}
	}
	return strings.Join(parts, ",")
}

func (s *SYN) P0fQuirks() map[string]bool {
	q := map[string]bool{}
	if s.IPVer == 4 {
		if s.DF {
			q["df"] = true
			if s.IPID != 0 {
				q["id+"] = true
			}
		} else if s.IPID == 0 {
			q["id-"] = true
		}
		if s.Reserved {
			q["0+"] = true
		}
	}
	if s.IPVer == 6 && s.FlowLabel != 0 {
		q["flow"] = true
	}
	if s.ECN {
		q["ecn"] = true
	}
	if s.Seq == 0 {
		q["seq-"] = true
	}
	if s.Flags&0x10 == 0 && s.Ack != 0 {
		q["ack+"] = true
	}
	if s.Flags&0x10 != 0 && s.Ack == 0 {
		q["ack-"] = true
	}
	if s.Flags&0x20 == 0 && s.Urg != 0 {
		q["uptr+"] = true
	}
	if s.Flags&0x20 != 0 {
		q["urgf+"] = true
	}
	if s.Flags&0x08 != 0 {
		q["pushf+"] = true
	}
	if s.TS && s.TSval == 0 {
		q["ts1-"] = true
	}
	if s.TS && s.TSecr != 0 {
		q["ts2+"] = true
	}
	if s.PadNonZero {
		q["opt+"] = true
	}
	if s.WScale > 14 {
		q["exws"] = true
	}
	if s.BadOpts {
		q["bad"] = true
	}
	return q
}

func (s *SYN) SatoriSig(ittl int) string {
	var opts []string
	for _, k := range s.Kinds {
		switch k {
		case optMSS:
			opts = append(opts, "M"+strconv.Itoa(s.MSS))
		case optNOP:
			opts = append(opts, "N")
		case optWS:
			opts = append(opts, "W"+strconv.Itoa(s.WScale))
		case optSACK:
			opts = append(opts, "S")
		case optTS:
			opts = append(opts, "T")
		case optEOL:
			opts = append(opts, "E")
		default:
			opts = append(opts, "?"+strconv.Itoa(k))
		}
	}
	df := "0"
	if s.DF {
		df = "1"
	}
	var q strings.Builder
	if s.EOLPad > 0 && s.PadNonZero {
		q.WriteByte('P')
	}
	if s.IPVer == 4 && s.IPID == 0 {
		q.WriteByte('Z')
	}
	if s.IPOptLen > 0 {
		q.WriteByte('I')
	}
	if s.Urg != 0 {
		q.WriteByte('U')
	}
	if s.Flags&0x10 == 0 && s.Ack != 0 {
		q.WriteByte('A')
	}
	if s.TS && s.TSecr != 0 {
		q.WriteByte('T')
	}
	if s.Flags&^0x02 != 0 {
		q.WriteByte('F')
	}
	if s.Payload > 0 {
		q.WriteByte('D')
	}
	if s.BadOpts {
		q.WriteByte('!')
	}
	qs := q.String()
	if qs == "" {
		qs = "."
	}
	return fmt.Sprintf("%d:%d:%s:%d:%s:%s", s.Window, ittl, df, s.TotalLen, strings.Join(opts, ","), qs)
}
