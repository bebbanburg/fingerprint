package fingerprint

import (
	"bytes"
	"encoding/binary"
	"errors"
)

// KeyTells are read from the key material in the ClientHello, which JA4 never sees.
type KeyTells struct {
	// Both a hybrid post-quantum share and a plain X25519 share, with one
	// X25519 key in both (Go's crypto/tls, uTLS 1.7.0-1.7.2, Firefox's NSS)
	// or two (BoringSSL: Chrome, curl_cffi, current uTLS).
	SharedX25519 bool `json:"shared_x25519,omitempty"`
	SplitX25519  bool `json:"split_x25519,omitempty"`
	// The hybrid group with a key share, which dates the TLS stack:
	// X25519Kyber768Draft00 (0x6399) in Chrome 124-130, X25519MLKEM768
	// (0x11ec) from Chrome 131 and Firefox 132. 0 when none.
	Hybrid uint16 `json:"hybrid,omitempty"`
	// enc of the ECH extension (Chrome and Firefox send a GREASE one).
	ECHEnc []byte `json:"ech_enc,omitempty"`
	// A 32-byte enc that no X25519 key pair can produce: BoringSSL never sends
	// one; NSS and uTLS specs cloned from a captured hello use random bytes.
	ECHEncBad bool `json:"ech_enc_bad,omitempty"`
}

const (
	extKeyShare = 0x0033
	extECH      = 0xfe0d

	groupX25519      = 0x001d
	groupX25519MLKEM = 0x11ec // ML-KEM-768 key || X25519
	groupX25519Kyber = 0x6399 // X25519 || Kyber768 (Chrome 124-130)
)

var errShort = errors.New("fp: truncated ClientHello")

// ClientHelloMsg returns the first handshake message from the start of a TLS
// stream, joining records, or nil if it is not complete yet.
func ClientHelloMsg(stream []byte) []byte {
	var msg []byte
	for len(stream) >= 5 {
		if stream[0] != 22 {
			return nil
		}
		n := int(binary.BigEndian.Uint16(stream[3:5]))
		if len(stream) < 5+n {
			return nil
		}
		msg = append(msg, stream[5:5+n]...)
		stream = stream[5+n:]
		if len(msg) >= 4 {
			if msg[0] != 1 {
				return nil
			}
			if total := 4 + (int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])); len(msg) >= total {
				return msg[:total]
			}
		}
	}
	return nil
}

// ParseKeyTells reads a ClientHello handshake message as ClientHelloMsg returns it.
func ParseKeyTells(msg []byte) (KeyTells, error) {
	var t KeyTells
	if len(msg) < 4 || msg[0] != 1 {
		return t, errShort
	}
	r := reader(msg[4:])
	if !r.skip(2+32) || !r.skipVec(1) || !r.skipVec(2) || !r.skipVec(1) {
		return t, errShort
	}
	exts, ok := r.vec(2)
	if !ok {
		return t, nil // no extensions
	}
	var x25519, hybrid []byte
	for len(exts) > 0 {
		typ, ok1 := exts.u16()
		body, ok2 := exts.vec(2)
		if !ok1 || !ok2 {
			return t, errShort
		}
		switch typ {
		case extKeyShare:
			shares, ok := body.vec(2)
			if !ok {
				return t, errShort
			}
			for len(shares) > 0 {
				g, ok1 := shares.u16()
				k, ok2 := shares.vec(2)
				if !ok1 || !ok2 {
					return t, errShort
				}
				switch {
				case g == groupX25519 && len(k) == 32:
					x25519 = k
				case g == groupX25519MLKEM && len(k) == 1184+32:
					hybrid, t.Hybrid = k[1184:], g
				case g == groupX25519Kyber && len(k) == 32+1184:
					hybrid, t.Hybrid = k[:32], g
				}
			}
		case extECH:
			// outer: type 0, kdf_id, aead_id, config_id, enc, payload
			if len(body) < 1 || body[0] != 0 || !body.skip(1+2+2+1) {
				continue
			}
			if enc, ok := body.vec(2); ok && len(enc) > 0 {
				t.ECHEnc = append([]byte(nil), enc...)
				t.ECHEncBad = len(enc) == 32 && !x25519Public(enc)
			}
		}
	}
	if x25519 != nil && hybrid != nil {
		t.SharedX25519 = bytes.Equal(x25519, hybrid)
		t.SplitX25519 = !t.SharedX25519
	}
	return t, nil
}

// X25519 outputs a fully reduced u-coordinate: below 2^255-19 and never zero.
func x25519Public(k []byte) bool {
	if k[31]&0x80 != 0 || bytes.Equal(k, make([]byte, 32)) {
		return false
	}
	if k[31] != 0x7f || k[0] < 0xed {
		return true
	}
	for _, b := range k[1:31] {
		if b != 0xff {
			return true
		}
	}
	return false
}

type reader []byte

func (r *reader) skip(n int) bool {
	if len(*r) < n {
		return false
	}
	*r = (*r)[n:]
	return true
}

func (r *reader) u16() (uint16, bool) {
	if len(*r) < 2 {
		return 0, false
	}
	v := binary.BigEndian.Uint16(*r)
	*r = (*r)[2:]
	return v, true
}

func (r *reader) vec(lenBytes int) (reader, bool) {
	if len(*r) < lenBytes {
		return nil, false
	}
	n := 0
	for _, b := range (*r)[:lenBytes] {
		n = n<<8 | int(b)
	}
	if len(*r) < lenBytes+n {
		return nil, false
	}
	v := (*r)[lenBytes : lenBytes+n]
	*r = (*r)[lenBytes+n:]
	return v, true
}

func (r *reader) skipVec(lenBytes int) bool {
	_, ok := r.vec(lenBytes)
	return ok
}
