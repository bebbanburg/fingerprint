package fingerprint

import (
	"crypto/md5"
	"encoding/hex"
	"strconv"
	"strings"
)

// Chrome permutes extensions per connection, so JA3 only identifies fixed-order clients (tools, malware).
func JA3(h Hello) (str, hash string) {
	ver := 0
	if h.HasSupportedVersions {
		ver = 0x0303 // TLS 1.3 clients send legacy_version 1.2
	} else {
		for _, v := range h.Versions {
			if !isGrease(v) && versionRank(v) > versionRank(uint16(ver)) {
				ver = int(v)
			}
		}
	}
	join := func(xs []uint16) string {
		var b strings.Builder
		for _, x := range xs {
			if isGrease(x) {
				continue
			}
			if b.Len() > 0 {
				b.WriteByte('-')
			}
			b.WriteString(strconv.Itoa(int(x)))
		}
		return b.String()
	}
	pts := make([]string, len(h.Points))
	for i, p := range h.Points {
		pts[i] = strconv.Itoa(int(p))
	}
	str = strconv.Itoa(ver) + "," + join(h.Ciphers) + "," + join(h.Extensions) + "," + join(h.Curves) + "," + strings.Join(pts, "-")
	sum := md5.Sum([]byte(str))
	return str, hex.EncodeToString(sum[:])
}
