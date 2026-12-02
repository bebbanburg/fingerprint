package fingerprint

import (
	"strconv"
	"strings"
)

// HTTP/2 GREASE setting ids are 0x?a?a; Chrome sends a random one, which would make its Akamai string vary.
func isGreaseSetting(id uint16) bool { return id&0x0f0f == 0x0a0a }

func NormalizeAkamai(s string) string {
	parts := strings.SplitN(s, "|", 2)
	if len(parts) < 2 || parts[0] == "" {
		return s
	}
	var keep []string
	for _, kv := range strings.Split(parts[0], ";") {
		k, _, _ := strings.Cut(kv, ":")
		if n, err := strconv.ParseUint(k, 10, 16); err == nil && isGreaseSetting(uint16(n)) {
			continue
		}
		keep = append(keep, kv)
	}
	return strings.Join(keep, ";") + "|" + parts[1]
}
