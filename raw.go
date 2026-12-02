package fingerprint

import (
	"fmt"
	"strconv"
	"strings"
)

func FromRaw(raw string) (full, stable string, err error) {
	parts := strings.SplitN(strings.TrimSpace(raw), "_", 4)
	if len(parts) < 3 {
		return "", "", fmt.Errorf("ja4_r: %d parts", len(parts))
	}
	a := parts[0]
	if len(a) == 8 { // some tools emit the "a" part without the "00" ALPN code
		a += "00"
	}
	if len(a) != 10 {
		return "", "", fmt.Errorf("ja4_r: bad a part %q", parts[0])
	}
	extCount, err := strconv.Atoi(a[6:8])
	if err != nil {
		return "", "", fmt.Errorf("ja4_r: bad ext count %q", a[6:8])
	}
	var exts, keep []string
	if parts[2] != "" {
		exts = strings.Split(parts[2], ",")
	}
	for _, e := range exts {
		switch e {
		case "0015", "0029", "002a", "0023": // padding, pre_shared_key, early_data, session_ticket
		default:
			keep = append(keep, e)
		}
	}
	sigs := ""
	if len(parts) == 4 {
		sigs = parts[3]
	}
	b := "000000000000"
	if parts[1] != "" {
		b = hash12(parts[1])
	}
	cOf := func(list []string) string {
		if len(list) == 0 {
			return "000000000000"
		}
		s := strings.Join(list, ",")
		if sigs != "" {
			s += "_" + sigs
		}
		return hash12(s)
	}
	full = a + "_" + b + "_" + cOf(exts)
	sa := a[:6] + fmt.Sprintf("%02d", max(extCount-(len(exts)-len(keep)), 0)) + a[8:]
	stable = sa + "_" + b + "_" + cOf(keep)
	return full, stable, nil
}
