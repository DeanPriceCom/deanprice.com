//go:build dev

package contact

import "strings"

// isPrivateIPv4 performs a zero-allocation single-pass validation of private IPv4 ranges:
// - 10.0.0.0/8 (RFC 1918)
// - 172.16.0.0/12 (RFC 1918)
// - 192.168.0.0/16 (RFC 1918)
// - 100.64.0.0/10 (RFC 6598 CGNAT / Tailscale)
func isPrivateIPv4(h string) bool {
	if len(h) < 7 || len(h) > 15 || h[0] != '1' {
		return false
	}
	var octets [4]int
	idx, val, digits := 0, 0, 0

	for i := 0; i < len(h); i++ {
		ch := h[i]
		if ch == '.' {
			if digits == 0 || val > 255 || idx >= 3 {
				return false
			}
			octets[idx] = val
			idx++
			val, digits = 0, 0
			continue
		}
		if ch < '0' || ch > '9' {
			return false
		}
		if digits > 0 && val == 0 {
			return false
		}
		val = val*10 + int(ch-'0')
		if val > 255 {
			return false
		}
		digits++
	}
	if digits == 0 || idx != 3 || val > 255 {
		return false
	}
	octets[3] = val

	return octets[0] == 10 ||
		(octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31) ||
		(octets[0] == 192 && octets[1] == 168) ||
		(octets[0] == 100 && octets[1] >= 64 && octets[1] <= 127)
}

// hasDevSuffix validates that h ends with suffix and has a non-empty, well-formed
// label prefix (rejecting bare suffixes, leading/trailing dots, and empty labels,
// while preserving multi-label hosts such as <machine>.<tailnet>.ts.net).
func hasDevSuffix(h, suffix string) bool {
	if len(h) <= len(suffix) || !strings.HasSuffix(h, suffix) {
		return false
	}
	prefix := h[:len(h)-len(suffix)]
	return !strings.HasPrefix(prefix, ".") && !strings.HasSuffix(prefix, ".") && !strings.Contains(prefix, "..")
}

// IsDevOrPreviewHost checks if the hostname matches allowed local dev or preview
// environments in -tags dev builds. Note that ResolveContact short-circuits
// isPagesDevHost directly to placeholder contacts before decrypt, while
// IsDevOrPreviewHost retains isPagesDevHost for parity with JS preview host rules.
func IsDevOrPreviewHost(h string) bool {
	h = strings.ToLower(strings.TrimSpace(h))
	return h == "" || h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "[::1]" ||
		isPagesDevHost(h) ||
		hasDevSuffix(h, ".local") ||
		hasDevSuffix(h, ".lan") ||
		hasDevSuffix(h, ".ts.net") ||
		isPrivateIPv4(h)
}
