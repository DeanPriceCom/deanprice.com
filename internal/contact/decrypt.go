package contact

import (
	"strings"

	"deanprice.com/internal/cipher"
)

// isPagesDevHost reports whether h is the Cloudflare Pages project root or a
// valid subdomain under .deanprice-com.pages.dev (rejecting empty/leading-dot labels).
func isPagesDevHost(h string) bool {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "deanprice-com.pages.dev" {
		return true
	}
	const suffix = ".deanprice-com.pages.dev"
	if len(h) <= len(suffix) || !strings.HasSuffix(h, suffix) {
		return false
	}
	prefix := h[:len(h)-len(suffix)]
	return !strings.HasPrefix(prefix, ".") && !strings.HasSuffix(prefix, ".")
}

// IsAuthorizedDomain checks if the hostname is an authorized production domain
// (or, in -tags dev builds, an authorized local/preview host).
func IsAuthorizedDomain(h string) bool {
	h = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(h)), "www.")
	if h == "deanprice.com" || h == "deanprice.uk" || h == "deanprice.tr" || h == "deanprice.ie" {
		return true
	}
	return IsDevOrPreviewHost(h)
}

func decrypt(encoded []byte, rawHost string, nonce string) string {
	if len(encoded) == 0 {
		return ""
	}

	hostname := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(rawHost)), "www.")
	if IsAuthorizedDomain(hostname) {
		hostname = "deanprice.com"
	}

	return string(cipher.Crypt(encoded, masterSeed, hostname, "load", nonce))
}
