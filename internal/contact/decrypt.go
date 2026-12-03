package contact

import (
	"strings"

	"deanprice.com/internal/cipher"
)

// isPagesDevHost reports whether h is the Cloudflare Pages project root or a
// valid single-label subdomain under .deanprice-com.pages.dev.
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
	return strings.IndexByte(prefix, '.') < 0
}

// IsAuthorizedDomain checks if the hostname is an authorized production domain
// (or, in -tags dev builds, an authorized local/preview host).
func IsAuthorizedDomain(h string) bool {
	normalized := strings.ToLower(strings.TrimSpace(h))
	clean := strings.TrimPrefix(normalized, "www.")
	if clean == "deanprice.com" || clean == "deanprice.uk" || clean == "deanprice.tr" || clean == "deanprice.ie" {
		return true
	}
	return IsDevOrPreviewHost(normalized)
}

func decrypt(encoded []byte, rawHost string, nonce string) string {
	if len(encoded) == 0 {
		return ""
	}

	hostname := strings.ToLower(strings.TrimSpace(rawHost))
	if IsAuthorizedDomain(hostname) {
		hostname = "deanprice.com"
	}

	return string(cipher.Crypt(encoded, masterSeed, hostname, "load", nonce))
}
