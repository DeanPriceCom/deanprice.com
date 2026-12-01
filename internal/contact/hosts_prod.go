//go:build !dev

package contact

// IsDevOrPreviewHost always returns false in production (!dev) builds so local
// and preview hostnames cannot decrypt production ciphertexts. Build with
// -tags dev for local localhost/LAN/Tailscale testing.
func IsDevOrPreviewHost(string) bool {
	return false
}
