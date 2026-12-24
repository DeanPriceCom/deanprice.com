package sitefiles

import (
	"path"
	"strings"
)

var (
	// publicExactFiles are public web files copied verbatim into dist/ and servable by tools/server.
	publicExactFiles = []string{
		"index.html",
		"404.html",
		"wasm-contact-cipher.html",
		"papers/wasm-keystream-obfuscation/index.html",
		"papers/wasm-keystream-obfuscation/client-side-webassembly-keystream-obfuscation.pdf",
		"main.wasm",
		"wasm_exec.js",
		"manifest.json",
		"robots.txt",
	}

	// publicRootAssets are explicit root-level static assets (icons and LLM manifests)
	// copied into dist/ and servable by tools/server.
	publicRootAssets = []string{
		"apple-touch-icon.png",
		"favicon-16x16.png",
		"favicon-32x32.png",
		"favicon-96x96.png",
		"favicon.ico",
		"favicon.svg",
		"icon-192.png",
		"icon-512.png",
		"llms-full.txt",
		"llms.txt",
		"og-image.png",
		"safari-pinned-tab.svg",
	}

	// stampedFiles are build-stamped templates written into dist/ by tools/dist.go
	// and served by tools/server.
	stampedFiles = []string{
		"sw.js",
		"sitemap.xml",
	}

	// cloudflareConfigFiles are Cloudflare Pages deployment config files copied into dist/,
	// never served over HTTP by tools/server.
	cloudflareConfigFiles = []string{
		"_headers",
		"_redirects",
		"_routes.json",
	}

	distBundledSet map[string]struct{}
	allowedDevSet  map[string]struct{}
)

func init() {
	distBundledSet = make(map[string]struct{}, len(publicExactFiles)+len(publicRootAssets)+len(stampedFiles)+len(cloudflareConfigFiles))
	for _, list := range [][]string{publicExactFiles, publicRootAssets, stampedFiles, cloudflareConfigFiles} {
		for _, f := range list {
			distBundledSet[f] = struct{}{}
		}
	}

	allowedDevSet = make(map[string]struct{}, 1+len(publicExactFiles)+len(publicRootAssets)+len(stampedFiles)+2)
	allowedDevSet["/"] = struct{}{}
	for _, list := range [][]string{publicExactFiles, publicRootAssets, stampedFiles} {
		for _, f := range list {
			allowedDevSet["/"+f] = struct{}{}
			if strings.HasSuffix(f, "/index.html") {
				dirRoute := "/" + strings.TrimSuffix(f, "/index.html")
				allowedDevSet[dirRoute] = struct{}{}
			}
		}
	}
}

func cloneSlice(src []string) []string {
	out := make([]string, len(src))
	copy(out, src)
	return out
}

// PublicExactFiles returns a copy of the exact public web files list.
func PublicExactFiles() []string {
	return cloneSlice(publicExactFiles)
}

// PublicRootAssets returns a copy of the explicit root static assets list.
func PublicRootAssets() []string {
	return cloneSlice(publicRootAssets)
}

// StampedFiles returns a copy of the build-stamped template files list.
func StampedFiles() []string {
	return cloneSlice(stampedFiles)
}

// CloudflareConfigFiles returns a copy of the Cloudflare Pages config files list.
func CloudflareConfigFiles() []string {
	return cloneSlice(cloudflareConfigFiles)
}

// DistCopyFiles returns a fresh slice of every file copied verbatim into dist/
// (excluding stampedFiles, which tools/dist.go writes after template substitution).
func DistCopyFiles() []string {
	out := make([]string, 0, len(publicExactFiles)+len(publicRootAssets)+len(cloudflareConfigFiles))
	out = append(out, publicExactFiles...)
	out = append(out, publicRootAssets...)
	out = append(out, cloudflareConfigFiles...)
	return out
}

// IsDistBundled reports whether relPath (relative to the repository root, using forward slashes)
// is packaged into dist/ either via verbatim copy or template stamping.
func IsDistBundled(relPath string) bool {
	_, ok := distBundledSet[relPath]
	return ok
}

// IsAllowedDevPath reports whether rawPath maps to an allowlisted public or stamped site file
// (or clean directory route for an allowlisted .../index.html) for tools/server.
// It rejects backslashes, normalizes with POSIX path.Clean, and performs exact-case matching.
func IsAllowedDevPath(rawPath string) bool {
	if strings.Contains(rawPath, `\`) {
		return false
	}
	clean := path.Clean("/" + rawPath)
	_, ok := allowedDevSet[clean]
	return ok
}
