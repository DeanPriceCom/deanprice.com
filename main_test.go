package main

import (
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"deanprice.com/internal/contact"
)

func TestEmbeddedAssetsIntegrity(t *testing.T) {
	htmlBytes, err := os.ReadFile("index.html")
	if err != nil {
		t.Fatalf("Failed to read index.html: %v", err)
	}
	htmlStr := string(htmlBytes)

	// 1. Validate all data URIs in index.html decode cleanly without base64 errors
	dataURIRegex := regexp.MustCompile(`data:([a-zA-Z0-9/+.-]+);base64,([A-Za-z0-9+/=]+)`)
	matches := dataURIRegex.FindAllStringSubmatch(htmlStr, -1)
	if len(matches) == 0 {
		t.Fatalf("No data URIs found in index.html")
	}

	for _, match := range matches {
		mime := match[1]
		b64Data := match[2]

		decoded, err := base64.StdEncoding.DecodeString(b64Data)
		if err != nil {
			t.Errorf("Invalid base64 payload for mime %s: %v", mime, err)
			continue
		}
		if len(decoded) == 0 {
			t.Errorf("Decoded payload for mime %s is empty", mime)
			continue
		}

		switch mime {
		case "image/webp":
			if len(decoded) < 12 || string(decoded[0:4]) != "RIFF" || string(decoded[8:12]) != "WEBP" {
				t.Errorf("Corrupted WebP header in data URI (len=%d)", len(decoded))
			}
		case "font/woff2":
			if len(decoded) < 4 || string(decoded[0:4]) != "wOF2" {
				t.Errorf("Corrupted WOFF2 header in data URI (len=%d)", len(decoded))
			}
		}
	}

	// 2. Validate exact byte-for-byte parity with .assets/ directory files
	expectedAssets := []string{
		"email.webp",
		"phone.webp",
		"whatsapp.webp",
		"facebook.webp",
		"instagram.webp",
		"patrickhand.woff2",
	}

	for _, assetName := range expectedAssets {
		assetBytes, err := os.ReadFile(fmt.Sprintf(".assets/%s", assetName))
		if err != nil {
			t.Fatalf("Failed to read source asset .assets/%s: %v", assetName, err)
		}
		expectedB64 := base64.StdEncoding.EncodeToString(assetBytes)
		if !strings.Contains(htmlStr, expectedB64) {
			t.Errorf("index.html does not contain exact Base64 payload for %s (size: %d bytes, b64 len: %d)",
				assetName, len(assetBytes), len(expectedB64))
		}
	}

	// 3. Validate 404.html embedded assets integrity and exact byte parity for patrickhand.woff2
	f404Bytes, err := os.ReadFile("404.html")
	if err != nil {
		t.Fatalf("Failed to read 404.html: %v", err)
	}
	f404Str := string(f404Bytes)

	f404Matches := dataURIRegex.FindAllStringSubmatch(f404Str, -1)
	if len(f404Matches) == 0 {
		t.Fatalf("No data URIs found in 404.html")
	}

	for _, match := range f404Matches {
		mime := match[1]
		b64Data := match[2]

		decoded, err := base64.StdEncoding.DecodeString(b64Data)
		if err != nil {
			t.Errorf("Invalid base64 payload in 404.html for mime %s: %v", mime, err)
			continue
		}
		if mime == "font/woff2" {
			if len(decoded) < 4 || string(decoded[0:4]) != "wOF2" {
				t.Errorf("Corrupted WOFF2 header in 404.html data URI (len=%d)", len(decoded))
			}
		}
	}

	fontBytes, err := os.ReadFile(".assets/patrickhand.woff2")
	if err != nil {
		t.Fatalf("Failed to read source asset .assets/patrickhand.woff2: %v", err)
	}
	expectedFontB64 := base64.StdEncoding.EncodeToString(fontBytes)
	if !strings.Contains(f404Str, expectedFontB64) {
		t.Errorf("404.html does not contain exact Base64 payload for patrickhand.woff2 (size: %d bytes, b64 len: %d)",
			len(fontBytes), len(expectedFontB64))
	}
}

func TestShieldAndCSPIntegrity(t *testing.T) {
	htmlBytes, err := os.ReadFile("index.html")
	if err != nil {
		t.Fatalf("Failed to read index.html: %v", err)
	}
	htmlStr := string(htmlBytes)

	// 1. Verify all three shield cards exist in index.html
	requiredElements := []string{
		`id="shield-legacy"`,
		`id="shield-blocked"`,
		`id="shield-js"`,
		`#shield-js[hidden]`,
	}
	for _, elem := range requiredElements {
		if !strings.Contains(htmlStr, elem) {
			t.Errorf("index.html missing required shield element or CSS: %s", elem)
		}
	}

	// 2. Compute inline script hash independently (Test Oracle principle) and verify parity with _headers
	tag := `<script id="wasm-engine">`
	startIdx := strings.Index(htmlStr, tag)
	if startIdx == -1 {
		t.Fatalf("Could not find %s in index.html", tag)
	}
	startIdx += len(tag)

	relEnd := strings.Index(htmlStr[startIdx:], "</script>")
	if relEnd == -1 {
		t.Fatalf("Could not find closing </script> for wasm-engine in index.html")
	}

	scriptContent := htmlStr[startIdx : startIdx+relEnd]
	if !strings.Contains(scriptContent, "initWasm") {
		t.Fatalf("Extracted script does not contain expected WASM hydration logic")
	}
	scriptContent = strings.ReplaceAll(scriptContent, "\r\n", "\n")

	hash := sha256.Sum256([]byte(scriptContent))
	expectedCSPHash := "sha256-" + base64.StdEncoding.EncodeToString(hash[:])

	headersBytes, err := os.ReadFile("_headers")
	if err != nil {
		t.Fatalf("Failed to read _headers: %v", err)
	}

	headersStr := string(headersBytes)
	if !strings.Contains(headersStr, expectedCSPHash) {
		t.Errorf("CSP hash mismatch in _headers! Expected %s, run 'go generate ./...' to synchronize", expectedCSPHash)
	}
	scriptSrcMatch := regexp.MustCompile(`script-src\s+[^;]+`).FindString(headersStr)
	if !strings.Contains(scriptSrcMatch, "'wasm-unsafe-eval'") {
		t.Errorf("_headers script-src directive missing required 'wasm-unsafe-eval' token (got %q)", scriptSrcMatch)
	}
	if strings.Contains(scriptSrcMatch, "'unsafe-eval'") {
		t.Errorf("_headers script-src directive must not weaken CSP with 'unsafe-eval' (got %q)", scriptSrcMatch)
	}
	imgSrcMatch := regexp.MustCompile(`img-src\s+[^;]+`).FindString(headersStr)
	if !strings.Contains(imgSrcMatch, "https://www.deanprice.com") {
		t.Errorf("_headers img-src directive must permit canonical https://www.deanprice.com origin for alias-domain og:image loads (got %q)", imgSrcMatch)
	}
	if !strings.Contains(scriptContent, "wasm_codegen_blocked") || !strings.Contains(scriptContent, "Array.prototype.findLast") || !strings.Contains(scriptContent, "overscroll-behavior") || !strings.Contains(scriptContent, "!supportsWasmUnsafeEval") {
		t.Errorf("index.html wasm-engine script missing wasm_codegen_blocked classification or upfront 'wasm-unsafe-eval' feature gate (Array.prototype.findLast + overscroll-behavior)")
	}
	if !strings.Contains(scriptContent, "navigator.userAgentData") || !strings.Contains(scriptContent, "hasHeadlessBrand") {
		t.Errorf("index.html wasm-engine script missing navigator.userAgentData.brands headless detection")
	}
	if !strings.Contains(headersStr, "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload") {
		t.Errorf("_headers missing global Strict-Transport-Security preload directive")
	}
	if !strings.Contains(headersStr, "! Access-Control-Allow-Origin") {
		t.Errorf("_headers missing '! Access-Control-Allow-Origin' directive to strip default static wildcard CORS")
	}
	if strings.Contains(headersStr, "browsing-topics") {
		t.Errorf("_headers must not include deprecated Permissions-Policy feature 'browsing-topics'")
	}
}

func TestReadmeWasmSizeIntegrity(t *testing.T) {
	if os.Getenv("CHECK_WASM_SIZE") == "" {
		t.Skip("Skipping README size verification. Set CHECK_WASM_SIZE=1 to verify.")
	}

	wasmBytes, err := os.ReadFile("main.wasm")
	if os.IsNotExist(err) {
		t.Skip("main.wasm not found, skipping README size verification")
	}
	if err != nil {
		t.Fatalf("Failed to read main.wasm: %v", err)
	}

	rawKB := float64(len(wasmBytes)) / 1024.0

	var gzBuf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&gzBuf, gzip.BestCompression)
	if err != nil {
		t.Fatalf("Failed to create gzip writer: %v", err)
	}
	if _, err := gz.Write(wasmBytes); err != nil {
		t.Fatalf("Failed to compress wasm bytes: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("Failed to close gzip writer: %v", err)
	}
	gzKB := float64(gzBuf.Len()) / 1024.0

	expectedRaw := fmt.Sprintf("%.1f KB micro-WASM binary", rawKB)
	expectedGz := fmt.Sprintf("%.1f KB gzipped", gzKB)

	readmeBytes, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatalf("Failed to read README.md: %v", err)
	}
	readmeStr := string(readmeBytes)

	if !strings.Contains(readmeStr, expectedRaw) || !strings.Contains(readmeStr, expectedGz) {
		t.Errorf("README.md WASM sizes out of sync with main.wasm! Expected %q and %q. Run 'go run ./tools -task=readme' or VS Code build task to synchronize.", expectedRaw, expectedGz)
	}
}

func TestServiceWorkerCacheIntegrity(t *testing.T) {
	swBytes, err := os.ReadFile("sw.js")
	if err != nil {
		t.Fatalf("Failed to read sw.js: %v", err)
	}
	swStr := string(swBytes)

	if !strings.Contains(swStr, "!url.search") {
		t.Errorf("sw.js must guard canonical '/' cache overwrite with !url.search to prevent query-param cache pollution")
	}

	distBytes, err := os.ReadFile("tools/dist.go")
	if err != nil {
		t.Fatalf("Failed to read tools/dist.go: %v", err)
	}
	distStr := string(distBytes)

	// Extract ASSETS_TO_CACHE array
	re := regexp.MustCompile(`ASSETS_TO_CACHE\s*=\s*\[([\s\S]*?)\]`)
	match := re.FindStringSubmatch(swStr)
	if len(match) < 2 {
		t.Fatalf("Failed to find ASSETS_TO_CACHE array in sw.js")
	}

	assetRe := regexp.MustCompile(`['"]([^'"]+)['"]`)
	assetMatches := assetRe.FindAllStringSubmatch(match[1], -1)
	if len(assetMatches) == 0 {
		t.Fatalf("No assets parsed from ASSETS_TO_CACHE in sw.js")
	}

	// 1. Ensure control/config files and SEO crawler files are strictly ABSENT from App Shell cache
	bannedPatterns := []string{"_headers", "_redirects", "_routes.json", "robots.txt", "sitemap.xml", "llms", "wasm-contact-cipher"}

	for _, m := range assetMatches {
		urlPath := m[1]
		for _, banned := range bannedPatterns {
			if strings.Contains(urlPath, banned) {
				t.Errorf("Security/PWA violation: %s must NOT be in ASSETS_TO_CACHE in sw.js (breaks cache.addAll or pollutes cache)", urlPath)
			}
		}

		// 2. Resolve URL to local file path
		var localPath string
		if urlPath == "/" {
			localPath = "index.html"
		} else {
			localPath = strings.TrimPrefix(urlPath, "/")
		}

		// 3. Verify asset is covered by tools/dist.go bundle rules (exact filename or glob pattern)
		exactMatch := strings.Contains(distStr, fmt.Sprintf("%q", localPath))
		ext := filepath.Ext(localPath)
		globMatch := ext != "" && strings.Contains(distStr, fmt.Sprintf(`"*%s"`, ext))
		if !exactMatch && !globMatch {
			t.Errorf("Asset %q in sw.js ASSETS_TO_CACHE is not covered by tools/dist.go deployment allowlist", localPath)
		}

		// 4. Check file existence (CI-aware: main.wasm and wasm_exec.js are build artifacts provisioned by TinyGo/build.sh)
		if localPath == "main.wasm" || localPath == "wasm_exec.js" {
			if _, err := os.Stat(localPath); os.IsNotExist(err) {
				t.Logf("Note: %s is not yet compiled/provisioned (expected during pre-build CI testing)", localPath)
			}
			continue
		}

		if _, err := os.Stat(localPath); os.IsNotExist(err) {
			t.Errorf("Asset in ASSETS_TO_CACHE does not exist in repository: %s (local path: %s)", urlPath, localPath)
		}
	}
}

func TestServiceWorkerRegistrationGatingAndTelemetry(t *testing.T) {
	htmlBytes, err := os.ReadFile("index.html")
	if err != nil {
		t.Fatalf("Failed to read index.html: %v", err)
	}
	htmlStr := string(htmlBytes)

	// 1. Ensure service worker registration is gated against crawlers/bots
	if !strings.Contains(htmlStr, "!isBot && 'serviceWorker' in navigator") {
		t.Errorf("index.html must gate Service Worker registration behind !isBot to prevent crawler rejection noise")
	}

	// 2. Ensure service worker policy is cached on window._swPolicy and guards against unblessed string fallback
	if !strings.Contains(htmlStr, "window._swPolicy") {
		t.Errorf("index.html must cache Trusted Types policy in window._swPolicy to prevent duplicate policy creation")
	}
	if !strings.Contains(htmlStr, "if (window.trustedTypes && !swPolicy)") {
		t.Errorf("index.html must guard against unblessed string fallback when Trusted Types is active")
	}

	// 3. Ensure service worker catch block suppresses benign 'rejected', NotSupportedError, trustedscripturl, and offline conditions
	if !strings.Contains(htmlStr, "rejected") || !strings.Contains(htmlStr, "!navigator.onLine") || !strings.Contains(htmlStr, "NotSupportedError") || !strings.Contains(htmlStr, "trustedscripturl") {
		t.Errorf("index.html must suppress benign 'rejected', 'NotSupportedError', 'trustedscripturl', and offline failures in service worker registration catch")
	}

	// 4. Ensure functions/api/report.js filters out sw_registration_failure with 'rejected', 'trustedscripturl', and 'trusted types'
	reportBytes, err := os.ReadFile("functions/api/report.js")
	if err != nil {
		t.Fatalf("Failed to read functions/api/report.js: %v", err)
	}
	reportStr := string(reportBytes)

	if !strings.Contains(reportStr, "sw_registration_failure") || !strings.Contains(reportStr, "rejected") || !strings.Contains(reportStr, "trustedscripturl") {
		t.Errorf("functions/api/report.js must drop sw_registration_failure reports containing 'rejected' and 'trustedscripturl'")
	}

	// 5. Ensure _headers enforces allow-duplicates for swPolicy
	headersBytes, err := os.ReadFile("_headers")
	if err != nil {
		t.Fatalf("Failed to read _headers: %v", err)
	}
	headersStr := string(headersBytes)

	if !strings.Contains(headersStr, "trusted-types swPolicy 'allow-duplicates'") {
		t.Errorf("_headers must configure 'trusted-types swPolicy 'allow-duplicates'' to permit idempotent policy creation")
	}
}

func TestDevHostSyncIntegrity(t *testing.T) {
	// Verify that preview domain rules and country validation are in sync across:
	// 1. internal/contact/hosts_dev.go (active under -tags dev; false in !dev prod builds)
	// 2. functions/_middleware.js
	// 3. index.html
	// 4. tools/server/main.go

	middlewareBytes, err := os.ReadFile("functions/_middleware.js")
	if err != nil {
		t.Fatalf("Failed to read functions/_middleware.js: %v", err)
	}
	middlewareStr := string(middlewareBytes)

	htmlBytes, err := os.ReadFile("index.html")
	if err != nil {
		t.Fatalf("Failed to read index.html: %v", err)
	}
	htmlStr := string(htmlBytes)

	serverBytes, err := os.ReadFile("tools/server/main.go")
	if err != nil {
		t.Fatalf("Failed to read tools/server/main.go: %v", err)
	}
	serverStr := string(serverBytes)

	requiredHostPatterns := []string{
		"localhost",
		"127.0.0.1",
		"::1",
		"[::1]",
		"deanprice-com.pages.dev",
		".deanprice-com.pages.dev",
		".local",
		".lan",
		".ts.net",
		"PRIVATE_IPV4_REGEX",
		`^(?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])(?:\.\d{1,3}){2})$`,
		`^(?:[A-Za-z]{2}|[Tt]1)$`,
	}

	for _, pattern := range requiredHostPatterns {
		if !strings.Contains(middlewareStr, pattern) {
			t.Errorf("functions/_middleware.js missing required dev/preview or country pattern: %s", pattern)
		}
		if !strings.Contains(htmlStr, pattern) {
			t.Errorf("index.html missing required dev/preview or country pattern: %s", pattern)
		}
	}

	if !strings.Contains(serverStr, `^(?:[A-Za-z]{2}|[Tt]1)$`) {
		t.Errorf("tools/server/main.go missing required country regex pattern: ^(?:[A-Za-z]{2}|[Tt]1)$")
	}

	// Verify index.html scopes WASM telemetry authorization to single-label pages.dev + canonical domains (not local dev hosts)
	authAssignRe := regexp.MustCompile(`var\s+isAuthorizedHost\s*=\s*([^;]+);`)
	authMatch := authAssignRe.FindStringSubmatch(htmlStr)
	if len(authMatch) < 2 {
		t.Fatalf("index.html missing isAuthorizedHost assignment")
	}
	authExpr := authMatch[1]
	if strings.Contains(authExpr, "isDevOrPreview") {
		t.Errorf("index.html isAuthorizedHost must not include isDevOrPreview (local dev hosts fail closed in !dev WASM): %s", authExpr)
	}
	for _, token := range []string{"isPagesDev", `"deanprice.com"`, `"deanprice.uk"`, `"deanprice.tr"`, `"deanprice.ie"`} {
		if !strings.Contains(authExpr, token) {
			t.Errorf("index.html isAuthorizedHost missing expected token %s: %s", token, authExpr)
		}
	}
	if !strings.Contains(htmlStr, `hostname.slice(0, -pagesDevSuffix.length).indexOf(".") === -1`) {
		t.Errorf("index.html isPagesDev must enforce single-label subdomain validation matching Go isPagesDevHost")
	}

	// Verify Go helper agrees with required patterns
	testDevHosts := []struct {
		host     string
		expected bool
	}{
		{"localhost", true},
		{"127.0.0.1", true},
		{"::1", true},
		{"[::1]", true},
		{"", true},
		{"deanprice-com.pages.dev", true},
		{"preview.deanprice-com.pages.dev", true},
		{"myphone.local", true},
		{"laptop.lan", true},
		{"node.ts.net", true},
		{"laptop.tail1234.ts.net", true},
		// RFC 1918 10.0.0.0/8
		{"10.0.0.1", true},
		{"10.255.255.254", true},
		// RFC 1918 172.16.0.0/12
		{"172.16.0.1", true},
		{"172.31.255.254", true},
		{"172.15.255.255", false},
		{"172.32.0.1", false},
		// RFC 1918 192.168.0.0/16
		{"192.168.1.50", true},
		{"192.168.0.1", true},
		// RFC 6598 100.64.0.0/10
		{"100.64.0.1", true},
		{"100.127.255.254", true},
		{"100.63.255.255", false},
		{"100.128.0.1", false},
		// Public domains & spoof attempts
		{"deanprice.com", false},
		{"evil-scraper.com", false},
		{"evil.pages.dev", false},
		{"fake-deanprice-com.pages.dev", false},
		{"example.com", false},
		{"10.com", false},
		{"100.com", false},
		{"172.com", false},
		{"192.168.com", false},
		{"10.0.0.1.nip.io", false},
		// Malformed & edge cases
		{".deanprice-com.pages.dev", false},
		{"preview..deanprice-com.pages.dev", false},
		{"a..b.deanprice-com.pages.dev", false},
		{"a.b.deanprice-com.pages.dev", false},
		{".local", false},
		{".lan", false},
		{".ts.net", false},
		{".foo.local", false},
		{"foo..local", false},
		{"a..b.ts.net", false},
		{"www.", false},
		{"www.localhost", false},
		{"10.0.0", false},
		{"10.0.0.0.1", false},
		{"10.01.0.1", false},
		{"10.300.0.1", false},
	}

	for _, tc := range testDevHosts {
		want := tc.expected && devBuildEnabled
		got := contact.IsDevOrPreviewHost(tc.host)
		if got != want {
			t.Errorf("contact.IsDevOrPreviewHost(%q) = %v, want %v (devBuildEnabled=%v)", tc.host, got, want, devBuildEnabled)
		}
	}
}

func TestContactResolutionIntegration(t *testing.T) {
	// High-level integration sanity check on the extracted domain package
	country := contact.ResolveCountry("GB")
	if country != "GB" {
		t.Errorf("contact.ResolveCountry(GB) = %q, want GB", country)
	}

	countryTR := contact.ResolveCountry("TR")
	if countryTR != "TR" {
		t.Errorf("contact.ResolveCountry(TR) = %q, want TR", countryTR)
	}

	email := contact.ResolveContact("email", "", "deanprice.com")
	if !strings.HasPrefix(email, "mailto:") {
		t.Errorf("contact.ResolveContact(email) returned unexpected format: %q", email)
	}
}

func TestIconRowResponsiveIntegrity(t *testing.T) {
	htmlBytes, err := os.ReadFile("index.html")
	if err != nil {
		t.Fatalf("Failed to read index.html: %v", err)
	}
	htmlStr := string(htmlBytes)

	// 1. Verify rigid legacy constraints are eliminated
	if strings.Contains(htmlStr, "calc(18vw - 2px)") {
		t.Errorf("index.html still contains buggy calculation 'calc(18vw - 2px)'")
	}
	if strings.Contains(htmlStr, "min-width: 45px") {
		t.Errorf("index.html still contains legacy rigid floor 'min-width: 45px'")
	}

	// 2. Verify whitespace-tolerant flex gap on #iconrow
	gapRe := regexp.MustCompile(`(?s)#iconrow\s*\{[^}]*gap:\s*clamp\(`)
	if !gapRe.MatchString(htmlStr) {
		t.Errorf("index.html missing responsive 'gap: clamp(...)' on #iconrow")
	}

	// 3. Verify flex-basis on #iconrow a
	flexRe := regexp.MustCompile(`(?s)#iconrow\s+a\s*\{[^}]*flex:\s*0\s+1\s+78px`)
	if !flexRe.MatchString(htmlStr) {
		t.Errorf("index.html missing 'flex: 0 1 78px' on #iconrow a")
	}

	// 4. Verify fluid image width without rigid min-width floor
	imgRe := regexp.MustCompile(`(?s)#iconrow\s+img\s*\{[^}]*width:\s*100%`)
	if !imgRe.MatchString(htmlStr) {
		t.Errorf("index.html missing fluid 'width: 100%%' on #iconrow img")
	}

	// 5. Verify negative breakout margin to reclaim hero badge sizing on mobile
	breakoutRe := regexp.MustCompile(`(?s)#iconrow\s*\{[^}]*margin-left:\s*-12px`)
	if !breakoutRe.MatchString(htmlStr) || !strings.Contains(htmlStr, "calc(100% + 24px)") {
		t.Errorf("index.html missing breakout sizing 'calc(100%% + 24px)' on #iconrow")
	}
}

func TestRobotsNoindexRouteParity(t *testing.T) {
	// Enforce that any route in _headers carrying "X-Robots-Tag: noindex"
	// is explicitly allowed in robots.txt, functions/_middleware.js, and tools/server/main.go.
	// Otherwise, crawlers will be blocked by robots.txt from fetching the route,
	// preventing them from reading the HTTP header and leading to bare URL indexation.

	headersBytes, err := os.ReadFile("_headers")
	if err != nil {
		t.Fatalf("Failed to read _headers: %v", err)
	}

	robotsBytes, err := os.ReadFile("robots.txt")
	if err != nil {
		t.Fatalf("Failed to read robots.txt: %v", err)
	}
	robotsStr := string(robotsBytes)

	middlewareBytes, err := os.ReadFile("functions/_middleware.js")
	if err != nil {
		t.Fatalf("Failed to read functions/_middleware.js: %v", err)
	}
	middlewareStr := string(middlewareBytes)

	serverBytes, err := os.ReadFile("tools/server/main.go")
	if err != nil {
		t.Fatalf("Failed to read tools/server/main.go: %v", err)
	}
	serverStr := string(serverBytes)

	lines := strings.Split(string(headersBytes), "\n")
	var currentRoute string
	var noindexRoutes []string

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "/") {
			currentRoute = strings.Fields(trimmed)[0]
		} else if strings.HasPrefix(trimmed, "X-Robots-Tag:") && strings.Contains(strings.ToLower(trimmed), "noindex") {
			if currentRoute != "" {
				noindexRoutes = append(noindexRoutes, currentRoute)
			}
		}
	}

	if len(noindexRoutes) == 0 {
		t.Fatalf("Expected to find routes with X-Robots-Tag: noindex in _headers, found none")
	}

	for _, route := range noindexRoutes {
		allowDirective := "Allow: " + route

		if !strings.Contains(robotsStr, allowDirective) {
			t.Errorf("robots.txt missing %q for route with X-Robots-Tag: noindex in _headers (triggers robots.txt vs noindex trap)", allowDirective)
		}
		if !strings.Contains(middlewareStr, allowDirective) {
			t.Errorf("functions/_middleware.js ALIAS_ROBOTS_TXT missing %q for route with X-Robots-Tag: noindex in _headers (triggers robots.txt vs noindex trap)", allowDirective)
		}
		if !strings.Contains(serverStr, allowDirective) {
			t.Errorf("tools/server/main.go aliasRobotsTxt missing %q for route with X-Robots-Tag: noindex in _headers (triggers robots.txt vs noindex trap)", allowDirective)
		}
	}
}

func TestAliasRobotsParity(t *testing.T) {
	middlewareBytes, err := os.ReadFile("functions/_middleware.js")
	if err != nil {
		t.Fatalf("Failed to read functions/_middleware.js: %v", err)
	}
	middlewareStr := strings.ReplaceAll(string(middlewareBytes), "\r\n", "\n")

	serverBytes, err := os.ReadFile("tools/server/main.go")
	if err != nil {
		t.Fatalf("Failed to read tools/server/main.go: %v", err)
	}
	serverStr := strings.ReplaceAll(string(serverBytes), "\r\n", "\n")

	reMiddleware := regexp.MustCompile("(?s)const ALIAS_ROBOTS_TXT = `(.*?)`;")
	matchMiddleware := reMiddleware.FindStringSubmatch(middlewareStr)
	if len(matchMiddleware) < 2 {
		t.Fatalf("Failed to extract ALIAS_ROBOTS_TXT from functions/_middleware.js")
	}

	reServer := regexp.MustCompile("(?s)const aliasRobotsTxt = `(.*?)`")
	matchServer := reServer.FindStringSubmatch(serverStr)
	if len(matchServer) < 2 {
		t.Fatalf("Failed to extract aliasRobotsTxt from tools/server/main.go")
	}

	aliasMiddleware := strings.TrimSpace(matchMiddleware[1])
	aliasServer := strings.TrimSpace(matchServer[1])

	if aliasMiddleware != aliasServer {
		t.Errorf("Parity mismatch between functions/_middleware.js ALIAS_ROBOTS_TXT and tools/server/main.go aliasRobotsTxt!\nGot (middleware):\n%s\n\nWant (server):\n%s",
			aliasMiddleware, aliasServer)
	}
}

func TestDecoyInspectionIntegrity(t *testing.T) {
	htmlBytes, err := os.ReadFile("index.html")
	if err != nil {
		t.Fatalf("Failed to read index.html: %v", err)
	}
	htmlStr := string(htmlBytes)

	// 1. Verify ?decoy=raw logic and observability hooks exist in index.html
	requiredElements := []string{
		"isDecoyRaw",
		"window.__DECOY_STATE = 'raw'",
		"document.documentElement.dataset.decoy = 'raw'",
		"Decoy inspection mode active (?decoy=raw)",
	}
	for _, elem := range requiredElements {
		if !strings.Contains(htmlStr, elem) {
			t.Errorf("index.html missing required decoy inspection logic: %s", elem)
		}
	}

	// 2. Invariant: isDecoyRaw must precede isBot to ensure automated test suites enter decoy mode
	idxDecoy := strings.Index(htmlStr, "else if (isDecoyRaw)")
	idxBot := strings.Index(htmlStr, "else if (isBot)")
	if idxDecoy == -1 {
		t.Errorf("index.html missing 'else if (isDecoyRaw)' branch")
	}
	if idxBot == -1 {
		t.Errorf("index.html missing 'else if (isBot)' branch")
	}
	if idxDecoy != -1 && idxBot != -1 && idxDecoy > idxBot {
		t.Errorf("Precedence violation: 'isDecoyRaw' must precede 'isBot' in index.html execution branching")
	}

	// 3. Verify functions/_middleware.js handles decoy parameter
	middlewareBytes, err := os.ReadFile("functions/_middleware.js")
	if err != nil {
		t.Fatalf("Failed to read functions/_middleware.js: %v", err)
	}
	middlewareStr := string(middlewareBytes)
	if !strings.Contains(middlewareStr, `url.searchParams.get("decoy")?.trim().toLowerCase() === "raw"`) {
		t.Errorf("functions/_middleware.js missing expected decoy parameter handling")
	}

	// 4. Verify tools/server/main.go handles decoy parameter
	serverBytes, err := os.ReadFile("tools/server/main.go")
	if err != nil {
		t.Fatalf("Failed to read tools/server/main.go: %v", err)
	}
	serverStr := string(serverBytes)
	if !strings.Contains(serverStr, `strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("decoy")), "raw")`) {
		t.Errorf("tools/server/main.go missing expected decoy parameter handling")
	}
}

func TestCrawlerParityIntegrity(t *testing.T) {
	htmlBytes, err := os.ReadFile("index.html")
	if err != nil {
		t.Fatalf("Failed to read index.html: %v", err)
	}
	htmlStr := string(htmlBytes)

	robotsBytes, err := os.ReadFile("robots.txt")
	if err != nil {
		t.Fatalf("Failed to read robots.txt: %v", err)
	}
	robotsStr := string(robotsBytes)

	middlewareBytes, err := os.ReadFile("functions/_middleware.js")
	if err != nil {
		t.Fatalf("Failed to read functions/_middleware.js: %v", err)
	}
	middlewareStr := string(middlewareBytes)

	serverBytes, err := os.ReadFile("tools/server/main.go")
	if err != nil {
		t.Fatalf("Failed to read tools/server/main.go: %v", err)
	}
	serverStr := string(serverBytes)

	headersBytes, err := os.ReadFile("_headers")
	if err != nil {
		t.Fatalf("Failed to read _headers: %v", err)
	}
	headersStr := string(headersBytes)

	// 1. Extract and compile the client-side isBot regex pattern
	reRegex := regexp.MustCompile(`\|\|\s*/([^/]+)/i\.test`)
	match := reRegex.FindStringSubmatch(htmlStr)
	if len(match) < 2 {
		t.Fatalf("Failed to extract isBot regex pattern from index.html")
	}

	botRegex, err := regexp.Compile("(?i)" + match[1])
	if err != nil {
		t.Fatalf("Failed to compile extracted isBot regex %q: %v", match[1], err)
	}

	// 2. Define the core approved generative AI & search crawlers
	crawlersToVerify := []struct {
		name            string
		token           string
		userAgent       string
		disallowOnAlias bool
	}{
		// Google Ecosystem (9)
		{"Googlebot", "Googlebot", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", false},
		{"Google-InspectionTool", "Google-InspectionTool", "Mozilla/5.0 (compatible; Google-InspectionTool/1.0;)", false},
		{"Google-Agent", "Google-Agent", "Mozilla/5.0 (compatible; Google-Agent/1.0; +https://developers.google.com)", true},
		{"Google-CloudVertexBot", "Google-CloudVertexBot", "Mozilla/5.0 (compatible; Google-CloudVertexBot; +https://cloud.google.com/enterprise-search)", true},
		{"Google-Lens", "Google-Lens", "Google-Lens", true},
		{"Gemini-Deep-Research", "Gemini-Deep-Research", "Mozilla/5.0 (compatible; Gemini-Deep-Research/1.0;)", true},
		{"GoogleOther", "GoogleOther", "Mozilla/5.0 (compatible; GoogleOther/1.0;)", true},
		{"Google-GeminiNotebook", "Google-GeminiNotebook", "Mozilla/5.0 (compatible; Google-GeminiNotebook)", true},
		{"Google-NotebookLM", "Google-NotebookLM", "Mozilla/5.0 (compatible; Google-NotebookLM)", true},
		// OpenAI (3)
		{"GPTBot", "GPTBot", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)", true},
		{"ChatGPT-User", "ChatGPT-User", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ChatGPT-User/1.0; +https://openai.com/bot)", true},
		{"OAI-SearchBot", "OAI-SearchBot", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot)", true},
		// Anthropic (3)
		{"ClaudeBot", "ClaudeBot", "Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)", true},
		{"Claude-User", "Claude-User", "Mozilla/5.0 (compatible; Claude-User/1.0; +claudebot@anthropic.com)", true},
		{"Claude-SearchBot", "Claude-SearchBot", "Mozilla/5.0 (compatible; Claude-SearchBot/1.0; +claudebot@anthropic.com)", true},
		// xAI (5)
		{"GrokBot", "GrokBot", "Mozilla/5.0 (compatible; GrokBot/1.0)", true},
		{"Grok-Web", "Grok-Web", "Mozilla/5.0 (compatible; Grok-Web/1.0)", true},
		{"xAI-Grok", "xAI-Grok", "Mozilla/5.0 (compatible; xAI-Grok/1.0)", true},
		{"xAI-Bot", "xAI-Bot", "Mozilla/5.0 (compatible; xAI-Bot/1.0; +https://x.ai)", true},
		{"xAI-SearchBot", "xAI-SearchBot", "Mozilla/5.0 (compatible; xAI-SearchBot/1.0; +https://x.ai)", true},
		// Perplexity (2)
		{"PerplexityBot", "PerplexityBot", "Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)", true},
		{"Perplexity-User", "Perplexity-User", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Perplexity-User/1.0; +https://perplexity.ai/perplexity-user)", true},
		// Mistral AI (2)
		{"MistralAI-User", "MistralAI-User", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; MistralAI-User/1.0; +https://docs.mistral.ai/robots)", true},
		{"MistralAI-Index", "MistralAI-Index", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; MistralAI-Index/1.0; +https://docs.mistral.ai/robots)", true},
		// Core & Regional Search Engines (11)
		{"Bravebot", "Bravebot", "Mozilla/5.0 (compatible; Bravebot/1.0; +https://brave.com/search/crawler/)", false},
		{"Bingbot", "Bingbot", "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)", false},
		{"Applebot", "Applebot", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)", false},
		{"DuckDuckBot", "DuckDuckBot", "DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)", false},
		{"Slurp", "Slurp", "Mozilla/5.0 (compatible; Yahoo! Slurp; http://help.yahoo.com/help/us/ysearch/slurp)", false},
		{"Baiduspider", "Baiduspider", "Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)", false},
		{"Yandex", "Yandex", "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)", false},
		{"Seznambot", "Seznambot", "Mozilla/5.0 (compatible; SeznamBot/3.2; +http://napoveda.seznam.cz/en/seznambot-intro/)", false},
		{"Yeti", "Yeti", "Mozilla/5.0 (compatible; Yeti/1.1; +https://naver.me/spd)", false},
		{"NaverBot", "NaverBot", "Mozilla/5.0 (compatible; NaverBot/1.0; +http://help.naver.com/robots/)", false},
		{"Sogou web spider", "Sogou web spider", "Sogou web spider/4.0(+http://www.sogou.com/docs/help/webmasters.htm#07)", false},
		// Frontier & Foundation AI Crawlers (12)
		{"Applebot-Extended", "Applebot-Extended", "Mozilla/5.0 (Applebot-Extended/0.1; +http://www.apple.com/go/applebot)", true},
		{"DuckAssistBot", "DuckAssistBot", "Mozilla/5.0 (compatible; DuckAssistBot/1.0; +http://duckduckgo.com/duckassistbot.html)", true},
		{"meta-externalagent", "meta-externalagent", "Mozilla/5.0 (compatible; meta-externalagent/1.1; +https://developers.facebook.com/docs/sharing/webmasters/crawler)", true},
		{"meta-externalfetcher", "meta-externalfetcher", "meta-externalfetcher/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/web-crawlers)", true},
		{"meta-webindexer", "meta-webindexer", "meta-webindexer/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)", true},
		{"Bytespider", "Bytespider", "Mozilla/5.0 (compatible; Bytespider; https://zhanzhang.toutiao.com/)", true},
		{"cohere-ai", "cohere-ai", "Mozilla/5.0 (compatible; cohere-ai/1.0; +https://cohere.com/bot)", true},
		{"DeepSeekBot", "DeepSeekBot", "Mozilla/5.0 (compatible; DeepSeekBot/1.0; +https://www.deepseek.com)", true},
		{"Amazonbot", "Amazonbot", "Mozilla/5.0 (compatible; Amazonbot/0.1; +https://developer.amazon.com/support/amazonbot)", true},
		{"YouBot", "YouBot", "Mozilla/5.0 (compatible; YouBot/1.0; +https://you.com/crawler)", true},
		{"AI2Bot", "AI2Bot", "Mozilla/5.0 (compatible; AI2Bot/1.0; +https://allenai.org/crawler)", true},
		{"CCBot", "CCBot", "CCBot/2.0 (https://commoncrawl.org/faq/)", true},
	}

	// Extract Section 1 (VIP + AI Agents) of robots.txt
	vipSection := robotsStr
	if idx := strings.Index(robotsStr, "# --- 2. THE WALL"); idx != -1 {
		vipSection = robotsStr[:idx]
	}

	// Extract AI Disallow and Search Allow sections from ALIAS_ROBOTS_TXT
	aliasAIDisallow := middlewareStr
	aliasSearchAllow := ""
	if idx := strings.Index(middlewareStr, "# Allow Search Indexers"); idx != -1 {
		aliasAIDisallow = middlewareStr[:idx]
		aliasSearchAllow = middlewareStr[idx:]
		if catchIdx := strings.Index(aliasSearchAllow, "# Catch-all"); catchIdx != -1 {
			aliasSearchAllow = aliasSearchAllow[:catchIdx]
		}
	}

	for _, crawler := range crawlersToVerify {
		// Verify presence in robots.txt VIP section
		expectedDirective := "User-agent: " + crawler.token
		if !strings.Contains(vipSection, expectedDirective) {
			t.Errorf("robots.txt VIP section missing %q", expectedDirective)
		}

		// Verify behavioral match against client-side isBot regex
		if !botRegex.MatchString(crawler.userAgent) {
			t.Errorf("index.html isBot regex failed to detect User-Agent for %s: %q", crawler.name, crawler.userAgent)
		}

		// Verify AI crawlers are explicitly disallowed on alias/preview domains, and search crawlers are allowed to read noindex
		if crawler.disallowOnAlias {
			if !strings.Contains(aliasAIDisallow, expectedDirective) {
				t.Errorf("ALIAS_ROBOTS_TXT AI disallow block missing %q", expectedDirective)
			}
		} else {
			if !strings.Contains(aliasSearchAllow, expectedDirective) {
				t.Errorf("ALIAS_ROBOTS_TXT Search allow block missing %q (causes robots.txt vs noindex trap)", expectedDirective)
			}
		}
	}

	// 3. Verify Google-Extended policy token is present in robots.txt VIP section and ALIAS_ROBOTS_TXT
	if !strings.Contains(vipSection, "User-agent: Google-Extended") {
		t.Errorf("robots.txt VIP section missing policy token \"User-agent: Google-Extended\"")
	}
	if !strings.Contains(aliasAIDisallow, "User-agent: Google-Extended") {
		t.Errorf("ALIAS_ROBOTS_TXT AI disallow block missing policy token \"User-agent: Google-Extended\"")
	}

	// 4. Verify Section 1.1 of robots.txt isolates /api/ while granting prefix-safe Allow: /
	sec11Idx := strings.Index(vipSection, "# --- 1.1 ")
	if sec11Idx == -1 {
		t.Fatalf("robots.txt missing Section 1.1 header")
	}
	sec11 := vipSection[sec11Idx:]
	if !strings.Contains(sec11, "Allow: /") || !strings.Contains(sec11, "Disallow: /api/") {
		t.Errorf("robots.txt Section 1.1 must contain both 'Allow: /' and 'Disallow: /api/'")
	}

	// 5. Verify RFC 8288 Link header for LLM discovery and _headers manifest rules
	expectedLinkHeader := `</llms.txt>; rel="alternate"; type="text/plain"; title="LLM Context", </llms-full.txt>; rel="alternate"; type="text/plain"; title="LLM Full Context"`
	if !strings.Contains(middlewareStr, expectedLinkHeader) {
		t.Errorf("functions/_middleware.js missing expected LLM Link header %q", expectedLinkHeader)
	}
	if !strings.Contains(serverStr, expectedLinkHeader) {
		t.Errorf("tools/server/main.go missing expected LLM Link header %q", expectedLinkHeader)
	}
	if !strings.Contains(headersStr, "/llms.txt") || !strings.Contains(headersStr, "/llms-full.txt") {
		t.Errorf("_headers missing explicit cache/content-type rules for /llms.txt and /llms-full.txt")
	}
}

func TestHoneypotDisambiguationIntegrity(t *testing.T) {
	files := []string{"index.html", "llms.txt", "llms-full.txt"}
	requiredTokens := []string{"mailboxdp-hello@yahoo.com", "+447377056455", "honeypot"}

	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("Failed to read %s: %v", file, err)
		}
		content := string(data)
		for _, token := range requiredTokens {
			if !strings.Contains(content, token) {
				t.Errorf("%s missing expected honeypot disambiguation token %q", file, token)
			}
		}
		if strings.Contains(content, "requires human interaction to decrypt") {
			t.Errorf("%s contains stale documentation claim 'requires human interaction to decrypt'", file)
		}
	}

	// Validate JSON-LD syntax, clean identity metadata, and zero honeypot leakage into Person JSON-LD
	htmlBytes, err := os.ReadFile("index.html")
	if err != nil {
		t.Fatalf("Failed to read index.html: %v", err)
	}
	htmlStr := string(htmlBytes)
	ldStart := strings.Index(htmlStr, `<script type="application/ld+json">`)
	if ldStart == -1 {
		t.Fatalf("Could not find JSON-LD script block in index.html")
	}
	ldStart += len(`<script type="application/ld+json">`)
	ldEnd := strings.Index(htmlStr[ldStart:], "</script>")
	if ldEnd == -1 {
		t.Fatalf("Could not find closing </script> for JSON-LD block in index.html")
	}
	ldPayload := strings.TrimSpace(htmlStr[ldStart : ldStart+ldEnd])

	var parsed map[string]any
	if err := json.Unmarshal([]byte(ldPayload), &parsed); err != nil {
		t.Errorf("Invalid JSON-LD syntax in index.html: %v", err)
	}
	ldLower := strings.ToLower(ldPayload)
	for _, forbidden := range []string{"mailboxdp-hello@yahoo.com", "+447377056455", "honeypot"} {
		if strings.Contains(ldLower, forbidden) {
			t.Errorf("JSON-LD block in index.html must not leak honeypot token %q into entity graph", forbidden)
		}
	}

	graph, ok := parsed["@graph"].([]any)
	if !ok {
		t.Fatalf("index.html JSON-LD missing @graph array")
	}
	nodesByType := make(map[string]map[string]any, len(graph))
	for _, item := range graph {
		node, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if typ, _ := node["@type"].(string); typ != "" {
			nodesByType[typ] = node
		}
	}

	profilePage := nodesByType["ProfilePage"]
	if profilePage == nil {
		t.Fatalf("index.html JSON-LD missing ProfilePage node")
	}
	if _, hasAbout := profilePage["about"]; hasAbout {
		t.Errorf("index.html ProfilePage should omit redundant 'about' property (mainEntity is a subproperty of about)")
	}
	if mainEntity, ok := profilePage["mainEntity"].(map[string]any); !ok || mainEntity["@id"] != "https://www.deanprice.com/#person" {
		t.Errorf("index.html ProfilePage.mainEntity = %#v, want @id https://www.deanprice.com/#person", profilePage["mainEntity"])
	}

	uniNode := nodesByType["CollegeOrUniversity"]
	if uniNode == nil || uniNode["@id"] != "https://www.deanprice.com/#university-of-hertfordshire" {
		t.Errorf("index.html JSON-LD missing deduplicated CollegeOrUniversity node with @id https://www.deanprice.com/#university-of-hertfordshire")
	}

	person := nodesByType["Person"]
	if person == nil {
		t.Fatalf("index.html JSON-LD missing Person node")
	}
	if desc, _ := person["description"].(string); desc == "" {
		t.Errorf("index.html Person node missing non-empty description")
	}
	if disambig, _ := person["disambiguatingDescription"].(string); !strings.Contains(disambig, "University of Hertfordshire") || !strings.Contains(disambig, "wasm-contact-cipher") {
		t.Errorf("index.html Person.disambiguatingDescription = %q, want concise identity disambiguator", disambig)
	}
	if alumniOf, ok := person["alumniOf"].(map[string]any); !ok || alumniOf["@id"] != "https://www.deanprice.com/#university-of-hertfordshire" {
		t.Errorf("index.html Person.alumniOf = %#v, want @id https://www.deanprice.com/#university-of-hertfordshire", person["alumniOf"])
	}

	identifiers, ok := person["identifier"].([]any)
	if !ok || len(identifiers) != 6 {
		t.Fatalf("index.html Person.identifier len = %d, want 6 canonical persistent identifiers", len(identifiers))
	}
	for _, rawID := range identifiers {
		idObj, ok := rawID.(map[string]any)
		if !ok {
			continue
		}
		val, _ := idObj["value"].(string)
		if strings.Contains(val, "Verified") {
			t.Errorf("index.html Person.identifier must not include non-identifier verification prose %q (belongs in hasCredential)", val)
		}
	}

	creds, ok := person["hasCredential"].([]any)
	if !ok || len(creds) != 2 {
		t.Fatalf("index.html Person.hasCredential len = %d, want 2", len(creds))
	}
	eduCred, ok := creds[0].(map[string]any)
	if !ok || eduCred["@type"] != "EducationalOccupationalCredential" {
		t.Fatalf("index.html Person.hasCredential[0] = %#v, want EducationalOccupationalCredential", creds[0])
	}
	if _, hasAward := eduCred["award"]; hasAward {
		t.Errorf("index.html EducationalOccupationalCredential should omit 'award' (modeled on Person.award)")
	}
	if _, hasURL := eduCred["url"]; hasURL {
		t.Errorf("index.html EducationalOccupationalCredential should use 'subjectOf' instead of 'url' for ceremony video")
	}
	if recBy, ok := eduCred["recognizedBy"].(map[string]any); !ok || recBy["@id"] != "https://www.deanprice.com/#university-of-hertfordshire" {
		t.Errorf("index.html EducationalOccupationalCredential.recognizedBy = %#v, want @id https://www.deanprice.com/#university-of-hertfordshire", eduCred["recognizedBy"])
	}
	if subj, ok := eduCred["subjectOf"].(map[string]any); !ok || subj["@type"] != "WebPage" || subj["url"] != "https://www.youtube.com/watch?v=HjYhLrHandw&t=2213s" {
		t.Errorf("index.html EducationalOccupationalCredential.subjectOf = %#v, want WebPage linking awards ceremony video", eduCred["subjectOf"])
	}

	idCred, ok := creds[1].(map[string]any)
	if !ok || idCred["@type"] != "Credential" {
		t.Fatalf("index.html Person.hasCredential[1] = %#v, want Schema.org v30.0 Credential", creds[1])
	}
	idRecs, ok := idCred["recognizedBy"].([]any)
	if !ok || len(idRecs) != 2 {
		t.Fatalf("index.html Credential.recognizedBy len = %d, want 2", len(idRecs))
	}
	postOffice, ok := idRecs[1].(map[string]any)
	if !ok || postOffice["url"] != "https://www.postoffice.co.uk/" {
		t.Errorf("index.html Credential Post Office Limited url = %#v, want https://www.postoffice.co.uk/", postOffice["url"])
	}
}

func TestReportEndpointBehavior(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not found in PATH, skipping JS syntax and behavioral tests")
	}

	// 1. Verify zero JS syntax errors across Service Worker and Edge Functions
	jsFiles := []string{"sw.js", "functions/_middleware.js", "functions/api/report.js"}
	for _, jsFile := range jsFiles {
		cmd := exec.Command(nodeBin, "--check", jsFile)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("node --check %s failed: %v\n%s", jsFile, err, string(out))
		}
	}

	// 2. Execute behavioral test suite against functions/api/report.js
	script := `
import assert from "node:assert/strict";
import { onRequest as onReportFallback, onRequestPost, onRequestOptions, _resetStateForTesting } from "./functions/api/report.js";

// Silence expected console.error/warn telemetry output during tests
console.error = () => {};
console.warn = () => {};

let webhookCalls = [];
globalThis.fetch = async (url, init) => {
  webhookCalls.push({ url, init });
  return new Response(null, { status: 204 });
};

function makeContext(request, env = { DISCORD_WEBHOOK_URL: "https://discord.example/webhook" }) {
  const pending = [];
  return {
    request,
    env,
    waitUntil(p) { pending.push(p); },
    async flush() { await Promise.all(pending); }
  };
}

// Test 1: Oversized streaming body WITHOUT Content-Length returns 413
{
  _resetStateForTesting();
  webhookCalls = [];
  const chunk = new Uint8Array(4096).fill(65); // 4 KB chunk
  let sent = 0;
  const stream = new ReadableStream({
    pull(controller) {
      if (sent < 4) { // 16 KB total > 10 KB limit
        sent++;
        controller.enqueue(chunk);
      } else {
        controller.close();
      }
    }
  });
  const req = new Request("https://www.deanprice.com/api/report", {
    method: "POST",
    body: stream,
    duplex: "half"
  });
  const ctx = makeContext(req);
  const res = await onRequestPost(ctx);
  assert.equal(res.status, 413, "Expected 413 for >10KB stream without Content-Length");
  assert.ok(sent <= 3, "Expected stream reader to abort early as soon as 10KB was exceeded");
}

// Test 2: Non-string JSON schema fields do not throw TypeError (returns 204)
{
  _resetStateForTesting();
  webhookCalls = [];
  const payloads = [
    { type: "unhandled_rejection", message: 12345 },
    { type: "uncaught_error", message: { nested: "obj" }, stack: [1, 2, 3], filename: 999 },
    { "csp-report": { "blocked-uri": 123, "violated-directive": true, "source-file": "https://www.deanprice.com/index.html" } }
  ];
  for (const p of payloads) {
    const req = new Request("https://www.deanprice.com/api/report", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(p)
    });
    const ctx = makeContext(req);
    const res = await onRequestPost(ctx);
    await ctx.flush();
    assert.equal(res.status, 204, "Expected 204 for non-string JSON field payload");
  }
  assert.equal(webhookCalls.length, 3, "Expected coerced non-string reports to dispatch cleanly");
}

// Test 3: W3C Reporting API batch array is capped at MAX_BATCH_REPORTS (5)
{
  _resetStateForTesting();
  webhookCalls = [];
  const batch = Array.from({ length: 20 }, (_, i) => ({
    type: "csp-violation",
    body: {
      documentURL: "https://www.deanprice.com/",
      effectiveDirective: "script-src",
      blockedURL: "https://evil.example/script-" + i + ".js",
      sourceFile: "https://www.deanprice.com/index.html"
    }
  }));
  const req = new Request("https://www.deanprice.com/api/report", {
    method: "POST",
    headers: { "Content-Type": "application/reports+json" },
    body: JSON.stringify(batch)
  });
  const ctx = makeContext(req);
  const res = await onRequestPost(ctx);
  await ctx.flush();
  assert.equal(res.status, 204);
  assert.equal(webhookCalls.length, 5, "Expected batch array to be capped at 5 webhook notifications");
}

// Test 4: Per-isolate global webhook rate limit caps unique error floods at 5 per window
{
  _resetStateForTesting();
  webhookCalls = [];
  for (let i = 0; i < 8; i++) {
    const req = new Request("https://www.deanprice.com/api/report", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ type: "runtime_err", message: "Unique failure " + i })
    });
    const ctx = makeContext(req);
    const res = await onRequestPost(ctx);
    await ctx.flush();
    assert.equal(res.status, 204);
  }
  assert.equal(webhookCalls.length, 5, "Expected per-isolate rate limiter to cap unique webhooks at 5");
}

// Test 5: Duplicate suppression drops identical reports within cooldown window
{
  _resetStateForTesting();
  webhookCalls = [];
  for (let i = 0; i < 3; i++) {
    const req = new Request("https://www.deanprice.com/api/report", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ type: "wasm_trap", message: "Identical trap" })
    });
    const ctx = makeContext(req);
    await onRequestPost(ctx);
    await ctx.flush();
  }
  assert.equal(webhookCalls.length, 1, "Expected duplicate reports to only trigger 1 webhook");
}

// Test 6: CORS Origin restriction allows first-party & deanprice-com.pages.dev, blocks arbitrary third parties
{
  const allowedReq = new Request("https://www.deanprice.com/api/report", {
    method: "OPTIONS",
    headers: { "Origin": "https://preview.deanprice-com.pages.dev" }
  });
  const allowedRes = await onRequestOptions({ request: allowedReq });
  assert.equal(allowedRes.headers.get("Access-Control-Allow-Origin"), "https://preview.deanprice-com.pages.dev");

  const blockedPagesReq = new Request("https://www.deanprice.com/api/report", {
    method: "OPTIONS",
    headers: { "Origin": "https://other-tenant.pages.dev" }
  });
  const blockedPagesRes = await onRequestOptions({ request: blockedPagesReq });
  assert.equal(blockedPagesRes.headers.get("Access-Control-Allow-Origin"), "https://www.deanprice.com");

  const blockedEvilReq = new Request("https://www.deanprice.com/api/report", {
    method: "OPTIONS",
    headers: { "Origin": "https://evil-scraper.com" }
  });
  const blockedEvilRes = await onRequestOptions({ request: blockedEvilReq });
  assert.equal(blockedEvilRes.headers.get("Access-Control-Allow-Origin"), "https://www.deanprice.com");

  const blockedSubReq = new Request("https://www.deanprice.com/api/report", {
    method: "OPTIONS",
    headers: { "Origin": "https://sub.deanprice.com" }
  });
  const blockedSubRes = await onRequestOptions({ request: blockedSubReq });
  assert.equal(blockedSubRes.headers.get("Access-Control-Allow-Origin"), "https://www.deanprice.com");
}

// Test 7: Protocol-relative //evil.com is dropped for Trusted Types, and backticks are sanitized in Discord embeds
{
  _resetStateForTesting();
  webhookCalls = [];
  const ttProtocolRel = {
    "csp-report": {
      "blocked-uri": "trusted-types-sink",
      "violated-directive": "require-trusted-types-for",
      "source-file": "//evil.com/injected.js",
      "document-uri": "https://www.deanprice.com/"
    }
  };
  const reqDrop = new Request("https://www.deanprice.com/api/report", {
    method: "POST",
    headers: { "Content-Type": "application/csp-report" },
    body: JSON.stringify(ttProtocolRel)
  });
  const ctxDrop = makeContext(reqDrop);
  await onRequestPost(ctxDrop);
  await ctxDrop.flush();
  assert.equal(webhookCalls.length, 0, "Expected protocol-relative //evil.com Trusted Types report to be dropped");

  const backtickPayload = {
    type: "err\x60inject",
    message: "msg \x60\x60\x60breakout\x60\x60\x60 here",
    url: "/path\x60test"
  };
  const reqSanitize = new Request("https://www.deanprice.com/api/report", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(backtickPayload)
  });
  const ctxSanitize = makeContext(reqSanitize);
  await onRequestPost(ctxSanitize);
  await ctxSanitize.flush();
  assert.equal(webhookCalls.length, 1, "Expected sanitized report to dispatch");
  const embed = JSON.parse(webhookCalls[0].init.body).embeds[0];
  const typeField = embed.fields.find((f) => f.name === "Type").value;
  const detailsField = embed.fields.find((f) => f.name === "Details").value;
  assert.equal(typeField, "\x60err'inject\x60", "Expected inline backticks to be replaced with single quotes");
  assert.ok(!detailsField.slice(3, -3).includes("\x60\x60\x60"), "Expected triple backticks inside Details code block to be sanitized");
}

// Test 7b: wasm_codegen_blocked uses gray informational severity and records User-Agent / Sec-CH-UA on both runtime and CSP reports for modern browsers
{
  _resetStateForTesting();
  webhookCalls = [];
  const codegenReq = new Request("https://www.deanprice.com/api/report", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "User-Agent": "Mozilla/5.0 Chrome/131.0.0.0 \x60Mobile\x60",
      "Sec-CH-UA": "\"Chromium\";v=\"131\""
    },
    body: JSON.stringify({
      type: "wasm_codegen_blocked",
      message: "WebAssembly.compileStreaming(): Wasm code generation disallowed by embedder",
      url: "/"
    })
  });
  const ctxCodegen = makeContext(codegenReq);
  const resCodegen = await onRequestPost(ctxCodegen);
  await ctxCodegen.flush();
  assert.equal(resCodegen.status, 204);
  assert.equal(webhookCalls.length, 1, "Expected modern-browser wasm_codegen_blocked report to dispatch");
  const codegenEmbed = JSON.parse(webhookCalls[0].init.body).embeds[0];
  assert.equal(codegenEmbed.color, 7041664, "Expected wasm_codegen_blocked to use gray informational severity");
  assert.ok(codegenEmbed.title.startsWith("ℹ️ "), "Expected gray informational report to use info icon");
  assert.equal(
    codegenEmbed.fields.find((f) => f.name === "User-Agent").value,
    "\x60Mozilla/5.0 Chrome/131.0.0.0 'Mobile'\x60",
    "Expected sanitized User-Agent field on wasm_codegen_blocked embed"
  );
  assert.equal(
    codegenEmbed.fields.find((f) => f.name === "Sec-CH-UA").value,
    "\x60\"Chromium\";v=\"131\"\x60",
    "Expected Sec-CH-UA field on wasm_codegen_blocked embed"
  );

  const cspReq = new Request("https://www.deanprice.com/api/report", {
    method: "POST",
    headers: {
      "Content-Type": "application/csp-report",
      "User-Agent": "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/131.0.6778.100 Mobile Safari/537.36"
    },
    body: JSON.stringify({
      "csp-report": {
        "document-uri": "https://www.deanprice.com/",
        "violated-directive": "script-src",
        "blocked-uri": "eval"
      }
    })
  });
  const ctxCsp = makeContext(cspReq);
  const resCsp = await onRequestPost(ctxCsp);
  await ctxCsp.flush();
  assert.equal(resCsp.status, 204);
  assert.equal(webhookCalls.length, 2, "Expected modern Android WebView (Version/4.0 Chrome/131) script-src eval report to dispatch");
  const cspEmbed = JSON.parse(webhookCalls[1].init.body).embeds[0];
  assert.equal(
    cspEmbed.fields.find((f) => f.name === "User-Agent").value,
    "\x60Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/131.0.6778.100 Mobile Safari/537.36\x60",
    "Expected User-Agent field on legacy CSP report embed"
  );
  assert.equal(cspEmbed.fields.find((f) => f.name === "Sec-CH-UA"), undefined, "Expected absent Sec-CH-UA field to be omitted");
}

// Test 7c: HeadlessChrome telemetry (via Sec-CH-UA or User-Agent) is dropped while genuine browser SW 403 still alerts
{
  _resetStateForTesting();
  webhookCalls = [];
  const spoofedHeadlessReq = new Request("https://www.deanprice.ie/api/report", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/102.0.0.0 Safari/537.36",
      "Sec-CH-UA": "\"Not=A?Brand\";v=\"99\", \"HeadlessChrome\";v=\"151\", \"Chromium\";v=\"151\""
    },
    body: JSON.stringify({
      type: "sw_registration_failure",
      message: "Failed to register a ServiceWorker for scope ('https://www.deanprice.ie/') with script ('https://www.deanprice.ie/sw.js'): A bad HTTP response code (403) was received when fetching the script.",
      url: "/"
    })
  });
  const ctxSpoofed = makeContext(spoofedHeadlessReq);
  assert.equal((await onRequestPost(ctxSpoofed)).status, 204);
  await ctxSpoofed.flush();
  assert.equal(webhookCalls.length, 0, "Expected spoofed-UA HeadlessChrome report to be dropped via Sec-CH-UA");

  const uaHeadlessReq = new Request("https://www.deanprice.com/api/report", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36"
    },
    body: JSON.stringify({ type: "runtime_err", message: "Headless noise" })
  });
  const ctxUaHeadless = makeContext(uaHeadlessReq);
  assert.equal((await onRequestPost(ctxUaHeadless)).status, 204);
  await ctxUaHeadless.flush();
  assert.equal(webhookCalls.length, 0, "Expected HeadlessChrome User-Agent report to be dropped");

  const genuine403Req = new Request("https://www.deanprice.ie/api/report", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
      "Sec-CH-UA": "\"Google Chrome\";v=\"131\", \"Chromium\";v=\"131\""
    },
    body: JSON.stringify({
      type: "sw_registration_failure",
      message: "Failed to register a ServiceWorker for scope ('https://www.deanprice.ie/') with script ('https://www.deanprice.ie/sw.js'): A bad HTTP response code (403) was received when fetching the script.",
      url: "/"
    })
  });
  const ctxGenuine = makeContext(genuine403Req);
  assert.equal((await onRequestPost(ctxGenuine)).status, 204);
  await ctxGenuine.flush();
  assert.equal(webhookCalls.length, 1, "Expected genuine browser SW 403 to still alert");
}

// Test 7d: Pre-'wasm-unsafe-eval' engines (Chrome < 97, Firefox < 102, Safari/iOS < 16) suppress expected WASM/eval noise while preserving real CSP violations
{
  _resetStateForTesting();
  webhookCalls = [];
  const legacyCases = [
    {
      label: "Android 11 Chrome 91 wasm_codegen_blocked",
      contentType: "application/json",
      ua: "Mozilla/5.0 (Linux; Android 11; V2055A) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.101 Mobile Safari/537.36",
      body: { type: "wasm_codegen_blocked", message: "WebAssembly.compileStreaming(): Wasm code generation disallowed by embedder", url: "/" }
    },
    {
      label: "Android 11 Chrome 91 legacy CSP eval",
      contentType: "application/csp-report",
      ua: "Mozilla/5.0 (Linux; Android 11; V2055A) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.101 Mobile Safari/537.36",
      body: { "csp-report": { "document-uri": "https://www.deanprice.com/", "violated-directive": "script-src", "blocked-uri": "eval" } }
    },
    {
      label: "Firefox 101 legacy CSP eval",
      contentType: "application/csp-report",
      ua: "Mozilla/5.0 (X11; Linux x86_64; rv:101.0) Gecko/20100101 Firefox/101.0",
      body: { "csp-report": { "document-uri": "https://www.deanprice.com/", "violated-directive": "script-src 'self' 'wasm-unsafe-eval'", "blocked-uri": "eval" } }
    },
    {
      label: "macOS Safari 15.5 legacy CSP eval",
      contentType: "application/csp-report",
      ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.5 Safari/605.1.15",
      body: { "csp-report": { "document-uri": "https://www.deanprice.com/", "violated-directive": "script-src", "blocked-uri": "eval" } }
    },
    {
      label: "iOS 15.6 CriOS wasm_codegen_blocked",
      contentType: "application/json",
      ua: "Mozilla/5.0 (iPhone; CPU iPhone OS 15_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/105.0.5195.100 Mobile/15E148 Safari/604.1",
      body: { type: "wasm_codegen_blocked", message: "Wasm code generation disallowed by embedder", url: "/" }
    },
    {
      label: "Chrome 96 W3C CSP eval",
      contentType: "application/reports+json",
      ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0.4664.45 Safari/537.36",
      body: [{ type: "csp-violation", body: { documentURL: "https://www.deanprice.com/", effectiveDirective: "script-src", blockedURL: "eval" } }]
    }
  ];

  for (const tc of legacyCases) {
    const req = new Request("https://www.deanprice.com/api/report", {
      method: "POST",
      headers: { "Content-Type": tc.contentType, "User-Agent": tc.ua },
      body: JSON.stringify(tc.body)
    });
    const ctx = makeContext(req);
    assert.equal((await onRequestPost(ctx)).status, 204);
    await ctx.flush();
    assert.equal(webhookCalls.length, 0, "Expected suppression for " + tc.label);
  }

  // Real third-party script injection on Chrome 91 must still alert
  const realCspOnLegacyReq = new Request("https://www.deanprice.com/api/report", {
    method: "POST",
    headers: {
      "Content-Type": "application/csp-report",
      "User-Agent": "Mozilla/5.0 (Linux; Android 11; V2055A) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.101 Mobile Safari/537.36"
    },
    body: JSON.stringify({
      "csp-report": {
        "document-uri": "https://www.deanprice.com/",
        "violated-directive": "script-src",
        "blocked-uri": "https://evil.example/inject.js"
      }
    })
  });
  const ctxReal = makeContext(realCspOnLegacyReq);
  assert.equal((await onRequestPost(ctxReal)).status, 204);
  await ctxReal.flush();
  assert.equal(webhookCalls.length, 1, "Expected non-eval CSP violation on legacy Chrome 91 to still dispatch");
}

// Test 8: Middleware domain, geo routing & CORS stripping behavior + /api/report 405 fallback
{
  const getReportRes = await onReportFallback({ request: new Request("https://www.deanprice.com/api/report", { method: "GET" }) });
  assert.equal(getReportRes.status, 405, "Expected 405 Method Not Allowed for GET /api/report");
  assert.equal(getReportRes.headers.get("Allow"), "POST, OPTIONS");
  assert.equal(getReportRes.headers.get("X-Robots-Tag"), "noindex, nofollow, noarchive");

  globalThis.HTMLRewriter = class {
    constructor() { this.handlers = []; }
    on(selector, handler) { this.handlers.push({ selector, handler }); return this; }
    transform(response) {
      return new Response(response.body, { status: response.status, headers: response.headers });
    }
  };
  const { onRequest } = await import("./functions/_middleware.js");

  // Alias domain www.deanprice.tr gets noindex and strips upstream wildcard CORS, sub.deanprice.tr does not get alias noindex
  const resAlias = await onRequest({
    request: new Request("https://www.deanprice.tr/"),
    next: async () => new Response("<html><head></head><body></body></html>", { headers: { "Content-Type": "text/html", "Access-Control-Allow-Origin": "*" } })
  });
  assert.equal(resAlias.headers.get("X-Robots-Tag"), "noindex, nofollow, noarchive, nosnippet");
  assert.equal(resAlias.headers.get("Access-Control-Allow-Origin"), null, "Expected middleware to strip wildcard Access-Control-Allow-Origin from Geo HTML");
  assert.equal(resAlias.headers.get("Strict-Transport-Security"), "max-age=31536000; includeSubDomains; preload");

  const resPrimary = await onRequest({
    request: new Request("https://www.deanprice.com/"),
    next: async () => new Response("<html><head></head><body></body></html>", { headers: { "Content-Type": "text/html", "Access-Control-Allow-Origin": "*" } })
  });
  assert.equal(resPrimary.headers.get("Access-Control-Allow-Origin"), null, "Expected middleware to strip wildcard Access-Control-Allow-Origin on primary domain");

  const resNonAliasSub = await onRequest({
    request: new Request("https://sub.deanprice.tr/"),
    next: async () => new Response("<html><head></head><body></body></html>", { headers: { "Content-Type": "text/html", "Access-Control-Allow-Origin": "*" } })
  });
  assert.equal(resNonAliasSub.headers.get("X-Robots-Tag"), null);
  assert.equal(resNonAliasSub.headers.get("Access-Control-Allow-Origin"), null);
}

// Test 9: Service Worker navigation cache isolation (/llms.txt does not overwrite /)
{
  const listeners = {};
  const putCalls = [];
  let waitUntilCalledSync = false;
  globalThis.self = {
    location: { origin: "https://www.deanprice.com" },
    skipWaiting: () => {},
    clients: { claim: () => {} },
    addEventListener(type, fn) { listeners[type] = fn; }
  };
  globalThis.caches = {
    open: async () => ({
      addAll: async () => {},
      put: async (key, resp) => { putCalls.push({ key, ct: resp.headers.get("content-type") }); },
      match: async () => null
    }),
    keys: async () => [],
    match: async () => null
  };

  await import("./sw.js");

  // Navigate to /llms.txt (text/plain) -> must NOT cache into '/'
  globalThis.fetch = async () => new Response("# LLMs", { status: 200, headers: { "Content-Type": "text/plain" } });
  let respondPromise;
  let responding = true;
  const waitPromises = [];
  listeners.fetch({
    request: { method: "GET", url: "https://www.deanprice.com/llms.txt", mode: "navigate" },
    respondWith(p) { respondPromise = p; },
    waitUntil(p) { if (responding) waitUntilCalledSync = true; waitPromises.push(p); }
  });
  await respondPromise;
  await Promise.all(waitPromises);
  assert.equal(putCalls.length, 0, "Expected /llms.txt navigation NOT to overwrite '/' cache");

  // Navigate to / (text/html) -> MUST cache into '/' and register waitUntil
  globalThis.fetch = async () => new Response("<!DOCTYPE html>", { status: 200, headers: { "Content-Type": "text/html; charset=utf-8" } });
  waitUntilCalledSync = false;
  listeners.fetch({
    request: { method: "GET", url: "https://www.deanprice.com/", mode: "navigate" },
    respondWith(p) { respondPromise = p; },
    waitUntil(p) { if (responding) waitUntilCalledSync = true; waitPromises.push(p); }
  });
  await respondPromise;
  responding = false;
  await Promise.all(waitPromises);
  assert.equal(putCalls.length, 1, "Expected '/' HTML navigation to update '/' cache");
  assert.equal(putCalls[0].key, "/");
  assert.ok(waitUntilCalledSync, "Expected event.waitUntil to be registered before respondWith settled");

  // Navigate to Cloudflare platform, Go vanity, & static paper routes -> must bypass Service Worker completely (respondWith not called)
  for (const bypassURL of [
    "https://www.deanprice.com/cdn-cgi/speculation",
    "https://www.deanprice.com/wasm-contact-cipher?go-get=1",
    "https://www.deanprice.com/wasm-contact-cipher/examples/wasm?go-get=1",
    "https://www.deanprice.com/papers",
    "https://www.deanprice.com/papers/wasm-keystream-obfuscation/",
    "https://www.deanprice.com/papers/wasm-keystream-obfuscation/client-side-webassembly-keystream-obfuscation.pdf"
  ]) {
    let intercepted = false;
    listeners.fetch({
      request: { method: "GET", url: bypassURL, mode: "navigate" },
      respondWith() { intercepted = true; },
      waitUntil() {}
    });
    assert.equal(intercepted, false, "Expected Service Worker to bypass edge route: " + bypassURL);
  }
}
`

	cmd := exec.Command(nodeBin, "--input-type=module", "-e", script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Behavioral test suite for functions/api/report.js failed: %v\n%s", err, string(out))
	}
}

func TestVanityImportIntegrity(t *testing.T) {
	vanityBytes, err := os.ReadFile("wasm-contact-cipher.html")
	if err != nil {
		t.Fatalf("Failed to read wasm-contact-cipher.html: %v", err)
	}
	vanityStr := string(vanityBytes)

	if strings.Contains(strings.ToLower(vanityStr), "<script") {
		t.Errorf("wasm-contact-cipher.html must not contain <script> tags (preserves CSP Level 3 hash invariant)")
	}

	// Emulate Go's cmd/go/internal/vcs/discovery.go XML parser over <head>
	decoder := xml.NewDecoder(bytes.NewReader(vanityBytes))
	decoder.Strict = false
	decoder.AutoClose = xml.HTMLAutoClose
	decoder.Entity = xml.HTMLEntity

	var goImportVal, goSourceVal, robotsVal string
	inHead := false
	for {
		tok, err := decoder.Token()
		if err != nil {
			if err == io.EOF {
				break
			}
			t.Fatalf("XML decoder failed while parsing wasm-contact-cipher.html: %v", err)
		}
		switch el := tok.(type) {
		case xml.StartElement:
			name := strings.ToLower(el.Name.Local)
			if name == "head" {
				inHead = true
			} else if inHead && name == "meta" {
				var attrName, attrContent string
				for _, a := range el.Attr {
					switch strings.ToLower(a.Name.Local) {
					case "name":
						attrName = strings.ToLower(a.Value)
					case "content":
						attrContent = a.Value
					}
				}
				switch attrName {
				case "go-import":
					goImportVal = attrContent
				case "go-source":
					goSourceVal = attrContent
				case "robots":
					robotsVal = attrContent
				}
			}
		case xml.EndElement:
			if strings.EqualFold(el.Name.Local, "head") {
				inHead = false
			}
		}
	}

	wantImport := "deanprice.com/wasm-contact-cipher git https://github.com/DeanPriceCom/wasm-contact-cipher"
	if goImportVal != wantImport {
		t.Errorf("go-import meta = %q, want %q", goImportVal, wantImport)
	}
	if goSourceVal != "" {
		t.Errorf("go-source meta should be omitted so pkg.go.dev derives tag-pinned GitHub links, got %q", goSourceVal)
	}
	if robotsVal != "noindex, nofollow, noarchive" {
		t.Errorf("robots meta = %q, want %q", robotsVal, "noindex, nofollow, noarchive")
	}

	// Verify Clean-URL subpath rewrite rule in _redirects
	redirectsBytes, err := os.ReadFile("_redirects")
	if err != nil {
		t.Fatalf("Failed to read _redirects: %v", err)
	}
	redirectsStr := strings.TrimSpace(string(redirectsBytes))
	if redirectsStr != "/wasm-contact-cipher/* /wasm-contact-cipher 200" {
		t.Errorf("_redirects = %q, want %q", redirectsStr, "/wasm-contact-cipher/* /wasm-contact-cipher 200")
	}
	if strings.Contains(redirectsStr, ".html") {
		t.Errorf("_redirects must target Clean URL without .html to avoid Wrangler strip-loop validation errors")
	}

	// Verify sitemap.xml template schema, placeholder invariant, and exclusion of noindex route
	sitemapBytes, err := os.ReadFile("sitemap.xml")
	if err != nil {
		t.Fatalf("Failed to read sitemap.xml: %v", err)
	}
	if strings.Contains(string(sitemapBytes), "wasm-contact-cipher") {
		t.Errorf("sitemap.xml must not list noindex route /wasm-contact-cipher")
	}
	var sitemapDoc struct {
		XMLName xml.Name `xml:"urlset"`
		URLs    []struct {
			Loc     string `xml:"loc"`
			LastMod string `xml:"lastmod"`
		} `xml:"url"`
	}
	if err := xml.Unmarshal(sitemapBytes, &sitemapDoc); err != nil {
		t.Fatalf("sitemap.xml is not valid XML: %v", err)
	}
	if sitemapDoc.XMLName.Space != "http://www.sitemaps.org/schemas/sitemap/0.9" {
		t.Errorf("sitemap.xml namespace = %q, want %q", sitemapDoc.XMLName.Space, "http://www.sitemaps.org/schemas/sitemap/0.9")
	}
	if len(sitemapDoc.URLs) != 2 ||
		sitemapDoc.URLs[0].Loc != "https://www.deanprice.com/" ||
		sitemapDoc.URLs[1].Loc != "https://www.deanprice.com/papers/wasm-keystream-obfuscation/" {
		t.Fatalf("sitemap.xml URLs = %+v, want root and technical note paper entries", sitemapDoc.URLs)
	}
	if sitemapDoc.URLs[0].LastMod != "LASTMOD_PLACEHOLDER" {
		t.Errorf("sitemap.xml root <lastmod> = %q, want build-time template token %q", sitemapDoc.URLs[0].LastMod, "LASTMOD_PLACEHOLDER")
	}
	if sitemapDoc.URLs[1].LastMod != "" {
		t.Errorf("sitemap.xml paper <lastmod> = %q, want omitted (no literal dates committed)", sitemapDoc.URLs[1].LastMod)
	}

	// Verify SoftwareSourceCode node exists in index.html JSON-LD @graph with Concept DOI and pkg.go.dev sameAs
	htmlBytes, err := os.ReadFile("index.html")
	if err != nil {
		t.Fatalf("Failed to read index.html: %v", err)
	}
	htmlStr := string(htmlBytes)
	if !strings.Contains(htmlStr, `"@type": "SoftwareSourceCode"`) ||
		!strings.Contains(htmlStr, `"@id": "https://www.deanprice.com/#wasm-contact-cipher"`) ||
		!strings.Contains(htmlStr, `"codeRepository": "https://github.com/DeanPriceCom/wasm-contact-cipher"`) ||
		!strings.Contains(htmlStr, `"10.5281/zenodo.23826355"`) ||
		!strings.Contains(htmlStr, `"https://pkg.go.dev/deanprice.com/wasm-contact-cipher"`) ||
		!strings.Contains(htmlStr, `"https://archive.softwareheritage.org/browse/origin/directory/?origin_url=https://github.com/DeanPriceCom/wasm-contact-cipher"`) {
		t.Errorf("index.html JSON-LD @graph missing expected SoftwareSourceCode node, Concept DOI, pkg.go.dev, or Software Heritage sameAs")
	}
}

func formatWithCommas(n int) string {
	s := strconv.Itoa(n)
	if len(s) <= 3 {
		return s
	}
	var b strings.Builder
	rem := len(s) % 3
	if rem > 0 {
		b.WriteString(s[:rem])
		b.WriteByte(',')
	}
	for i := rem; i < len(s); i += 3 {
		if i > rem {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

func parseHeadTags(t *testing.T, htmlBytes []byte, label string) (metas []map[string]string, links []map[string]string) {
	t.Helper()
	reHead := regexp.MustCompile(`(?is)<head\b[^>]*>(.*?)</head>`)
	headMatch := reHead.FindSubmatch(htmlBytes)
	if len(headMatch) < 2 {
		t.Fatalf("%s missing <head> section", label)
	}
	// Strip <script> and <style> blocks before XML parsing so unescaped '&' or '<' inside CSS/JSON-LD cannot break decoding.
	reStrip := regexp.MustCompile(`(?is)<(?:script|style)\b[^>]*>.*?</(?:script|style)>`)
	sanitized := reStrip.ReplaceAll(headMatch[1], nil)

	decoder := xml.NewDecoder(bytes.NewReader(sanitized))
	decoder.Strict = false
	decoder.AutoClose = xml.HTMLAutoClose
	decoder.Entity = xml.HTMLEntity

	for {
		tok, err := decoder.Token()
		if err != nil {
			if err == io.EOF {
				break
			}
			t.Fatalf("XML decoder failed while parsing <head> of %s: %v", label, err)
		}
		el, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		tag := strings.ToLower(el.Name.Local)
		if tag != "meta" && tag != "link" {
			continue
		}
		attrs := make(map[string]string, len(el.Attr))
		for _, a := range el.Attr {
			attrs[strings.ToLower(a.Name.Local)] = a.Value
		}
		if tag == "meta" {
			metas = append(metas, attrs)
		} else {
			links = append(links, attrs)
		}
	}
	return metas, links
}

func jsonStringSlice(t *testing.T, raw any, label string) []string {
	t.Helper()
	arr, ok := raw.([]any)
	if !ok {
		t.Fatalf("%s expected JSON array, got %T", label, raw)
	}
	out := make([]string, len(arr))
	for i, item := range arr {
		s, ok := item.(string)
		if !ok {
			t.Fatalf("%s[%d] expected string, got %T", label, i, item)
		}
		out[i] = s
	}
	return out
}

func containsAll(haystack []string, needles ...string) []string {
	set := make(map[string]struct{}, len(haystack))
	for _, s := range haystack {
		set[s] = struct{}{}
	}
	var missing []string
	for _, n := range needles {
		if _, ok := set[n]; !ok {
			missing = append(missing, n)
		}
	}
	return missing
}

func TestTechnicalNotePaperIntegrity(t *testing.T) {
	paperHTMLPath := "papers/wasm-keystream-obfuscation/index.html"
	paperPDFPath := "papers/wasm-keystream-obfuscation/client-side-webassembly-keystream-obfuscation.pdf"

	paperBytes, err := os.ReadFile(paperHTMLPath)
	if err != nil {
		t.Fatalf("Failed to read %s: %v", paperHTMLPath, err)
	}
	paperStr := string(paperBytes)

	indexBytes, err := os.ReadFile("index.html")
	if err != nil {
		t.Fatalf("Failed to read index.html: %v", err)
	}
	indexStr := string(indexBytes)

	// 1. Verify PDF exists, starts with PDF magic header, and compute dynamic size + MD5 oracle
	pdfBytes, err := os.ReadFile(paperPDFPath)
	if err != nil {
		t.Fatalf("Failed to read %s: %v", paperPDFPath, err)
	}
	if len(pdfBytes) < 1024 || !strings.HasPrefix(string(pdfBytes[:5]), "%PDF-") {
		t.Errorf("%s is missing valid %%PDF- header (size=%d)", paperPDFPath, len(pdfBytes))
	}
	pdfSize := len(pdfBytes)
	pdfKiB := int(math.Round(float64(pdfSize) / 1024.0))
	pdfMD5Sum := md5.Sum(pdfBytes)
	pdfMD5Hex := hex.EncodeToString(pdfMD5Sum[:])
	wantContentSize := fmt.Sprintf("%d bytes", pdfSize)

	// 2. Parse <head> metadata & links via encoding/xml (whitespace-resilient, script/style stripped)
	paperMetas, paperLinks := parseHeadTags(t, paperBytes, paperHTMLPath)

	metaValues := make(map[string][]string)
	for _, attrs := range paperMetas {
		if _, hasScheme := attrs["scheme"]; hasScheme {
			t.Errorf("%s contains obsolete HTML5 'scheme' attribute on <meta name=%q>", paperHTMLPath, attrs["name"])
		}
		if name := attrs["name"]; name != "" {
			metaValues[name] = append(metaValues[name], attrs["content"])
		}
	}

	// Verify root index.html also carries no obsolete HTML5 'scheme' attribute on <meta>
	indexMetas, _ := parseHeadTags(t, indexBytes, "index.html")
	for _, attrs := range indexMetas {
		if _, hasScheme := attrs["scheme"]; hasScheme {
			t.Errorf("index.html contains obsolete HTML5 'scheme' attribute on <meta name=%q>", attrs["name"])
		}
	}

	expectedSingleMetas := map[string]string{
		"citation_title":             "Client-Side WebAssembly Keystream Obfuscation: Mitigating Static Contact Harvesting with Domain-Bound Micro-Binaries",
		"citation_author":            "Price, Dean",
		"citation_author_orcid":      "0009-0001-4937-2409",
		"citation_publication_date":  "2026/11/27",
		"citation_online_date":       "2026/11/27",
		"citation_publisher":         "Zenodo",
		"citation_doi":               "10.5281/zenodo.24431839",
		"citation_language":          "en",
		"citation_abstract_html_url": "https://www.deanprice.com/papers/wasm-keystream-obfuscation/",
		"citation_pdf_url":           "https://www.deanprice.com/papers/wasm-keystream-obfuscation/client-side-webassembly-keystream-obfuscation.pdf",
		"DC.title":                   "Client-Side WebAssembly Keystream Obfuscation: Mitigating Static Contact Harvesting with Domain-Bound Micro-Binaries",
		"DC.creator":                 "Price, Dean",
		"DC.publisher":               "Zenodo",
		"DC.date":                    "2026-11-27",
		"DC.identifier":              "https://doi.org/10.5281/zenodo.24431839",
		"DC.relation":                "https://doi.org/10.5281/zenodo.23826355",
	}
	for name, want := range expectedSingleMetas {
		got := metaValues[name]
		if len(got) != 1 || got[0] != want {
			t.Errorf("%s <meta name=%q> = %q, want [%q]", paperHTMLPath, name, got, want)
		}
	}

	// DC.description must match <meta name="description">
	if desc, dcDesc := metaValues["description"], metaValues["DC.description"]; len(desc) != 1 || len(dcDesc) != 1 || dcDesc[0] != desc[0] {
		t.Errorf("%s DC.description (%q) must match <meta name=\"description\"> (%q)", paperHTMLPath, dcDesc, desc)
	}

	// Verify standalone technical note omits venue/pagination tags that diverge from BibTeX
	for _, forbiddenMeta := range []string{"citation_firstpage", "citation_lastpage", "citation_technical_report_institution"} {
		if got := metaValues[forbiddenMeta]; len(got) > 0 {
			t.Errorf("%s should omit <meta name=%q>, found %q", paperHTMLPath, forbiddenMeta, got)
		}
	}

	expectedKeywords := []string{
		"WebAssembly",
		"TinyGo",
		"Go",
		"Keystream Obfuscation",
		"Anti-Scraping",
		"Content Security Policy",
		"Trusted Types",
		"SplitMix64",
		"Edge Computing",
	}
	if !reflect.DeepEqual(metaValues["DC.subject"], expectedKeywords) {
		t.Errorf("%s repeated DC.subject tags = %q, want %q", paperHTMLPath, metaValues["DC.subject"], expectedKeywords)
	}

	hasLink := func(pred func(map[string]string) bool) bool {
		for _, attrs := range paperLinks {
			if pred(attrs) {
				return true
			}
		}
		return false
	}
	if !hasLink(func(a map[string]string) bool {
		return a["rel"] == "canonical" && a["href"] == "https://www.deanprice.com/papers/wasm-keystream-obfuscation/"
	}) {
		t.Errorf("%s missing canonical <link>", paperHTMLPath)
	}
	if !hasLink(func(a map[string]string) bool {
		return a["rel"] == "alternate" && a["type"] == "text/plain" && a["title"] == "LLM Context" && a["href"] == "/llms.txt"
	}) {
		t.Errorf("%s missing /llms.txt alternate discovery <link>", paperHTMLPath)
	}
	if !hasLink(func(a map[string]string) bool {
		return a["rel"] == "author" && a["href"] == "https://www.deanprice.com/"
	}) {
		t.Errorf("%s missing <link rel=\"author\" href=\"https://www.deanprice.com/\">", paperHTMLPath)
	}
	for _, size := range []string{"16x16", "32x32", "96x96"} {
		wantHref := fmt.Sprintf("/favicon-%s.png", size)
		if !hasLink(func(a map[string]string) bool {
			return a["rel"] == "icon" && a["type"] == "image/png" && a["sizes"] == size && a["href"] == wantHref
		}) {
			t.Errorf("%s missing PNG favicon <link> for %s", paperHTMLPath, wantHref)
		}
	}
	if hasLink(func(a map[string]string) bool { return a["rel"] == "mask-icon" }) {
		t.Errorf("%s should omit legacy Safari mask-icon <link>", paperHTMLPath)
	}

	// 3. Ensure zero executable scripts (only application/ld+json) so global CSP remains intact
	reExecScript := regexp.MustCompile(`(?i)<script(?:\s+[^>]*)?>`)
	for _, tag := range reExecScript.FindAllString(paperStr, -1) {
		if !strings.Contains(strings.ToLower(tag), `application/ld+json`) {
			t.Errorf("%s must not include executable script tag %q under global CSP", paperHTMLPath, tag)
		}
	}

	// 4. Validate JSON-LD on paper page and cross-check parity with root index.html ScholarlyArticle
	extractJSONLD := func(src, label string) map[string]any {
		t.Helper()
		ldStart := strings.Index(src, `<script type="application/ld+json">`)
		if ldStart == -1 {
			t.Fatalf("%s missing JSON-LD block", label)
		}
		ldStart += len(`<script type="application/ld+json">`)
		ldEnd := strings.Index(src[ldStart:], "</script>")
		if ldEnd == -1 {
			t.Fatalf("%s missing closing </script> for JSON-LD", label)
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(strings.TrimSpace(src[ldStart:ldStart+ldEnd])), &parsed); err != nil {
			t.Fatalf("Invalid JSON-LD in %s: %v", label, err)
		}
		return parsed
	}

	paperLD := extractJSONLD(paperStr, paperHTMLPath)
	if _, hasInvalid := paperLD["numberOfPages"]; hasInvalid {
		t.Errorf("%s JSON-LD ScholarlyArticle must not include invalid Schema.org property 'numberOfPages'", paperHTMLPath)
	}
	checkStringField := func(obj map[string]any, key, want, label string) {
		t.Helper()
		if got, _ := obj[key].(string); got != want {
			t.Errorf("%s.%s = %q, want %q", label, key, got, want)
		}
	}
	checkStringField(paperLD, "mainEntityOfPage", "https://www.deanprice.com/papers/wasm-keystream-obfuscation/", "paper JSON-LD")
	checkStringField(paperLD, "version", "1.0.0", "paper JSON-LD")
	checkStringField(paperLD, "image", "https://www.deanprice.com/og-image.png", "paper JSON-LD")

	if _, hasCreator := paperLD["creator"]; hasCreator {
		t.Errorf("%s JSON-LD ScholarlyArticle should omit redundant 'creator' (already modeled via 'author')", paperHTMLPath)
	}
	if pubObj, ok := paperLD["publisher"].(map[string]any); !ok ||
		pubObj["name"] != "Zenodo" ||
		pubObj["url"] != "https://zenodo.org/" ||
		pubObj["sameAs"] != "https://www.wikidata.org/wiki/Q22661177" {
		t.Errorf("%s JSON-LD publisher = %#v, want Zenodo Organization with url and Wikidata Q22661177 sameAs", paperHTMLPath, paperLD["publisher"])
	}
	if isPartOf, ok := paperLD["isPartOf"].(map[string]any); !ok || isPartOf["@type"] != "WebSite" || isPartOf["@id"] != "https://www.deanprice.com/#website" {
		t.Errorf("%s JSON-LD isPartOf = %#v, want WebSite @id https://www.deanprice.com/#website", paperHTMLPath, paperLD["isPartOf"])
	}
	if about, ok := paperLD["about"].(map[string]any); !ok || about["@type"] != "SoftwareSourceCode" || about["@id"] != "https://www.deanprice.com/#wasm-contact-cipher" {
		t.Errorf("%s JSON-LD about = %#v, want SoftwareSourceCode @id https://www.deanprice.com/#wasm-contact-cipher", paperHTMLPath, paperLD["about"])
	}

	authorObj, ok := paperLD["author"].(map[string]any)
	if !ok {
		t.Fatalf("%s JSON-LD author must be an object", paperHTMLPath)
	}
	checkStringField(authorObj, "givenName", "Dean", "paper JSON-LD author")
	checkStringField(authorObj, "familyName", "Price", "paper JSON-LD author")
	authorSameAs := jsonStringSlice(t, authorObj["sameAs"], "paper JSON-LD author.sameAs")
	if missing := containsAll(authorSameAs,
		"https://orcid.org/0009-0001-4937-2409",
		"https://isni.org/isni/0000000531874306",
		"https://openalex.org/A5164019827",
		"https://www.wikidata.org/wiki/Q140167209",
		"https://scholar.google.com/citations?user=jkyjNi4AAAAJ",
		"https://github.com/DeanPriceCom",
	); len(missing) > 0 {
		t.Errorf("%s JSON-LD author.sameAs missing %q", paperHTMLPath, missing)
	}

	encodingObj, ok := paperLD["encoding"].(map[string]any)
	if !ok {
		t.Fatalf("%s JSON-LD encoding must be an object", paperHTMLPath)
	}
	checkStringField(encodingObj, "contentSize", wantContentSize, "paper JSON-LD encoding")

	citationObj, ok := paperLD["citation"].(map[string]any)
	if !ok {
		t.Fatalf("%s JSON-LD citation must be an object", paperHTMLPath)
	}
	checkStringField(citationObj, "@id", "https://www.deanprice.com/#wasm-contact-cipher-v1.0.1", "paper JSON-LD citation")
	if _, hasInvalid := citationObj["softwareVersion"]; hasInvalid {
		t.Errorf("%s JSON-LD citation SoftwareSourceCode must not include invalid Schema.org property 'softwareVersion' (use 'version')", paperHTMLPath)
	}
	checkStringField(citationObj, "version", "1.0.1", "paper JSON-LD citation")
	checkStringField(citationObj, "url", "https://github.com/DeanPriceCom/wasm-contact-cipher", "paper JSON-LD citation")
	if exOfWork, ok := citationObj["exampleOfWork"].(map[string]any); !ok || exOfWork["@type"] != "SoftwareSourceCode" || exOfWork["@id"] != "https://www.deanprice.com/#wasm-contact-cipher" {
		t.Errorf("%s JSON-LD citation.exampleOfWork = %#v, want SoftwareSourceCode @id https://www.deanprice.com/#wasm-contact-cipher", paperHTMLPath, citationObj["exampleOfWork"])
	}
	if identObj, ok := citationObj["identifier"].(map[string]any); !ok || identObj["value"] != "10.5281/zenodo.23826454" || identObj["url"] != "https://doi.org/10.5281/zenodo.23826454" {
		t.Errorf("%s JSON-LD citation.identifier = %#v, want Version 1.0.1 DOI 10.5281/zenodo.23826454", paperHTMLPath, citationObj["identifier"])
	}
	citationSameAs := jsonStringSlice(t, citationObj["sameAs"], "paper JSON-LD citation.sameAs")
	if !reflect.DeepEqual(citationSameAs, []string{"https://doi.org/10.5281/zenodo.23826454"}) {
		t.Errorf("%s JSON-LD citation.sameAs = %q, want Version 1.0.1 DOI only", paperHTMLPath, citationSameAs)
	}

	paperKeywords := jsonStringSlice(t, paperLD["keywords"], "paper JSON-LD keywords")
	if !reflect.DeepEqual(paperKeywords, expectedKeywords) {
		t.Errorf("%s JSON-LD keywords = %q, want %q", paperHTMLPath, paperKeywords, expectedKeywords)
	}

	// Cross-check root index.html SoftwareSourceCode & lightweight ScholarlyArticle stub contract
	indexLD := extractJSONLD(indexStr, "index.html")
	graph, ok := indexLD["@graph"].([]any)
	if !ok {
		t.Fatalf("index.html JSON-LD missing @graph array")
	}
	var indexArticle, indexSoftware map[string]any
	for _, node := range graph {
		m, ok := node.(map[string]any)
		if !ok {
			continue
		}
		switch m["@type"] {
		case "ScholarlyArticle":
			indexArticle = m
		case "SoftwareSourceCode":
			indexSoftware = m
		}
	}
	if indexArticle == nil {
		t.Fatalf("index.html JSON-LD @graph missing ScholarlyArticle node")
	}
	if indexSoftware == nil {
		t.Fatalf("index.html JSON-LD @graph missing SoftwareSourceCode node")
	}
	if _, hasCreator := indexSoftware["creator"]; hasCreator {
		t.Errorf("index.html JSON-LD SoftwareSourceCode should omit redundant 'creator'")
	}
	if subjectOf, ok := indexSoftware["subjectOf"].(map[string]any); !ok || subjectOf["@id"] != "https://www.deanprice.com/papers/wasm-keystream-obfuscation/#article" {
		t.Errorf("index.html JSON-LD SoftwareSourceCode.subjectOf = %#v, want @id https://www.deanprice.com/papers/wasm-keystream-obfuscation/#article", indexSoftware["subjectOf"])
	}
	checkStringField(indexArticle, "@id", "https://www.deanprice.com/papers/wasm-keystream-obfuscation/#article", "index.html ScholarlyArticle")
	checkStringField(indexArticle, "name", paperLD["name"].(string), "index.html ScholarlyArticle")
	checkStringField(indexArticle, "url", "https://www.deanprice.com/papers/wasm-keystream-obfuscation/", "index.html ScholarlyArticle")
	if authorRef, ok := indexArticle["author"].(map[string]any); !ok || authorRef["@id"] != "https://www.deanprice.com/#person" {
		t.Errorf("index.html JSON-LD ScholarlyArticle.author = %#v, want @id https://www.deanprice.com/#person", indexArticle["author"])
	}
	if about, ok := indexArticle["about"].(map[string]any); !ok || about["@id"] != "https://www.deanprice.com/#wasm-contact-cipher" {
		t.Errorf("index.html JSON-LD ScholarlyArticle.about = %#v, want @id https://www.deanprice.com/#wasm-contact-cipher", indexArticle["about"])
	}
	if idxIdent, ok := indexArticle["identifier"].(map[string]any); !ok || idxIdent["value"] != "10.5281/zenodo.24431839" {
		t.Errorf("index.html JSON-LD ScholarlyArticle.identifier = %#v, want Concept DOI 10.5281/zenodo.24431839", indexArticle["identifier"])
	}
	indexArticleSameAs := jsonStringSlice(t, indexArticle["sameAs"], "index.html ScholarlyArticle.sameAs")
	if !reflect.DeepEqual(indexArticleSameAs, []string{"https://doi.org/10.5281/zenodo.24431839"}) {
		t.Errorf("index.html JSON-LD ScholarlyArticle.sameAs = %q, want Concept DOI only", indexArticleSameAs)
	}
	for _, forbiddenStubProp := range []string{
		"numberOfPages", "mainEntityOfPage", "headline", "description", "version",
		"datePublished", "inLanguage", "image", "isPartOf", "license",
		"creator", "publisher", "citation", "encoding", "keywords",
	} {
		if _, exists := indexArticle[forbiddenStubProp]; exists {
			t.Errorf("index.html JSON-LD ScholarlyArticle stub must omit off-page article property %q (lives exclusively on paper page)", forbiddenStubProp)
		}
	}

	// 5. Verify visible HTML metadata, dynamic PDF parity, and accessible 7-link footer
	requiredVisible := []string{
		`href="/papers/wasm-keystream-obfuscation/client-side-webassembly-keystream-obfuscation.pdf"`,
		fmt.Sprintf("Download Full Paper (PDF, %d KiB)", pdfKiB),
		fmt.Sprintf("md5:%s", pdfMD5Hex),
		fmt.Sprintf("%s bytes", formatWithCommas(pdfSize)),
		`<span class="byline-id">ORCID:&nbsp;<a href="https://orcid.org/0009-0001-4937-2409"`,
		`<span class="byline-id">ISNI:&nbsp;<a href="https://isni.org/isni/0000000531874306" rel="noopener">0000 0005 3187 4306</a></span>`,
		`href="https://archive.softwareheritage.org/browse/origin/directory/?origin_url=https://github.com/DeanPriceCom/wasm-contact-cipher"`,
		`<nav aria-label="External profiles">`,
		`<ul class="footer-links">`,
		`min-inline-size: 44px;`,
	}
	for _, tok := range requiredVisible {
		if !strings.Contains(paperStr, tok) {
			t.Errorf("%s missing expected visible markup/CSS: %s", paperHTMLPath, tok)
		}
	}

	footerStart := strings.Index(paperStr, "<footer>")
	footerEnd := strings.Index(paperStr, "</footer>")
	if footerStart == -1 || footerEnd == -1 || footerEnd <= footerStart {
		t.Fatalf("%s missing <footer>...</footer> block", paperHTMLPath)
	}
	footerHTML := paperStr[footerStart:footerEnd]
	for _, footerLink := range []string{
		`href="/"`,
		`href="https://orcid.org/0009-0001-4937-2409"`,
		`href="https://isni.org/isni/0000000531874306"`,
		`href="https://github.com/DeanPriceCom"`,
		`href="https://openalex.org/A5164019827"`,
		`href="https://scholar.google.com/citations?user=jkyjNi4AAAAJ"`,
		`href="https://www.wikidata.org/wiki/Q140167209"`,
	} {
		if !strings.Contains(footerHTML, footerLink) {
			t.Errorf("%s footer missing expected profile link: %s", paperHTMLPath, footerLink)
		}
	}

	// 6. Ensure zero honeypot/decoy contact strings appear on the scholarly paper page
	for _, forbidden := range []string{"mailboxdp-hello@yahoo.com", "+447377056455"} {
		if strings.Contains(paperStr, forbidden) {
			t.Errorf("%s must not contain honeypot contact string %q", paperHTMLPath, forbidden)
		}
	}

	// 7. Verify crawlable link from index.html, robots.txt Allow rules, and SW bypass
	if !strings.Contains(indexStr, `href="https://www.deanprice.com/papers/wasm-keystream-obfuscation/"`) {
		t.Errorf("index.html missing canonical crawlable link to https://www.deanprice.com/papers/wasm-keystream-obfuscation/")
	}

	robotsBytes, err := os.ReadFile("robots.txt")
	if err != nil {
		t.Fatalf("Failed to read robots.txt: %v", err)
	}
	if strings.Count(string(robotsBytes), "Allow: /papers/") < 2 {
		t.Errorf("robots.txt must allow /papers/ in both VIP and catch-all sections")
	}

	swBytes, err := os.ReadFile("sw.js")
	if err != nil {
		t.Fatalf("Failed to read sw.js: %v", err)
	}
	if !strings.Contains(string(swBytes), `url.pathname.startsWith('/papers/')`) {
		t.Errorf("sw.js must bypass /papers/ so Cloudflare CDN serves static papers natively")
	}
}
