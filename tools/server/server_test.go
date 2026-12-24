package main

import (
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExtractCountry(t *testing.T) {
	tests := []struct {
		name     string
		url      string
		expected string
	}{
		{"default empty", "http://localhost:8080/", ""},
		{"country param TR", "http://localhost:8080/?country=TR", "TR"},
		{"country param lowercase tr", "http://localhost:8080/?country=tr", "TR"},
		{"country param IE", "http://localhost:8080/?country=IE", "IE"},
		{"country param lowercase ie", "http://localhost:8080/?country=ie", "IE"},
		{"country param T1", "http://localhost:8080/?country=T1", "T1"},
		{"country param lowercase t1", "http://localhost:8080/?country=t1", "T1"},
		{"invalid 2-digit number code 12 fallback", "http://localhost:8080/?country=12", ""},
		{"invalid country code fallback", "http://localhost:8080/?country=TURKEY", ""},
		{"invalid length fallback", "http://localhost:8080/?country=1", ""},
		{"host deanprice.tr", "http://deanprice.tr/", "TR"},
		{"host www.deanprice.tr", "http://www.deanprice.tr/", "TR"},
		{"host deanprice.tr with port", "http://deanprice.tr:8080/", "TR"},
		{"host deanprice.ie", "http://deanprice.ie/", "IE"},
		{"host www.deanprice.ie", "http://www.deanprice.ie/", "IE"},
		{"host deanprice.ie with port", "http://deanprice.ie:8080/", "IE"},
		{"host deanprice.uk", "http://deanprice.uk/", "GB"},
		{"host www.deanprice.uk", "http://www.deanprice.uk/", "GB"},
		{"host deanprice.uk with port", "http://deanprice.uk:8080/", "GB"},
		{"alias host overrides query param", "http://deanprice.uk:8080/?country=TR", "GB"},
		{"alias host tr overrides query param", "http://deanprice.tr:8080/?country=GB", "TR"},
		{"host deanprice.com empty default", "http://deanprice.com:8080/", ""},
		{"generic host uses query param", "http://deanprice.com:8080/?country=TR", "TR"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tt.url, nil)
			got := extractCountry(req)
			if got != tt.expected {
				t.Errorf("got %q, want %q", got, tt.expected)
			}
		})
	}
}

func TestServerMetaInjection(t *testing.T) {
	countries := []struct {
		query    string
		expected string
	}{
		{"?country=TR", `<meta name="cf-country" content="TR">`},
		{"?country=IE", `<meta name="cf-country" content="IE">`},
		{"?country=GB", `<meta name="cf-country" content="GB">`},
		{"?country=T1", `<meta name="cf-country" content="T1">`},
		{"", `<meta name="cf-country" content="">`},
	}

	for _, c := range countries {
		t.Run("Query "+c.query, func(t *testing.T) {
			req := httptest.NewRequest("GET", "http://localhost:8080/"+c.query, nil)
			country := extractCountry(req)
			meta := `<meta name="cf-country" content="` + country + `">`
			if !strings.Contains(meta, c.expected) {
				t.Errorf("expected %q, got %q", c.expected, meta)
			}
		})
	}
}

func TestHandleRootHTML_XRobotsTag(t *testing.T) {
	tests := []struct {
		url         string
		wantNoindex bool
	}{
		{"http://localhost:8080/", false},
		{"http://localhost:8080/?country=TR", false},
		{"http://localhost:8080/?country=GB", false},
		{"http://localhost:8080/?shield=blocked", true},
		{"http://localhost:8080/?shield=legacy", true},
		{"http://localhost:8080/?shield=js", true},
		{"http://localhost:8080/?decoy=raw", true},
		{"http://localhost:8080/?decoy=other", false},
	}

	sampleHTML := []byte("<!DOCTYPE html><html><head></head><body></body></html>")

	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			req := httptest.NewRequest("GET", tt.url, nil)
			w := httptest.NewRecorder()
			handleRootHTML(w, req, sampleHTML)

			got := w.Header().Get("X-Robots-Tag")
			if tt.wantNoindex {
				if got != "noindex, nofollow, noarchive" {
					t.Errorf("expected X-Robots-Tag: noindex, nofollow, noarchive, got %q", got)
				}
			} else {
				if got != "" {
					t.Errorf("expected no X-Robots-Tag, got %q", got)
				}
			}

			gotLink := w.Header().Get("Link")
			expectedLink := `</llms.txt>; rel="alternate"; type="text/plain"; title="LLM Context", </llms-full.txt>; rel="alternate"; type="text/plain"; title="LLM Full Context"`
			if gotLink != expectedLink {
				t.Errorf("expected Link header %q on primary host, got %q", expectedLink, gotLink)
			}
		})
	}
}

func TestNewDevHandler_Root(t *testing.T) {
	handler := newDevHandler()
	req := httptest.NewRequest("GET", "http://localhost:8080/?country=TR", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != 200 {
		t.Errorf("expected status 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `<meta name="cf-country" content="TR">`) {
		t.Errorf("expected meta tag in body")
	}
}

func TestNewDevHandler_Dist(t *testing.T) {
	distDir := "dist"
	if _, err := os.Stat(distDir); os.IsNotExist(err) {
		distDir = filepath.Join("../..", "dist")
		if _, err := os.Stat(distDir); os.IsNotExist(err) {
			t.Skip("dist directory does not exist, skipping dist handler test")
		}
	}

	handler := newDevHandler(distDir)
	req := httptest.NewRequest("GET", "http://localhost:8080/?country=IE", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != 200 {
		t.Errorf("expected status 200, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `<meta name="cf-country" content="IE">`) {
		t.Errorf("expected meta tag in body for dist handler")
	}

	vanityReq := httptest.NewRequest("GET", "http://localhost:8080/wasm-contact-cipher?go-get=1", nil)
	vanityW := httptest.NewRecorder()
	handler.ServeHTTP(vanityW, vanityReq)
	if vanityW.Code != 200 || !strings.Contains(vanityW.Body.String(), `name="go-import"`) {
		t.Errorf("expected dist handler to serve vanity go-import with 200, got %d", vanityW.Code)
	}
}

func TestNewDevHandler_NotFound(t *testing.T) {
	handler := newDevHandler()
	req := httptest.NewRequest("GET", "http://localhost:8080/nonexistent-route-xyz", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != 404 {
		t.Errorf("expected status 404, got %d", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Errorf("expected Content-Type text/html, got %q", ct)
	}
	if !strings.Contains(w.Body.String(), "404") {
		t.Errorf("expected 404.html content in response body")
	}

	blockedPaths := []string{
		"http://localhost:8080/main.go",
		"http://localhost:8080/go.mod",
		"http://localhost:8080/internal/contact/data.go",
		"http://localhost:8080/.env",
		"http://localhost:8080/workers/voicemail/.dev.vars.example",
		"http://localhost:8080/workers/voicemail/src/index.js",
		"http://localhost:8080/functions/_middleware.js",
		"http://localhost:8080/functions/api/report.js",
		"http://localhost:8080/_headers",
		"http://localhost:8080/_routes.json",
		"http://localhost:8080/scripts/build.sh",
		"http://localhost:8080/tools/dist.go",
		"http://localhost:8080/INDEX.HTML",
	}
	for _, p := range blockedPaths {
		bReq := httptest.NewRequest("GET", p, nil)
		bW := httptest.NewRecorder()
		handler.ServeHTTP(bW, bReq)
		if bW.Code != 404 {
			t.Errorf("expected status 404 for blocked path %s, got %d", p, bW.Code)
		}
	}

	allowedStaticPaths := []string{
		"http://localhost:8080/llms.txt",
		"http://localhost:8080/manifest.json",
		"http://localhost:8080/favicon.ico",
		"http://localhost:8080/sw.js",
	}
	for _, p := range allowedStaticPaths {
		aReq := httptest.NewRequest("GET", p, nil)
		aW := httptest.NewRecorder()
		handler.ServeHTTP(aW, aReq)
		if aW.Code != 200 {
			t.Errorf("expected status 200 for allowed static path %s, got %d", p, aW.Code)
		}
	}

	t.Run("blocks_existing_worker_dev_vars_on_disk", func(t *testing.T) {
		tmpDir := t.TempDir()
		devVarsDir := filepath.Join(tmpDir, "workers", "voicemail")
		if err := os.MkdirAll(devVarsDir, 0755); err != nil {
			t.Fatalf("failed to create workers/voicemail dir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(devVarsDir, ".dev.vars"), []byte("TWILIO_AUTH_TOKEN=secret\n"), 0644); err != nil {
			t.Fatalf("failed to write .dev.vars: %v", err)
		}
		if err := os.WriteFile(filepath.Join(tmpDir, "404.html"), []byte("<!DOCTYPE html><html><body>404</body></html>"), 0644); err != nil {
			t.Fatalf("failed to write 404.html: %v", err)
		}
		if err := os.WriteFile(filepath.Join(tmpDir, "llms.txt"), []byte("# Dean Price\n"), 0644); err != nil {
			t.Fatalf("failed to write llms.txt: %v", err)
		}

		tmpHandler := newDevHandler(tmpDir)

		secretReq := httptest.NewRequest("GET", "http://localhost:8080/workers/voicemail/.dev.vars", nil)
		secretW := httptest.NewRecorder()
		tmpHandler.ServeHTTP(secretW, secretReq)
		if secretW.Code != http.StatusNotFound {
			t.Errorf("expected 404 for existing workers/voicemail/.dev.vars, got %d", secretW.Code)
		}
		if strings.Contains(secretW.Body.String(), "TWILIO_AUTH_TOKEN") {
			t.Errorf("response leaked .dev.vars contents")
		}

		okReq := httptest.NewRequest("GET", "http://localhost:8080/llms.txt", nil)
		okW := httptest.NewRecorder()
		tmpHandler.ServeHTTP(okW, okReq)
		if okW.Code != http.StatusOK || !strings.Contains(okW.Body.String(), "# Dean Price") {
			t.Errorf("expected 200 and llms.txt body from temp handler, got %d", okW.Code)
		}
	})
}

func TestHandleRootHTML_AliasHosts(t *testing.T) {
	aliasHosts := []string{
		"http://deanprice.uk/",
		"http://www.deanprice.uk/",
		"http://deanprice.tr:8080/",
		"http://deanprice.ie/",
		"http://deanprice-com.pages.dev/",
		"http://preview-branch.deanprice-com.pages.dev:8080/",
	}
	sampleHTML := []byte(`<!DOCTYPE html><html><head><meta name="robots" content="index, follow"></head><body></body></html>`)

	for _, hostURL := range aliasHosts {
		t.Run(hostURL, func(t *testing.T) {
			req := httptest.NewRequest("GET", hostURL, nil)
			w := httptest.NewRecorder()
			handleRootHTML(w, req, sampleHTML)

			if got := w.Header().Get("X-Robots-Tag"); got != "noindex, nofollow, noarchive, nosnippet" {
				t.Errorf("expected X-Robots-Tag: noindex, nofollow, noarchive, nosnippet, got %q", got)
			}
			if gotLink := w.Header().Get("Link"); gotLink != "" {
				t.Errorf("expected no Link header on alias host %s, got %q", hostURL, gotLink)
			}
			if !strings.Contains(w.Body.String(), `<meta name="robots" content="noindex, nofollow, noarchive, nosnippet">`) {
				t.Errorf("expected rewritten robots meta tag in body for %s", hostURL)
			}
		})
	}

	nonAliasHosts := []string{
		"www.preview.deanprice-com.pages.dev",
		"a.b.deanprice-com.pages.dev",
		".deanprice-com.pages.dev",
		"fake-deanprice-com.pages.dev",
		"sub.deanprice.uk",
		"sub.deanprice.tr",
		"sub.deanprice.ie",
		"deanprice.com",
		"www.deanprice.com",
	}
	for _, host := range nonAliasHosts {
		if isAliasHost(host) {
			t.Errorf("isAliasHost(%q) = true, want false", host)
		}
	}
}

func TestNewDevHandler_RobotsTxt(t *testing.T) {
	handler := newDevHandler()

	// 1. Alias hosts (including deanprice-com.pages.dev) receive dynamic alias robots.txt with noindex header
	aliasReqs := []string{
		"http://deanprice.uk/robots.txt",
		"http://deanprice.ie/robots.txt",
		"http://deanprice.tr/robots.txt",
		"http://deanprice-com.pages.dev/robots.txt",
		"http://preview.deanprice-com.pages.dev/robots.txt",
	}
	for _, rawURL := range aliasReqs {
		aliasReq := httptest.NewRequest("GET", rawURL, nil)
		wAlias := httptest.NewRecorder()
		handler.ServeHTTP(wAlias, aliasReq)

		if wAlias.Code != 200 {
			t.Errorf("expected 200 for alias robots.txt on %s, got %d", rawURL, wAlias.Code)
		}
		if got := wAlias.Header().Get("X-Robots-Tag"); got != "noindex, nofollow, noarchive" {
			t.Errorf("expected X-Robots-Tag: noindex, nofollow, noarchive on %s, got %q", rawURL, got)
		}
		bodyStr := wAlias.Body.String()
		if !strings.Contains(bodyStr, "User-agent: GPTBot") || !strings.Contains(bodyStr, "User-agent: Googlebot") || !strings.Contains(bodyStr, "User-agent: ia_archiver") {
			t.Errorf("expected custom alias robots.txt content on %s", rawURL)
		}
		if !strings.Contains(bodyStr, "Allow: /main.wasm") ||
			!strings.Contains(bodyStr, "Allow: /wasm_exec.js") ||
			!strings.Contains(bodyStr, "Allow: /sw.js") ||
			!strings.Contains(bodyStr, "Allow: /manifest.json") {
			t.Errorf("expected essential Allow directives for executables/manifest on %s", rawURL)
		}
	}

	// 2. Default host (deanprice.com / localhost) serves static robots.txt
	defaultReq := httptest.NewRequest("GET", "http://localhost:8080/robots.txt", nil)
	wDefault := httptest.NewRecorder()
	handler.ServeHTTP(wDefault, defaultReq)

	if wDefault.Code != 200 {
		t.Errorf("expected 200 for default robots.txt, got %d", wDefault.Code)
	}
	if wDefault.Header().Get("X-Robots-Tag") != "" {
		t.Errorf("expected no X-Robots-Tag on default robots.txt, got %q", wDefault.Header().Get("X-Robots-Tag"))
	}
	if !strings.Contains(wDefault.Body.String(), "DeanPrice.com Robots Exclusion File") {
		t.Errorf("expected static robots.txt content for default host")
	}
}

func TestNewDevHandler_ApiReport(t *testing.T) {
	handler := newDevHandler()

	// 1. POST /api/report returns 204 No Content and sets isolation headers
	req := httptest.NewRequest(http.MethodPost, "http://localhost:8080/api/report", strings.NewReader(`{"type":"test"}`))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Errorf("expected status 204 for POST /api/report, got %d", w.Code)
	}
	if got := w.Header().Get("X-Robots-Tag"); got != "noindex, nofollow, noarchive" {
		t.Errorf("expected X-Robots-Tag noindex, got %q", got)
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store, no-cache, must-revalidate" {
		t.Errorf("expected Cache-Control no-store, got %q", got)
	}

	// 2. OPTIONS /api/report returns 204 No Content for CORS preflight
	reqOptions := httptest.NewRequest(http.MethodOptions, "http://localhost:8080/api/report", nil)
	wOptions := httptest.NewRecorder()
	handler.ServeHTTP(wOptions, reqOptions)

	if wOptions.Code != http.StatusNoContent {
		t.Errorf("expected status 204 for OPTIONS /api/report, got %d", wOptions.Code)
	}
}

func TestNewDevHandler_VanityImport(t *testing.T) {
	handler := newDevHandler()

	paths := []string{
		"http://localhost:8080/wasm-contact-cipher?go-get=1",
		"http://localhost:8080/wasm-contact-cipher/examples/wasm?go-get=1",
		"http://localhost:8080/wasm-contact-cipher/",
	}

	for _, rawURL := range paths {
		req := httptest.NewRequest(http.MethodGet, rawURL, nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("expected status 200 for %s, got %d", rawURL, w.Code)
		}
		if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
			t.Errorf("expected Content-Type text/html for %s, got %q", rawURL, ct)
		}
		if got := w.Header().Get("X-Robots-Tag"); got != "noindex, nofollow, noarchive" {
			t.Errorf("expected X-Robots-Tag noindex, nofollow, noarchive for %s, got %q", rawURL, got)
		}
		if !strings.Contains(w.Body.String(), `<meta name="go-import" content="deanprice.com/wasm-contact-cipher git https://github.com/DeanPriceCom/wasm-contact-cipher">`) {
			t.Errorf("expected go-import meta tag in body for %s", rawURL)
		}
	}
}

func TestNewDevHandler_SitemapXML(t *testing.T) {
	handler := newDevHandler()
	req := httptest.NewRequest(http.MethodGet, "http://localhost:8080/sitemap.xml", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200 for /sitemap.xml, got %d", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "application/xml") {
		t.Errorf("expected Content-Type application/xml, got %q", ct)
	}
	body := w.Body.String()
	if strings.Contains(body, "LASTMOD_PLACEHOLDER") {
		t.Errorf("expected LASTMOD_PLACEHOLDER to be substituted in dev server response, got:\n%s", body)
	}

	var parsed struct {
		XMLName xml.Name `xml:"urlset"`
		URLs    []struct {
			Loc     string `xml:"loc"`
			LastMod string `xml:"lastmod"`
		} `xml:"url"`
	}
	if err := xml.Unmarshal(w.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("failed to parse /sitemap.xml response as XML: %v", err)
	}
	if len(parsed.URLs) != 2 ||
		parsed.URLs[0].Loc != "https://www.deanprice.com/" ||
		parsed.URLs[1].Loc != "https://www.deanprice.com/papers/wasm-keystream-obfuscation/" {
		t.Fatalf("unexpected URLs in /sitemap.xml: %+v", parsed.URLs)
	}
	if _, err := time.Parse("2006-01-02", parsed.URLs[0].LastMod); err != nil {
		t.Errorf("expected valid YYYY-MM-DD <lastmod> for root, got %q: %v", parsed.URLs[0].LastMod, err)
	}
	if parsed.URLs[1].LastMod != "" {
		t.Errorf("expected paper <lastmod> to be omitted, got %q", parsed.URLs[1].LastMod)
	}
}

func TestNewDevHandler_Papers(t *testing.T) {
	handler := newDevHandler()

	// 1. Abstract HTML page at /papers/wasm-keystream-obfuscation/
	reqHTML := httptest.NewRequest(http.MethodGet, "http://localhost:8080/papers/wasm-keystream-obfuscation/", nil)
	wHTML := httptest.NewRecorder()
	handler.ServeHTTP(wHTML, reqHTML)
	if wHTML.Code != http.StatusOK {
		t.Fatalf("expected 200 for paper HTML page, got %d", wHTML.Code)
	}
	if ct := wHTML.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Errorf("expected text/html for paper page, got %q", ct)
	}
	if !strings.Contains(wHTML.Body.String(), `name="citation_pdf_url"`) {
		t.Errorf("expected Google Scholar citation_pdf_url meta tag in paper HTML")
	}

	// 2. Direct PDF at /papers/wasm-keystream-obfuscation/client-side-webassembly-keystream-obfuscation.pdf
	reqPDF := httptest.NewRequest(http.MethodGet, "http://localhost:8080/papers/wasm-keystream-obfuscation/client-side-webassembly-keystream-obfuscation.pdf", nil)
	wPDF := httptest.NewRecorder()
	handler.ServeHTTP(wPDF, reqPDF)
	if wPDF.Code != http.StatusOK {
		t.Fatalf("expected 200 for paper PDF, got %d", wPDF.Code)
	}
	if ct := wPDF.Header().Get("Content-Type"); !strings.Contains(ct, "application/pdf") {
		t.Errorf("expected application/pdf for paper PDF, got %q", ct)
	}
	if !strings.HasPrefix(wPDF.Body.String(), "%PDF-") {
		t.Errorf("expected valid %%PDF- payload")
	}

	// 3. Bare /papers/ directory without index.html still returns 404
	reqDir := httptest.NewRequest(http.MethodGet, "http://localhost:8080/papers/", nil)
	wDir := httptest.NewRecorder()
	handler.ServeHTTP(wDir, reqDir)
	if wDir.Code != http.StatusNotFound {
		t.Errorf("expected 404 for bare /papers/ directory, got %d", wDir.Code)
	}
}
