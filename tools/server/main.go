package main

import (
	"bytes"
	"flag"
	"fmt"
	"log"
	"mime"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var countryRegex = regexp.MustCompile(`^(?:[A-Za-z]{2}|[Tt]1)$`)
var distFlag = flag.Bool("dist", false, "Serve from dist/ instead of workspace root")
var addrFlag = flag.String("addr", "127.0.0.1:8080", "Address to listen on")

func init() {
	// Ensure proper MIME types for WebAssembly, images, text, SVG, and icons
	_ = mime.AddExtensionType(".wasm", "application/wasm")
	_ = mime.AddExtensionType(".webp", "image/webp")
	_ = mime.AddExtensionType(".json", "application/json")
	_ = mime.AddExtensionType(".txt", "text/plain; charset=utf-8")
	_ = mime.AddExtensionType(".svg", "image/svg+xml")
	_ = mime.AddExtensionType(".ico", "image/x-icon")
	_ = mime.AddExtensionType(".pdf", "application/pdf")
}

const aliasRobotsTxt = `# Disallow AI models, training scrapers, and web archives
User-agent: GPTBot
User-agent: ChatGPT-User
User-agent: OAI-SearchBot
User-agent: ClaudeBot
User-agent: Claude-User
User-agent: Claude-SearchBot
User-agent: GrokBot
User-agent: xAI-Grok
User-agent: Applebot-Extended
User-agent: DuckAssistBot
User-agent: Google-Extended
User-agent: Google-Agent
User-agent: Google-CloudVertexBot
User-agent: Google-Lens
User-agent: Gemini-Deep-Research
User-agent: Google-GeminiNotebook
User-agent: Google-NotebookLM
User-agent: GoogleOther
User-agent: CCBot
User-agent: PerplexityBot
User-agent: Perplexity-User
User-agent: MistralAI-User
User-agent: MistralAI-Index
User-agent: Bytespider
User-agent: Amazonbot
User-agent: meta-externalagent
User-agent: cohere-ai
User-agent: YouBot
User-agent: AI2Bot
User-agent: ia_archiver
User-agent: archive.org_bot
User-agent: special_archiver
User-agent: archive.today
User-agent: DeepSeekBot
User-agent: Grok-Web
User-agent: xAI-Bot
User-agent: xAI-SearchBot
User-agent: meta-externalfetcher
User-agent: meta-webindexer
Disallow: /

# Allow Search Indexers and Social Bots to fetch root so they read noindex & OG tags
User-agent: Googlebot
User-agent: Google-InspectionTool
User-agent: Bravebot
User-agent: Bingbot
User-agent: DuckDuckBot
User-agent: Slurp
User-agent: WhatsApp
User-agent: TelegramBot
User-agent: Twitterbot
User-agent: LinkedInBot
User-agent: Pinterestbot
User-agent: Applebot
User-agent: FacebookExternalHit
User-agent: Facebot
User-agent: Slackbot
User-agent: Slackbot-LinkExpanding
User-agent: Discordbot
User-agent: Brave-CommandBot
User-agent: Baiduspider
User-agent: Yandex
User-agent: Seznambot
User-agent: Yeti
User-agent: NaverBot
User-agent: Sogou web spider
Allow: /$
Allow: /index.html
Allow: /manifest.json
Allow: /favicon.ico
Allow: /*.png
Allow: /*.svg
Allow: /main.wasm
Allow: /wasm_exec.js
Allow: /sw.js
Allow: /wasm-contact-cipher*
Disallow: /

# Catch-all for other crawlers
User-agent: *
Disallow: /
`

func isPagesDevHost(host string) bool {
	if host == "deanprice-com.pages.dev" {
		return true
	}
	const suffix = ".deanprice-com.pages.dev"
	if len(host) <= len(suffix) || !strings.HasSuffix(host, suffix) {
		return false
	}
	prefix := host[:len(host)-len(suffix)]
	return len(prefix) > 0 && strings.IndexByte(prefix, '.') < 0
}

func isAliasHost(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	normalized := strings.ToLower(strings.TrimSpace(host))
	if isPagesDevHost(normalized) {
		return true
	}
	clean := strings.TrimPrefix(normalized, "www.")
	return clean == "deanprice.uk" ||
		clean == "deanprice.tr" ||
		clean == "deanprice.ie"
}

func extractCountry(r *http.Request) string {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(host)), "www.")
	if host == "deanprice.tr" {
		return "TR"
	}
	if host == "deanprice.ie" {
		return "IE"
	}
	if host == "deanprice.uk" {
		return "GB"
	}

	country := r.URL.Query().Get("country")
	if country == "" {
		country = r.Header.Get("CF-IPCountry")
	}
	if countryRegex.MatchString(country) {
		return strings.ToUpper(country)
	}
	return ""
}

func isBlockedDevPath(p string) bool {
	clean := strings.TrimPrefix(path.Clean(p), "/")
	parts := strings.Split(clean, "/")
	firstSeg := strings.ToLower(parts[0])
	if strings.HasPrefix(firstSeg, ".") || firstSeg == "internal" || firstSeg == "tools" || firstSeg == "scripts" {
		return true
	}
	ext := strings.ToLower(filepath.Ext(clean))
	return ext == ".go" || ext == ".mod" || ext == ".sum" || ext == ".env" || ext == ".sh"
}

func resolveBaseDir(useDist bool) string {
	if useDist {
		if _, err := os.Stat("dist"); err == nil {
			return "dist"
		}
		if _, err := os.Stat(filepath.Join("../..", "dist")); err == nil {
			return filepath.Join("../..", "dist")
		}
		log.Fatal("FATAL: dist/ directory not found. Run 'go run ./tools -task=dist' first.")
	}
	if _, err := os.Stat("index.html"); err == nil {
		return "."
	}
	return filepath.Join("../..")
}

func readServerFile(baseDir, name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(baseDir, name))
}

func handleRootHTML(w http.ResponseWriter, r *http.Request, htmlBytes []byte) {
	country := extractCountry(r)

	meta := fmt.Sprintf("<meta name=\"cf-country\" content=\"%s\">\n    ", country)
	injected := bytes.Replace(htmlBytes, []byte("<head>"), []byte("<head>\n    "+meta), 1)

	w.Header().Del("Access-Control-Allow-Origin")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-cache, no-store, must-revalidate")
	w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")

	if isAliasHost(r.Host) {
		w.Header().Set("X-Robots-Tag", "noindex, nofollow, noarchive, nosnippet")
		reRobots := regexp.MustCompile(`<meta name="robots" content="[^"]*">`)
		injected = reRobots.ReplaceAll(injected, []byte(`<meta name="robots" content="noindex, nofollow, noarchive, nosnippet">`))
	} else {
		w.Header().Set("Link", `</llms.txt>; rel="alternate"; type="text/plain"; title="LLM Context", </llms-full.txt>; rel="alternate"; type="text/plain"; title="LLM Full Context"`)
		if r.URL.Query().Has("shield") || strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("decoy")), "raw") {
			w.Header().Set("X-Robots-Tag", "noindex, nofollow, noarchive")
		}
	}

	w.WriteHeader(http.StatusOK)
	w.Write(injected)
}

func newDevHandler(customBaseDir ...string) http.Handler {
	baseDir := ""
	if len(customBaseDir) > 0 && customBaseDir[0] != "" {
		baseDir = customBaseDir[0]
	} else {
		baseDir = resolveBaseDir(false)
	}

	fileServer := http.FileServer(http.Dir(baseDir))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleanPath := path.Clean(r.URL.Path)
		if cleanPath == "/robots.txt" && isAliasHost(r.Host) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("X-Robots-Tag", "noindex, nofollow, noarchive")
			w.Header().Set("Cache-Control", "public, max-age=3600")
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(aliasRobotsTxt))
			return
		}

		if cleanPath == "/sitemap.xml" {
			sitemapBytes, err := readServerFile(baseDir, "sitemap.xml")
			if err != nil {
				http.Error(w, "Failed to load sitemap.xml", http.StatusInternalServerError)
				return
			}
			today := time.Now().UTC().Format("2006-01-02")
			stamped := strings.ReplaceAll(string(sitemapBytes), "LASTMOD_PLACEHOLDER", today)
			w.Header().Set("Content-Type", "application/xml; charset=utf-8")
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(stamped))
			return
		}

		if cleanPath == "/api/report" {
			w.Header().Set("X-Robots-Tag", "noindex, nofollow, noarchive")
			w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
			if r.Method != http.MethodPost && r.Method != http.MethodOptions {
				w.Header().Set("Allow", "POST, OPTIONS")
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.WriteHeader(http.StatusMethodNotAllowed)
				w.Write([]byte("Method Not Allowed"))
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
			w.WriteHeader(http.StatusNoContent)
			return
		}

		if cleanPath == "/" || cleanPath == "/index.html" {
			htmlBytes, err := readServerFile(baseDir, "index.html")
			if err != nil {
				http.Error(w, "Failed to load index.html", http.StatusInternalServerError)
				return
			}

			handleRootHTML(w, r, htmlBytes)
			return
		}

		if cleanPath == "/wasm-contact-cipher" || strings.HasPrefix(cleanPath, "/wasm-contact-cipher/") {
			vanityBytes, err := readServerFile(baseDir, "wasm-contact-cipher.html")
			if err != nil {
				http.Error(w, "Failed to load wasm-contact-cipher.html", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("X-Robots-Tag", "noindex, nofollow, noarchive")
			w.Header().Set("Cache-Control", "public, max-age=3600, must-revalidate")
			w.WriteHeader(http.StatusOK)
			w.Write(vanityBytes)
			return
		}

		if isBlockedDevPath(cleanPath) {
			notFoundBytes, err404 := readServerFile(baseDir, "404.html")
			if err404 == nil {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusNotFound)
				w.Write(notFoundBytes)
				return
			}
			http.NotFound(w, r)
			return
		}

		relPath := filepath.Join(baseDir, strings.TrimPrefix(cleanPath, "/"))
		info, err := os.Stat(relPath)
		if err == nil && info.IsDir() {
			if _, idxErr := os.Stat(filepath.Join(relPath, "index.html")); idxErr == nil {
				fileServer.ServeHTTP(w, r)
				return
			}
		}
		if err != nil || info.IsDir() {
			notFoundBytes, err404 := readServerFile(baseDir, "404.html")
			if err404 == nil {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusNotFound)
				w.Write(notFoundBytes)
				return
			}
		}

		fileServer.ServeHTTP(w, r)
	})
}

func main() {
	flag.Parse()

	baseDir := resolveBaseDir(*distFlag)
	mux := http.NewServeMux()
	mux.Handle("/", newDevHandler(baseDir))

	log.Printf("Go Dev Server running at http://%s (serving from %s)\n", *addrFlag, baseDir)
	if err := http.ListenAndServe(*addrFlag, mux); err != nil {
		log.Fatal(err)
	}
}
