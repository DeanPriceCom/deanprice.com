package sitefiles

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSitefilesListsNoDuplicatesAndDefensiveCopies(t *testing.T) {
	seen := make(map[string]string)
	lists := []struct {
		name  string
		files []string
	}{
		{"PublicExactFiles", PublicExactFiles()},
		{"PublicRootAssets", PublicRootAssets()},
		{"StampedFiles", StampedFiles()},
		{"CloudflareConfigFiles", CloudflareConfigFiles()},
	}

	for _, l := range lists {
		for _, f := range l.files {
			if prev, exists := seen[f]; exists {
				t.Errorf("duplicate entry %q in %s (already in %s)", f, l.name, prev)
			}
			seen[f] = l.name
		}
	}

	// Verify returned slices are defensive copies
	copied := DistCopyFiles()
	if len(copied) != len(PublicExactFiles())+len(PublicRootAssets())+len(CloudflareConfigFiles()) {
		t.Fatalf("unexpected DistCopyFiles length: %d", len(copied))
	}
	origFirst := copied[0]
	copied[0] = "mutated.txt"
	if DistCopyFiles()[0] != origFirst {
		t.Errorf("mutating DistCopyFiles() return value mutated internal backing slice")
	}
}

func TestIsDistBundled(t *testing.T) {
	bundled := []string{
		"index.html",
		"main.wasm",
		"wasm_exec.js",
		"icon-192.png",
		"llms.txt",
		"sw.js",
		"sitemap.xml",
		"_headers",
		"_redirects",
		"_routes.json",
		"papers/wasm-keystream-obfuscation/index.html",
	}
	for _, f := range bundled {
		if !IsDistBundled(f) {
			t.Errorf("IsDistBundled(%q) = false, want true", f)
		}
	}

	notBundled := []string{
		"main.go",
		"README.md",
		"AGENTS.md",
		"workers/voicemail/.dev.vars",
		"functions/_middleware.js",
		"scripts/build.sh",
	}
	for _, f := range notBundled {
		if IsDistBundled(f) {
			t.Errorf("IsDistBundled(%q) = true, want false", f)
		}
	}
}

func TestIsAllowedDevPath(t *testing.T) {
	allowed := []string{
		"/",
		"",
		"/index.html",
		"/404.html",
		"/llms.txt",
		"/llms-full.txt",
		"/manifest.json",
		"/favicon.ico",
		"/favicon.svg",
		"/icon-192.png",
		"/robots.txt",
		"/sw.js",
		"/sitemap.xml",
		"/main.wasm",
		"/wasm_exec.js",
		"/papers/wasm-keystream-obfuscation",
		"/papers/wasm-keystream-obfuscation/",
		"/papers/wasm-keystream-obfuscation/index.html",
		"/papers/wasm-keystream-obfuscation/client-side-webassembly-keystream-obfuscation.pdf",
	}
	for _, p := range allowed {
		if !IsAllowedDevPath(p) {
			t.Errorf("IsAllowedDevPath(%q) = false, want true", p)
		}
	}

	denied := []string{
		"/workers/voicemail/.dev.vars",
		"/workers/voicemail/.dev.vars.example",
		"/workers/voicemail/src/index.js",
		"/functions/_middleware.js",
		"/functions/api/report.js",
		"/_headers",
		"/_routes.json",
		"/_redirects",
		"/scripts/build.sh",
		"/tools/main.go",
		"/internal/contact/data.go",
		"/.git/HEAD",
		"/.env",
		"/papers",
		"/papers/",
		`/workers\voicemail\.dev.vars`,
		"/INDEX.HTML",
		"/LLMS.TXT",
		"/WORKERS/VOICEMAIL/.DEV.VARS",
		"/papers/wasm-keystream-obfuscation/../../workers/voicemail/.dev.vars",
	}
	for _, p := range denied {
		if IsAllowedDevPath(p) {
			t.Errorf("IsAllowedDevPath(%q) = true, want false", p)
		}
	}
}

func TestListedFilesExistOnDisk(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	all := make([]string, 0, len(DistCopyFiles())+len(StampedFiles()))
	all = append(all, DistCopyFiles()...)
	all = append(all, StampedFiles()...)

	for _, rel := range all {
		// TinyGo/build-provisioned artifacts may not exist in clean pre-build checkouts
		if rel == "main.wasm" || rel == "wasm_exec.js" {
			continue
		}
		full := filepath.Join(repoRoot, filepath.FromSlash(rel))
		if _, err := os.Stat(full); err != nil {
			t.Errorf("allowlisted file %q missing on disk at %s: %v", rel, full, err)
		}
	}
}

func TestGitTrackedRootAssetsCovered(t *testing.T) {
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not available in PATH; skipping git-tracked root asset drift check")
	}

	repoRoot := filepath.Join("..", "..")
	cmd := exec.Command(gitPath, "-C", repoRoot, "ls-files", "--", "llms*.txt", "*.png", "*.svg", "*.ico")
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("git ls-files failed (not a git worktree?): %v", err)
	}

	rootAssets := make(map[string]struct{})
	for _, f := range PublicRootAssets() {
		rootAssets[f] = struct{}{}
	}

	for _, raw := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.TrimSpace(raw)
		if f == "" || strings.Contains(f, "/") {
			continue
		}
		if _, ok := rootAssets[f]; !ok {
			t.Errorf("git-tracked root asset %q matches deployable icon/manifest pattern but is missing from PublicRootAssets()", f)
		}
	}
}
