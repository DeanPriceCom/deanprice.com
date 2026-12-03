//go:build dev

package contact

import (
	"strings"
	"testing"

	"deanprice.com/internal/defaults"
)

// In -tags dev builds, generated real-secret data.go is excluded via //go:build !dev,
// so tests always verify against the dummy defaults from internal/defaults.
var (
	testEmail   = defaults.DefaultEmail
	testPhoneGB = defaults.DefaultPhoneGB
	testPhoneIE = defaults.DefaultPhoneIE
	testPhoneTR = defaults.DefaultPhoneTR
)

func TestDevHostDecryptionAndNormalization(t *testing.T) {
	devHosts := []string{
		"",
		"localhost",
		"LOCALHOST",
		"LocalHost",
		"127.0.0.1",
		"::1",
		"[::1]",
		"192.168.1.100",
		"10.0.0.5",
		"172.20.10.2",
		"100.64.0.1",
		"iphone.local",
		"MYPHONE.LOCAL",
		"laptop.lan",
		"phone.ts.net",
		"laptop.tail1234.ts.net",
		"deanprice-com.pages.dev",
		"DEANPRICE-COM.PAGES.DEV",
		"www.deanprice-com.pages.dev",
		"preview.deanprice-com.pages.dev",
		"PREVIEW.DEANPRICE-COM.PAGES.DEV",
	}
	expected := "mailto:" + testEmail

	for _, host := range devHosts {
		if !IsDevOrPreviewHost(host) {
			t.Errorf("dev build expected IsDevOrPreviewHost(%q) = true", host)
		}
		if !IsAuthorizedDomain(host) {
			t.Errorf("dev build expected IsAuthorizedDomain(%q) = true", host)
		}
		if got := decrypt(emailBytes, host, "email"); got != expected {
			t.Errorf("dev decrypt(%q) = %q, want %q", host, got, expected)
		}
	}
}

func TestDevResolveContactLocalHosts(t *testing.T) {
	expectedEmail := "mailto:" + testEmail
	localHosts := []string{
		"",
		"localhost",
		"127.0.0.1",
		"::1",
		"[::1]",
		"192.168.1.100",
		"iphone.local",
		"laptop.lan",
		"phone.ts.net",
	}

	for _, host := range localHosts {
		t.Run("dev_host_"+host, func(t *testing.T) {
			if got := ResolveContact("email", "", host); got != expectedEmail {
				t.Errorf("ResolveContact(email, '', %q) = %q, want %q", host, got, expectedEmail)
			}
		})
	}
}

func TestDevStillRejectsHostileAndMalformedHosts(t *testing.T) {
	badHosts := []string{
		"evil-scraper.com",
		"www.",
		"www.localhost",
		"www.www.deanprice.com",
		"www.  deanprice.com",
		".local",
		".lan",
		".ts.net",
		".foo.local",
		"foo..local",
		"foo..lan",
		"a..b.ts.net",
		"evil.pages.dev",
		"fake-deanprice-com.pages.dev",
		".deanprice-com.pages.dev",
		"..deanprice-com.pages.dev",
		"preview..deanprice-com.pages.dev",
		"a..b.deanprice-com.pages.dev",
		"a.b.deanprice-com.pages.dev",
		"sub.deanprice.com",
	}

	for _, host := range badHosts {
		if IsDevOrPreviewHost(host) {
			t.Errorf("dev build must reject IsDevOrPreviewHost(%q)", host)
		}
		if IsAuthorizedDomain(host) {
			t.Errorf("dev build must reject IsAuthorizedDomain(%q)", host)
		}
		if got := decrypt(emailBytes, host, "email"); strings.HasPrefix(got, "mailto:") {
			t.Errorf("dev decrypt leaked email URI on hostile host %q: %q", host, got)
		}
	}
}
