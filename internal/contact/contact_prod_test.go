//go:build !dev

package contact

import (
	"os"
	"strings"
	"testing"

	"deanprice.com/internal/defaults"
)

var (
	testEmail   = getEmailEnv("SECRET_EMAIL", defaults.DefaultEmail)
	testPhoneGB = getPhoneEnv("SECRET_PHONE_GB", defaults.DefaultPhoneGB)
	testPhoneIE = getPhoneEnv("SECRET_PHONE_IE", defaults.DefaultPhoneIE)
	testPhoneTR = getPhoneEnv("SECRET_PHONE_TR", defaults.DefaultPhoneTR)
)

func getCleanEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		v = strings.TrimSpace(strings.Trim(v, `"'`))
		if v != "" {
			return v
		}
	}
	return fallback
}

func getEmailEnv(key, fallback string) string {
	v := getCleanEnv(key, fallback)
	if len(v) >= len("mailto:") && strings.EqualFold(v[:len("mailto:")], "mailto:") {
		v = strings.TrimSpace(v[len("mailto:"):])
	}
	return v
}

func getPhoneEnv(key, fallback string) string {
	v := getCleanEnv(key, fallback)
	if len(v) >= len("tel:") && strings.EqualFold(v[:len("tel:")], "tel:") {
		v = strings.TrimSpace(v[len("tel:"):])
	}
	if digits := defaults.CleanDigits(v); digits != "" {
		return "+" + digits
	}
	return v
}

func TestProdRejectsDevAndPreviewHosts(t *testing.T) {
	disallowedHosts := []string{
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
		"www.",
		"www.localhost",
		"www.www.deanprice.com",
		"www.  deanprice.com",
		"deanprice-com.pages.dev",
		"preview.deanprice-com.pages.dev",
		".deanprice-com.pages.dev",
		"a..b.deanprice-com.pages.dev",
		"a.b.deanprice-com.pages.dev",
	}

	for _, host := range disallowedHosts {
		if IsDevOrPreviewHost(host) {
			t.Errorf("production build must return IsDevOrPreviewHost(%q) = false", host)
		}
		if IsAuthorizedDomain(host) {
			t.Errorf("production build must return IsAuthorizedDomain(%q) = false", host)
		}
		if got := decrypt(emailBytes, host, "email"); strings.HasPrefix(got, "mailto:") || got == "mailto:"+testEmail {
			t.Errorf("production decrypt leaked email URI on %q: %q", host, got)
		}
		if got := decrypt(phoneMap["GB"], host, "phone_GB"); strings.HasPrefix(got, "tel:") || got == "tel:"+testPhoneGB {
			t.Errorf("production decrypt leaked phone URI on %q: %q", host, got)
		}
		if got := decrypt(waMap["GB"], host, "wa_GB"); strings.HasPrefix(got, "https://wa.me/") {
			t.Errorf("production decrypt leaked WhatsApp URI on %q: %q", host, got)
		}
	}
}

func TestProdResolveContactBlocksNonPagesDevHosts(t *testing.T) {
	localDevHosts := []string{
		"",
		"localhost",
		"127.0.0.1",
		"::1",
		"[::1]",
		"192.168.1.100",
		"10.0.0.5",
		"172.20.10.2",
		"100.64.0.1",
		"iphone.local",
		"laptop.lan",
		"phone.ts.net",
	}

	for _, host := range localDevHosts {
		if got := ResolveContact("email", "GB", host); strings.HasPrefix(got, "mailto:") {
			t.Errorf("production ResolveContact(email, %q) returned valid mailto URI: %q", host, got)
		}
		if got := ResolveContact("phone", "GB", host); strings.HasPrefix(got, "tel:") {
			t.Errorf("production ResolveContact(phone, %q) returned valid tel URI: %q", host, got)
		}
		if got := ResolveContact("whatsapp", "GB", host); strings.HasPrefix(got, "https://wa.me/") {
			t.Errorf("production ResolveContact(whatsapp, %q) returned valid WhatsApp URI: %q", host, got)
		}
	}
}
