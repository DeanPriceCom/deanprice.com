package main

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"deanprice.com/internal/cipher"
	"deanprice.com/internal/defaults"
)

func defaultTestConfig() Config {
	return Config{
		Email:   defaults.DefaultEmail,
		PhoneGB: defaults.DefaultPhoneGB,
		PhoneIE: defaults.DefaultPhoneIE,
		PhoneTR: defaults.DefaultPhoneTR,
	}
}

func prodTestConfig() Config {
	return Config{
		Email:   "real@deanprice.com",
		PhoneGB: "+447111111111",
		PhoneIE: "+353811111111",
		PhoneTR: "+905311111111",
	}
}

func TestRenderDataSourcePolicies(t *testing.T) {
	t.Run("local_defaults_omit_prod_build_tag", func(t *testing.T) {
		src, err := renderDataSource(defaultTestConfig(), mapGetenv(map[string]string{}))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if strings.Contains(string(src), "//go:build !dev") {
			t.Errorf("dummy default data.go should not include //go:build !dev header:\n%s", string(src))
		}
	})

	t.Run("non_default_secrets_emit_prod_only_build_tag", func(t *testing.T) {
		env := map[string]string{
			"CF_PAGES":        "1",
			"CI":              "1",
			"CF_PAGES_BRANCH": "main",
			"SECRET_SEED":     "0xfedcba9876543210",
			"SECRET_EMAIL":    "real@deanprice.com",
			"SECRET_PHONE_GB": "+447111111111",
			"SECRET_PHONE_IE": "+353811111111",
			"SECRET_PHONE_TR": "+905311111111",
		}
		src, err := renderDataSource(prodTestConfig(), mapGetenv(env))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.HasPrefix(string(src), "//go:build !dev\n") {
			t.Errorf("production data.go must begin with //go:build !dev to prevent stale secret linkage into -tags dev builds:\n%s", string(src))
		}
	})

	t.Run("local_non_default_seed_also_emits_prod_only_build_tag", func(t *testing.T) {
		env := map[string]string{"SECRET_SEED": "0xdeadbeefcafebabe"}
		src, err := renderDataSource(defaultTestConfig(), mapGetenv(env))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.HasPrefix(string(src), "//go:build !dev\n") {
			t.Errorf("non-default seed data.go must begin with //go:build !dev:\n%s", string(src))
		}
	})

	t.Run("prod_requires_all_secrets_and_trimmed_values", func(t *testing.T) {
		cases := []struct {
			name string
			cfg  Config
			env  map[string]string
		}{
			{
				name: "missing_seed",
				cfg:  prodTestConfig(),
				env: map[string]string{
					"CF_PAGES":        "1",
					"CF_PAGES_BRANCH": "main",
					"SECRET_EMAIL":    "real@deanprice.com",
					"SECRET_PHONE_GB": "+447111111111",
					"SECRET_PHONE_IE": "+353811111111",
					"SECRET_PHONE_TR": "+905311111111",
				},
			},
			{
				name: "whitespace_quoted_email_is_empty",
				cfg:  prodTestConfig(),
				env: map[string]string{
					"PRODUCTION":      "1",
					"SECRET_SEED":     "0xfedcba9876543210",
					"SECRET_EMAIL":    ` "  " `,
					"SECRET_PHONE_GB": "+447111111111",
					"SECRET_PHONE_IE": "+353811111111",
					"SECRET_PHONE_TR": "+905311111111",
				},
			},
			{
				name: "missing_regional_phone",
				cfg:  prodTestConfig(),
				env: map[string]string{
					"PRODUCTION":      "1",
					"SECRET_SEED":     "0xfedcba9876543210",
					"SECRET_EMAIL":    "real@deanprice.com",
					"SECRET_PHONE_GB": "+447111111111",
					"SECRET_PHONE_IE": "+353811111111",
				},
			},
			{
				name: "default_email_uppercase_mailto",
				cfg:  prodTestConfig(),
				env: map[string]string{
					"PRODUCTION":      "1",
					"SECRET_SEED":     "0xfedcba9876543210",
					"SECRET_EMAIL":    "MAILTO: HELLO@EXAMPLE.COM ",
					"SECRET_PHONE_GB": "+447111111111",
					"SECRET_PHONE_IE": "+353811111111",
					"SECRET_PHONE_TR": "+905311111111",
				},
			},
			{
				name: "bare_mailto_scheme",
				cfg:  prodTestConfig(),
				env: map[string]string{
					"PRODUCTION":      "1",
					"SECRET_SEED":     "0xfedcba9876543210",
					"SECRET_EMAIL":    "mailto:",
					"SECRET_PHONE_GB": "+447111111111",
					"SECRET_PHONE_IE": "+353811111111",
					"SECRET_PHONE_TR": "+905311111111",
				},
			},
			{
				name: "default_phone_with_spaces_and_tel",
				cfg:  prodTestConfig(),
				env: map[string]string{
					"PRODUCTION":      "1",
					"SECRET_SEED":     "0xfedcba9876543210",
					"SECRET_EMAIL":    "real@deanprice.com",
					"SECRET_PHONE_GB": "TEL:+44 7700-900000",
					"SECRET_PHONE_IE": "+353811111111",
					"SECRET_PHONE_TR": "+905311111111",
				},
			},
			{
				name: "bare_tel_scheme_phone",
				cfg:  prodTestConfig(),
				env: map[string]string{
					"PRODUCTION":      "1",
					"SECRET_SEED":     "0xfedcba9876543210",
					"SECRET_EMAIL":    "real@deanprice.com",
					"SECRET_PHONE_GB": "+447111111111",
					"SECRET_PHONE_IE": "tel:+",
					"SECRET_PHONE_TR": "+905311111111",
				},
			},
			{
				name: "default_cfg_rejected_even_with_prod_env",
				cfg:  defaultTestConfig(),
				env: map[string]string{
					"PRODUCTION":      "1",
					"SECRET_SEED":     "0xfedcba9876543210",
					"SECRET_EMAIL":    "real@deanprice.com",
					"SECRET_PHONE_GB": "+447111111111",
					"SECRET_PHONE_IE": "+353811111111",
					"SECRET_PHONE_TR": "+905311111111",
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := renderDataSource(tc.cfg, mapGetenv(tc.env)); err == nil {
					t.Errorf("expected error for %s, got nil", tc.name)
				}
			})
		}
	})

	t.Run("cf_pages_preview_allows_dummy_defaults_even_with_CI_set", func(t *testing.T) {
		env := map[string]string{
			"CF_PAGES":        "1",
			"CI":              "1",
			"CF_PAGES_BRANCH": "fix-readme-links",
		}
		src, err := renderDataSource(defaultTestConfig(), mapGetenv(env))
		if err != nil {
			t.Fatalf("CF Pages preview build with dummy defaults should succeed, got: %v", err)
		}
		if strings.Contains(string(src), "//go:build !dev") {
			t.Errorf("CF Pages preview dummy data.go should not include //go:build !dev")
		}
	})

	t.Run("dev_and_preview_forbid_real_secrets", func(t *testing.T) {
		cases := []struct {
			name string
			cfg  Config
			env  map[string]string
		}{
			{
				name: "dev_build_with_secret_email",
				cfg:  defaultTestConfig(),
				env:  map[string]string{"DEV_BUILD": "1", "SECRET_EMAIL": "real@deanprice.com"},
			},
			{
				name: "dev_build_with_non_default_seed",
				cfg:  defaultTestConfig(),
				env:  map[string]string{"DEV_BUILD": "1", "SECRET_SEED": "0xfedcba9876543210"},
			},
			{
				name: "dev_build_with_explicit_default_seed",
				cfg:  defaultTestConfig(),
				env:  map[string]string{"DEV_BUILD": "1", "SECRET_SEED": "0x123456789abcdef0"},
			},
			{
				name: "cf_preview_with_explicit_default_seed",
				cfg:  defaultTestConfig(),
				env: map[string]string{
					"CF_PAGES":        "1",
					"CI":              "1",
					"CF_PAGES_BRANCH": "feat-x",
					"SECRET_SEED":     "0x123456789abcdef0",
				},
			},
			{
				name: "cf_preview_with_secret_phone",
				cfg:  defaultTestConfig(),
				env: map[string]string{
					"CF_PAGES":        "1",
					"CI":              "1",
					"CF_PAGES_BRANCH": "feat-x",
					"SECRET_PHONE_GB": "+447111111111",
				},
			},
			{
				name: "dev_build_with_non_default_cfg",
				cfg:  prodTestConfig(),
				env:  map[string]string{"DEV_BUILD": "1"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := renderDataSource(tc.cfg, mapGetenv(tc.env)); err == nil {
					t.Errorf("expected error forbidding secrets for %s, got nil", tc.name)
				}
			})
		}
	})

	t.Run("invalid_seed_returns_error", func(t *testing.T) {
		if _, err := renderDataSource(defaultTestConfig(), mapGetenv(map[string]string{"SECRET_SEED": "not-a-hex-number"})); err == nil {
			t.Errorf("expected error for invalid SECRET_SEED, got nil")
		}
	})
}

func parseGeneratedBytes(t *testing.T, src, pattern string) []byte {
	t.Helper()
	re := regexp.MustCompile(pattern)
	m := re.FindStringSubmatch(src)
	if len(m) < 2 {
		t.Fatalf("failed to extract bytes for pattern %s from:\n%s", pattern, src)
	}
	parts := strings.Split(m[1], ",")
	out := make([]byte, 0, len(parts))
	for _, p := range parts {
		v, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil {
			t.Fatalf("invalid byte literal %q: %v", p, err)
		}
		out = append(out, byte(v))
	}
	return out
}

func TestContactNormalizationAndValidation(t *testing.T) {
	t.Run("case_insensitive_prefixes_and_formatted_e164_normalize_cleanly", func(t *testing.T) {
		const seed uint64 = 0xfedcba9876543210
		cfg := Config{
			Email:   "MAILTO:Real+Tag@deanprice.com",
			PhoneGB: "TEL:+44 7111-111111",
			PhoneIE: "tel:+353 (81) 111-1111",
			PhoneTR: "90 531 111 1111",
		}
		env := map[string]string{
			"PRODUCTION":      "1",
			"SECRET_SEED":     "0xfedcba9876543210",
			"SECRET_EMAIL":    cfg.Email,
			"SECRET_PHONE_GB": cfg.PhoneGB,
			"SECRET_PHONE_IE": cfg.PhoneIE,
			"SECRET_PHONE_TR": cfg.PhoneTR,
		}

		srcBytes, err := renderDataSource(cfg, mapGetenv(env))
		if err != nil {
			t.Fatalf("expected valid formatted secrets to succeed, got error: %v", err)
		}
		src := string(srcBytes)

		cases := []struct {
			name    string
			pattern string
			nonce   string
			want    string
		}{
			{"email", `emailBytes = \[\]byte\{([^}]+)\}`, "email", "mailto:Real+Tag@deanprice.com"},
			{"phone_GB", `phoneMap = map\[string\]\[\]byte\{[\s\S]*?"GB":\s*\{([^}]+)\}`, "phone_GB", "tel:+447111111111"},
			{"phone_IE", `phoneMap = map\[string\]\[\]byte\{[\s\S]*?"IE":\s*\{([^}]+)\}`, "phone_IE", "tel:+353811111111"},
			{"phone_TR", `phoneMap = map\[string\]\[\]byte\{[\s\S]*?"TR":\s*\{([^}]+)\}`, "phone_TR", "tel:+905311111111"},
			{"wa_GB", `waMap = map\[string\]\[\]byte\{[\s\S]*?"GB":\s*\{([^}]+)\}`, "wa_GB", "https://wa.me/447111111111"},
			{"wa_IE", `waMap = map\[string\]\[\]byte\{[\s\S]*?"IE":\s*\{([^}]+)\}`, "wa_IE", "https://wa.me/353811111111"},
			{"wa_TR", `waMap = map\[string\]\[\]byte\{[\s\S]*?"TR":\s*\{([^}]+)\}`, "wa_TR", "https://wa.me/905311111111"},
		}
		for _, tc := range cases {
			ct := parseGeneratedBytes(t, src, tc.pattern)
			got := string(cipher.Crypt(ct, seed, targetDomain, "load", tc.nonce))
			if got != tc.want {
				t.Errorf("%s decrypted to %q, want %q", tc.name, got, tc.want)
			}
		}
	})

	t.Run("canary_reserved_invalid_tld_allowed", func(t *testing.T) {
		uri, err := normalizeEmailURI("canary@example.invalid")
		if err != nil {
			t.Fatalf("expected canary@example.invalid to be allowed, got: %v", err)
		}
		if uri != "mailto:canary@example.invalid" {
			t.Errorf("got %q, want %q", uri, "mailto:canary@example.invalid")
		}
	})

	t.Run("malformed_emails_rejected", func(t *testing.T) {
		badEmails := []string{
			"",
			"   ",
			"mailto:",
			"mailto:mailto:real@deanprice.com",
			"https://deanprice.com",
			"not-an-email",
			"user@localhost",
			"user@deanprice.com?subject=x",
			"user@deanprice.com/path",
			"user@deanprice.com#frag",
			"user@deanprice.c",
			"user@-deanprice.com",
			"user@dean..price.com",
			`user"bad"@deanprice.com`,
		}
		for _, bad := range badEmails {
			cfg := defaultTestConfig()
			cfg.Email = bad
			if _, err := renderDataSource(cfg, mapGetenv(map[string]string{})); err == nil {
				t.Errorf("expected renderDataSource to reject malformed email %q", bad)
			}
		}
	})

	t.Run("malformed_phones_rejected", func(t *testing.T) {
		badPhones := []string{
			"",
			"   ",
			"tel:",
			"tel:tel:+447111111111",
			"tel:+44abc123456",
			"tel:+44\t7111111111",
			"07700900111",
			"00447700900111",
			"+123",
			"+1234567890123456",
			"+44++7111111111",
			"tel:(+353) 81-111-1111",
		}
		for _, bad := range badPhones {
			cfg := defaultTestConfig()
			cfg.PhoneGB = bad
			if _, err := renderDataSource(cfg, mapGetenv(map[string]string{})); err == nil {
				t.Errorf("expected renderDataSource to reject malformed phone %q", bad)
			}
		}
	})
}
