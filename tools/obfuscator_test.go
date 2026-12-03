package main

import (
	"strings"
	"testing"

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
