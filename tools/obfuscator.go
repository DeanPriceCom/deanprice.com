package main

import (
	"fmt"
	"go/format"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"deanprice.com/internal/cipher"
	"deanprice.com/internal/defaults"
)

const defaultMasterSeed uint64 = 0x123456789abcdef0
const targetDomain = "deanprice.com"

func getMasterSeedFromEnv(getenv func(string) string) (uint64, bool, error) {
	envSeed := cleanEnvValue(getenv("SECRET_SEED"))
	if envSeed != "" {
		val, err := strconv.ParseUint(envSeed, 0, 64)
		if err != nil {
			return 0, true, fmt.Errorf("SECRET_SEED is set but invalid (%q): %w", envSeed, err)
		}
		return val, true, nil
	}
	return defaultMasterSeed, false, nil
}

func normalizeEmailCompare(e string) string {
	e = strings.ToLower(strings.TrimSpace(e))
	e = strings.TrimPrefix(e, "mailto:")
	return strings.TrimSpace(e)
}

func normalizePhoneDigits(p string) string {
	return defaults.CleanDigits(p)
}

func isDefaultEmail(e string) bool {
	return normalizeEmailCompare(e) == normalizeEmailCompare(defaults.DefaultEmail)
}

func isDefaultPhone(p, defaultPhone string) bool {
	return normalizePhoneDigits(p) == normalizePhoneDigits(defaultPhone)
}

func hasNonDefaultContacts(cfg Config) bool {
	return !isDefaultEmail(cfg.Email) ||
		!isDefaultPhone(cfg.PhoneGB, defaults.DefaultPhoneGB) ||
		!isDefaultPhone(cfg.PhoneIE, defaults.DefaultPhoneIE) ||
		!isDefaultPhone(cfg.PhoneTR, defaults.DefaultPhoneTR)
}

func encode(text string, nonce string, seed uint64, withType bool) string {
	if text == "" {
		if withType {
			return "[]byte(nil)"
		}
		return "nil"
	}

	encrypted := cipher.Crypt([]byte(text), seed, targetDomain, "load", nonce)
	strVals := make([]string, len(encrypted))
	for i, b := range encrypted {
		strVals[i] = strconv.Itoa(int(b))
	}

	prefix := ""
	if withType {
		prefix = "[]byte"
	}
	return prefix + "{" + strings.Join(strVals, ", ") + "}"
}

func stripSchemePrefix(raw, scheme string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= len(scheme) && strings.EqualFold(s[:len(scheme)], scheme) {
		s = strings.TrimSpace(s[len(scheme):])
	}
	return s
}

func isValidDomainLabel(label string) bool {
	if len(label) == 0 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := 0; i < len(label); i++ {
		ch := label[i]
		isAlnum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
		if !isAlnum && ch != '-' {
			return false
		}
	}
	return true
}

func normalizeEmailURI(raw string) (string, error) {
	addr := stripSchemePrefix(raw, "mailto:")
	if addr == "" {
		return "", fmt.Errorf("email contact must not be empty")
	}
	for i := 0; i < len(addr); i++ {
		ch := addr[i]
		if ch <= 0x20 || ch >= 0x7f {
			return "", fmt.Errorf("email contact contains whitespace, control, or non-ASCII characters")
		}
		switch ch {
		case ':', '<', '>', '?', '#', '/', '\\', '"', '\'':
			return "", fmt.Errorf("email contact contains disallowed URI character %q", ch)
		}
	}
	if strings.Count(addr, "@") != 1 {
		return "", fmt.Errorf("email contact must contain a single '@' separator")
	}
	at := strings.IndexByte(addr, '@')
	local, domain := addr[:at], addr[at+1:]
	if local == "" || domain == "" {
		return "", fmt.Errorf("email contact must have non-empty local and domain parts")
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("email contact domain must include a TLD")
	}
	for _, label := range labels {
		if !isValidDomainLabel(label) {
			return "", fmt.Errorf("email contact domain contains invalid label %q", label)
		}
	}
	if len(labels[len(labels)-1]) < 2 {
		return "", fmt.Errorf("email contact TLD must be at least 2 characters")
	}
	return "mailto:" + addr, nil
}

func normalizePhoneURI(raw string) (string, string, error) {
	rest := stripSchemePrefix(raw, "tel:")
	if rest == "" {
		return "", "", fmt.Errorf("phone contact must not be empty")
	}
	if strings.HasPrefix(rest, "+") {
		rest = rest[1:]
	}
	for i := 0; i < len(rest); i++ {
		ch := rest[i]
		if ch >= '0' && ch <= '9' {
			continue
		}
		switch ch {
		case ' ', '-', '(', ')', '.':
			continue
		default:
			return "", "", fmt.Errorf("phone contact contains disallowed character %q", ch)
		}
	}
	digits := defaults.CleanDigits(rest)
	if len(digits) < 7 || len(digits) > 15 {
		return "", "", fmt.Errorf("phone contact must contain 7-15 E.164 digits (got %d)", len(digits))
	}
	if digits[0] == '0' {
		return "", "", fmt.Errorf("phone contact must include an international E.164 country code (cannot start with '0')")
	}
	return "tel:+" + digits, digits, nil
}

func renderDataSource(cfg Config, getenv func(string) string) ([]byte, error) {
	policy, err := resolveBuildPolicy(getenv)
	if err != nil {
		return nil, err
	}

	seed, seedExplicit, err := getMasterSeedFromEnv(getenv)
	if err != nil {
		return nil, err
	}

	secretEmail := cleanEnvValue(getenv("SECRET_EMAIL"))
	secretPhoneGB := cleanEnvValue(getenv("SECRET_PHONE_GB"))
	secretPhoneIE := cleanEnvValue(getenv("SECRET_PHONE_IE"))
	secretPhoneTR := cleanEnvValue(getenv("SECRET_PHONE_TR"))

	if policy.RequireSecrets {
		if seed == defaultMasterSeed {
			return nil, fmt.Errorf("SECRET_SEED must be configured to a non-default value in CI/production builds")
		}
		if normalizeEmailCompare(secretEmail) == "" || isDefaultEmail(secretEmail) ||
			normalizeEmailCompare(cfg.Email) == "" || isDefaultEmail(cfg.Email) {
			return nil, fmt.Errorf("SECRET_EMAIL must be configured to a non-default value in CI/production builds")
		}
		if normalizePhoneDigits(secretPhoneGB) == "" || isDefaultPhone(secretPhoneGB, defaults.DefaultPhoneGB) ||
			normalizePhoneDigits(secretPhoneIE) == "" || isDefaultPhone(secretPhoneIE, defaults.DefaultPhoneIE) ||
			normalizePhoneDigits(secretPhoneTR) == "" || isDefaultPhone(secretPhoneTR, defaults.DefaultPhoneTR) ||
			normalizePhoneDigits(cfg.PhoneGB) == "" || isDefaultPhone(cfg.PhoneGB, defaults.DefaultPhoneGB) ||
			normalizePhoneDigits(cfg.PhoneIE) == "" || isDefaultPhone(cfg.PhoneIE, defaults.DefaultPhoneIE) ||
			normalizePhoneDigits(cfg.PhoneTR) == "" || isDefaultPhone(cfg.PhoneTR, defaults.DefaultPhoneTR) {
			return nil, fmt.Errorf("regional phone secrets (SECRET_PHONE_GB, SECRET_PHONE_IE, SECRET_PHONE_TR) must be configured to non-default values in CI/production builds")
		}
	}

	if policy.ForbidSecrets {
		if seedExplicit ||
			secretEmail != "" || secretPhoneGB != "" || secretPhoneIE != "" || secretPhoneTR != "" ||
			hasNonDefaultContacts(cfg) {
			return nil, fmt.Errorf("SECRET_* / SECRET_SEED values are forbidden in dev/preview builds")
		}
	}

	emailURI, err := normalizeEmailURI(cfg.Email)
	if err != nil {
		return nil, fmt.Errorf("invalid email contact: %w", err)
	}
	phoneGBURI, waGBDigits, err := normalizePhoneURI(cfg.PhoneGB)
	if err != nil {
		return nil, fmt.Errorf("invalid GB phone contact: %w", err)
	}
	phoneIEURI, waIEDigits, err := normalizePhoneURI(cfg.PhoneIE)
	if err != nil {
		return nil, fmt.Errorf("invalid IE phone contact: %w", err)
	}
	phoneTRURI, waTRDigits, err := normalizePhoneURI(cfg.PhoneTR)
	if err != nil {
		return nil, fmt.Errorf("invalid TR phone contact: %w", err)
	}

	buildHeader := ""
	if seed != defaultMasterSeed || hasNonDefaultContacts(cfg) {
		buildHeader = "//go:build !dev\n\n"
	}

	out := fmt.Sprintf(`%s// Code generated by tools. DO NOT EDIT.
package contact

func init() {
	masterSeed = 0x%x

	emailBytes = %s

	phoneMap = map[string][]byte{
		"GB": %s,
		"IE": %s,
		"TR": %s,
	}

	waMap = map[string][]byte{
		"GB": %s,
		"IE": %s,
		"TR": %s,
	}
}
`,
		buildHeader,
		seed,
		encode(emailURI, "email", seed, true),
		encode(phoneGBURI, "phone_GB", seed, false), encode(phoneIEURI, "phone_IE", seed, false), encode(phoneTRURI, "phone_TR", seed, false),
		encode("https://wa.me/"+waGBDigits, "wa_GB", seed, false), encode("https://wa.me/"+waIEDigits, "wa_IE", seed, false), encode("https://wa.me/"+waTRDigits, "wa_TR", seed, false),
	)

	formatted, err := format.Source([]byte(out))
	if err != nil {
		return nil, fmt.Errorf("failed to format generated data.go: %w", err)
	}
	return formatted, nil
}

func generateData(cfg Config) error {
	formatted, err := renderDataSource(cfg, os.Getenv)
	if err != nil {
		return err
	}

	targetPath := filepath.Join("internal", "contact", "data.go")
	if err := os.WriteFile(targetPath, formatted, 0644); err != nil {
		return fmt.Errorf("failed to write %s: %w", targetPath, err)
	}
	fmt.Printf("Successfully generated domain-locked and fully salted %s\n", targetPath)

	return nil
}
