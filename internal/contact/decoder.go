package contact

import (
	"strings"

	"deanprice.com/internal/defaults"
)

func defaultPhoneForRegion(region string) string {
	switch region {
	case "TR":
		return defaults.DefaultPhoneTR
	case "IE":
		return defaults.DefaultPhoneIE
	default:
		return defaults.DefaultPhoneGB
	}
}

func resolvePlaceholderContact(channel string, region string, rawHost string) string {
	switch channel {
	case "email":
		return "mailto:" + defaults.DefaultEmail
	case "phone":
		resolvedRegion := ResolveCountryWithHost(region, rawHost)
		return "tel:" + defaultPhoneForRegion(resolvedRegion)
	case "wa", "whatsapp":
		resolvedRegion := ResolveCountryWithHost(region, rawHost)
		return "https://wa.me/" + defaults.CleanDigits(defaultPhoneForRegion(resolvedRegion))
	}
	return ""
}

// ResolveContact decodes the obfuscated contact payload for the given channel,
// applying regional localization and domain validation/normalization.
// All deanprice-com.pages.dev and *.deanprice-com.pages.dev hosts receive
// placeholder contacts from internal/defaults without touching production ciphertexts.
// It is pure Go, containing zero browser/DOM dependencies, making it fully testable natively.
func ResolveContact(channel string, region string, rawHost string) string {
	ch := strings.ToLower(strings.TrimSpace(channel))
	if isPagesDevHost(rawHost) {
		return resolvePlaceholderContact(ch, region, rawHost)
	}

	switch ch {
	case "email":
		return decrypt(emailBytes, rawHost, "email")
	case "phone":
		resolvedRegion := ResolveCountryWithHost(region, rawHost)
		if b, ok := phoneMap[resolvedRegion]; ok {
			return decrypt(b, rawHost, "phone_"+resolvedRegion)
		}
	case "wa", "whatsapp":
		resolvedRegion := ResolveCountryWithHost(region, rawHost)
		if b, ok := waMap[resolvedRegion]; ok {
			return decrypt(b, rawHost, "wa_"+resolvedRegion)
		}
	}
	return ""
}
