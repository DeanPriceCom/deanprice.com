package defaults

import "testing"

func TestCleanDigits(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"empty", "", ""},
		{"already_digits", "447700900000", "447700900000"},
		{"leading_plus", DefaultPhoneGB, "447700900000"},
		{"ireland_default", DefaultPhoneIE, "353877000000"},
		{"turkey_default", DefaultPhoneTR, "905320000000"},
		{"spaces_and_dashes", "+44 (0) 7700-900 000", "4407700900000"},
		{"tel_scheme_prefix", "tel:+44-7700.900000", "447700900000"},
		{"non_ascii_and_letters", "abc+90\u00a0532-000\u200b0000!", "905320000000"},
		{"no_digits", "tel:+-() ", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := CleanDigits(tt.input); got != tt.expected {
				t.Errorf("CleanDigits(%q) = %q, want %q", tt.input, got, tt.expected)
			}
		})
	}
}
