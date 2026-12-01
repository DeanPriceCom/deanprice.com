package defaults

const (
	DefaultEmail   = "hello@example.com"
	DefaultPhoneGB = "+447700900000"
	DefaultPhoneIE = "+353877000000"
	DefaultPhoneTR = "+905320000000"
)

// CleanDigits strips all non-numeric characters from a phone number string
// using a zero-import ASCII byte loop so internal/defaults remains safe for
// micro-WebAssembly builds without pulling in Go's regexp package.
func CleanDigits(phone string) string {
	buf := make([]byte, 0, len(phone))
	for i := 0; i < len(phone); i++ {
		if ch := phone[i]; ch >= '0' && ch <= '9' {
			buf = append(buf, ch)
		}
	}
	return string(buf)
}
