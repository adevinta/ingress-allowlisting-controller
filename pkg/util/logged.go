package util

import (
	"fmt"
	"unicode/utf8"
)

// MaxLoggedBytes is how much of a value from outside one log line writes: a failure's cause, which
// can quote a response, or an annotation value. One log line shouldn't hold megabytes.
const MaxLoggedBytes = 2 << 10

// CutLogged returns s cut to MaxLoggedBytes, saying how much was left out. It cuts at a rune
// boundary, so the line stays valid UTF-8.
func CutLogged(s string) string {
	if len(s) <= MaxLoggedBytes {
		return s
	}
	cut := MaxLoggedBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return fmt.Sprintf("%s... (%d more bytes left out)", s[:cut], len(s)-cut)
}
