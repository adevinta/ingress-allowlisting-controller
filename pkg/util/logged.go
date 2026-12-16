package util

import (
	"fmt"
	"unicode/utf8"
)

// MaxLoggedBytes is how much of a value from outside one log line writes: a failure's cause, which
// can quote a response, or an annotation value. One log line shouldn't hold megabytes.
const MaxLoggedBytes = 2 << 10

// CutLogged returns s cut to MaxLoggedBytes, saying how much was left out (see CutTo).
func CutLogged(s string) string {
	return CutTo(s, MaxLoggedBytes)
}

// CutTo returns s cut to n bytes, saying how much was left out. It cuts at a rune boundary, so the
// text stays valid UTF-8. Use it for a value that goes into an Event too: an Event's text may be
// at most 1 KiB, so n must leave room for the rest of it.
func CutTo(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := max(n, 0)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return fmt.Sprintf("%s... (%d more bytes left out)", s[:cut], len(s)-cut)
}
