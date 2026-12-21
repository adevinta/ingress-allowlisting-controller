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

// MaxEventNoteBytes is the longest note the events API accepts. A longer one is refused, and the
// Event is lost: only the log has the warning.
const MaxEventNoteBytes = 1 << 10

// CutTo returns s cut to at most n bytes, the text saying how much was left out included, so a
// caller only says how long the result may be. It cuts at a rune boundary, so the text stays valid
// UTF-8. Only an n shorter than that text itself gives more than n bytes: the text alone.
func CutTo(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := max(n, 0)
	for {
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		// The text's length depends on the count, so it's measured for this cut.
		left := fmt.Sprintf("... (%d more bytes left out)", len(s)-cut)
		if cut+len(left) <= n || cut == 0 {
			return s[:cut] + left
		}
		cut = max(n-len(left), 0)
	}
}
