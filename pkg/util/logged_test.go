package util

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
)

func TestCutLogged(t *testing.T) {
	t.Run("short values are written whole", func(t *testing.T) {
		assert.Equal(t, "short", CutLogged("short"))
		exact := strings.Repeat("x", MaxLoggedBytes)
		assert.Equal(t, exact, CutLogged(exact))
	})

	t.Run("long values are cut", func(t *testing.T) {
		got := CutLogged(strings.Repeat("x", 5<<20))
		assert.Len(t, got, MaxLoggedBytes, "the text saying what was left out is counted in")
		assert.Equal(t, strings.Repeat("x", MaxLoggedBytes-33)+"... (5240865 more bytes left out)", got)
	})

	t.Run("at a rune boundary", func(t *testing.T) {
		got := CutLogged(strings.Repeat("é", MaxLoggedBytes))
		assert.True(t, utf8.ValidString(got))
		assert.LessOrEqual(t, len(got), MaxLoggedBytes)
		assertCut(t, strings.Repeat("é", MaxLoggedBytes), MaxLoggedBytes, got)
	})
}

func TestCutTo(t *testing.T) {
	assert.Equal(t, "short", CutTo("short", 64))
	assert.Equal(t, strings.Repeat("x", 64), CutTo(strings.Repeat("x", 64), 64))
	assert.Equal(t, strings.Repeat("x", 35)+"... (965 more bytes left out)", CutTo(strings.Repeat("x", 1000), 64))
	got := CutTo(strings.Repeat("é", 100), 64)
	assert.True(t, utf8.ValidString(got))
	assertCut(t, strings.Repeat("é", 100), 64, got)
	// n shorter than the text saying what was left out: only that text.
	assert.Equal(t, "... (3 more bytes left out)", CutTo("abc", 0))
	// Around the lengths where the count gets one digit longer, the result still fits.
	for _, size := range []int{100, 136, 1000, 10_000} {
		for n := 40; n < 200; n++ {
			s := strings.Repeat("x", size)
			assertCut(t, s, n, CutTo(s, n))
		}
	}
}

// assertCut checks that got is s cut to at most n bytes: a start of s, then the text saying how many
// bytes were left out, with the right count.
func assertCut(t *testing.T, s string, n int, got string) {
	t.Helper()
	if len(s) <= n {
		assert.Equal(t, s, got)
		return
	}
	assert.LessOrEqual(t, len(got), n)
	i := strings.LastIndex(got, "... (")
	if assert.GreaterOrEqual(t, i, 0, got) {
		assert.True(t, strings.HasPrefix(s, got[:i]))
		assert.Equal(t, fmt.Sprintf("... (%d more bytes left out)", len(s)-i), got[i:])
		assert.Greater(t, len(got), n-4, "it keeps as much of s as fits, within a rune")
	}
}
