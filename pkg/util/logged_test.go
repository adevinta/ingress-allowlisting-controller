package util

import (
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
		assert.Less(t, len(got), MaxLoggedBytes+64)
		assert.True(t, strings.HasSuffix(got, "... (5240832 more bytes left out)"), got[len(got)-40:])
	})

	t.Run("at a rune boundary", func(t *testing.T) {
		got := CutLogged(strings.Repeat("x", MaxLoggedBytes-1) + strings.Repeat("é", 100))
		assert.True(t, utf8.ValidString(got))
		assert.True(t, strings.HasPrefix(got, strings.Repeat("x", MaxLoggedBytes-1)+"... (200 more bytes left out)"))
	})
}
