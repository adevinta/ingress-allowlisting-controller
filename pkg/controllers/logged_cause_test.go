package controllers

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
)

// TestLoggedCauseIsCut verifies that the cause logResponseFailure writes is at most 2 KiB, saying
// how much was left out: a JSONPath filter on a map prints the whole map, which can be megabytes.
func TestLoggedCauseIsCut(t *testing.T) {
	t.Run("short causes are written whole", func(t *testing.T) {
		assert.Equal(t, "short", cutLogged("short"))
		exact := strings.Repeat("x", maxLoggedCauseBytes)
		assert.Equal(t, exact, cutLogged(exact))
	})

	t.Run("long causes are cut", func(t *testing.T) {
		got := cutLogged(strings.Repeat("x", 5<<20))
		assert.Less(t, len(got), maxLoggedCauseBytes+64)
		assert.True(t, strings.HasSuffix(got, "... (5240832 more bytes left out)"), got[len(got)-40:])
	})

	t.Run("at a rune boundary", func(t *testing.T) {
		got := cutLogged(strings.Repeat("x", maxLoggedCauseBytes-1) + strings.Repeat("é", 100))
		assert.True(t, utf8.ValidString(got))
		assert.True(t, strings.HasPrefix(got, strings.Repeat("x", maxLoggedCauseBytes-1)+"... (200 more bytes left out)"))
	})

	t.Run("in the log", func(t *testing.T) {
		logs := captureLogs(t)
		cause := errors.New("map[" + strings.Repeat("key:value ", 100000) + "] is not array or slice and cannot be filtered")

		logResponseFailure(context.Background(), map[string]interface{}{"cidrs": "my-net"}, &jsonPathEvalError{cause: cause})

		assert.Contains(t, logs.String(), "the JSONPath expression failed on the response of the CIDR source")
		assert.Contains(t, logs.String(), "more bytes left out")
		assert.NotContains(t, logs.String(), "cannot be filtered")
		assert.Less(t, logs.Len(), 4<<10)
	})
}
