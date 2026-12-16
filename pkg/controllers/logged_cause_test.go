package controllers

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestLoggedCauseIsCut verifies that the cause logResponseFailure writes is at most 2 KiB, saying
// how much was left out: a JSONPath filter on a map prints the whole map, which can be megabytes.
func TestLoggedCauseIsCut(t *testing.T) {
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
