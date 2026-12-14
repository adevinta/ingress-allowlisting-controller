package controllers

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
)

// TestCELMatchesIsNotAvailable verifies that an expression with matches() doesn't compile. One
// call of Go's regexp runs in input length times program size, and neither the cost limit (charged
// after the call) nor the deadline (looked at between comprehension iterations) stops it: a 16,000
// character string against a 2.4 KB pattern ran 40 seconds and held the single reconcile worker.
func TestCELMatchesIsNotAvailable(t *testing.T) {
	pattern := strings.Repeat("(?:a?){1000}", 200) + "b"
	long := strings.Repeat("a", 16000)

	for name, expression := range map[string]string{
		"the method":   "'" + long + "'.matches('" + pattern + "') ? ['192.0.2.0/24'] : []",
		"the function": "matches('" + long + "', '" + pattern + "') ? ['192.0.2.0/24'] : []",
		"on the data":  "data.prefixes.filter(p, p.matches('^192')).map(p, p)",
	} {
		start := time.Now()
		_, err := applyProcessor(strings.NewReader(`{"prefixes": ["192.0.2.0/24"]}`), ipamv1alpha1.Processing{CEL: expression})
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "failed to compile CEL expression", name)
		assert.Contains(t, err.Error(), "matches() is not available", "%s: the condition says what isn't available", name)
		assert.Contains(t, err.Error(), "use startsWith, endsWith or contains", name)
		assert.Less(t, time.Since(start), 5*time.Second, name)
	}
}

// TestCELStandardLibraryWithoutMatches verifies that the rest of the standard library is still
// there, including the string functions that replace a regular expression.
func TestCELStandardLibraryWithoutMatches(t *testing.T) {
	body := `{"prefixes": [{"ip_prefix": "192.0.2.0/24", "region": "eu-west-1"}, {"ip_prefix": "198.51.100.0/24", "region": "us-east-1"}]}`
	for name, tc := range map[string]struct {
		expression string
		want       []string
	}{
		"startsWith": {`data.prefixes.filter(p, p.region.startsWith("eu-")).map(p, p.ip_prefix)`, []string{"192.0.2.0/24"}},
		"endsWith":   {`data.prefixes.filter(p, p.region.endsWith("-1")).map(p, p.ip_prefix)`, []string{"192.0.2.0/24", "198.51.100.0/24"}},
		"contains":   {`data.prefixes.filter(p, p.region.contains("east")).map(p, p.ip_prefix)`, []string{"198.51.100.0/24"}},
		"size, in, string": {
			`data.prefixes.filter(p, size(p.region) > 0 && p.region in ["eu-west-1"]).map(p, string(p.ip_prefix))`,
			[]string{"192.0.2.0/24"},
		},
	} {
		got, err := applyProcessor(strings.NewReader(body), ipamv1alpha1.Processing{CEL: tc.expression})
		require.NoError(t, err, name)
		assert.Equal(t, tc.want, got, name)
	}
}
