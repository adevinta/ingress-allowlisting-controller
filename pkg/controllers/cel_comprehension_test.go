package controllers

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
)

// TestCELLongComprehensionIsStoppedFast verifies that a comprehension over a long list reaches the
// cost limit quickly. cel-go before v0.33 searched its cost-tracking stack for every step, and the
// stack grew with each iteration, so the time grew with the square of the iterations: map over
// 100,000 entries took 6.6 s, filter 17 s, before the cost limit stopped them, holding the single
// CIDRs worker.
func TestCELLongComprehensionIsStoppedFast(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"list": [`)
	for i := 0; i < 100000; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString("0")
	}
	b.WriteString("]}")
	bound := 2 * time.Second
	if raceEnabled {
		bound = 20 * time.Second
	}
	for _, expression := range []string{
		`data.list.map(x, 1).size() > 0 ? ["192.0.2.1"] : []`,
		`data.list.filter(x, x == 0).size() > 0 ? ["192.0.2.1"] : []`,
	} {
		start := time.Now()
		_, err := applyProcessorWithCostLimit(strings.NewReader(b.String()), ipamv1alpha1.Processing{CEL: expression}, defaultCELCostLimit)
		assert.EqualError(t, err, "failed to evaluate CEL expression: cost limit exceeded", expression)
		assert.Less(t, time.Since(start), bound, expression)
	}
}
