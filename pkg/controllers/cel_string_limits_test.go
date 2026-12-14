package controllers

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
)

func runCEL(body, expression string) ([]string, error) {
	return applyProcessorWithCostLimit(strings.NewReader(body), ipamv1alpha1.Processing{CEL: expression}, defaultCELCostLimit)
}

// TestCELLongStringsAreRefused verifies that a cel expression works only with strings of at most
// maxCELStringBytes: in the response, in the expression, and built by it. Comparing them can't be
// interrupted, so one in over a list of copies of a 2.4 MB string read gigabytes in one call.
func TestCELLongStringsAreRefused(t *testing.T) {
	atLimit, over := strings.Repeat("a", maxCELStringBytes), strings.Repeat("a", maxCELStringBytes+1)

	t.Run("in the response", func(t *testing.T) {
		_, err := runCEL(fmt.Sprintf(`{"s": %q, "ips": ["192.0.2.1"]}`, over), `data.ips`)
		require.Error(t, err)
		assert.Equal(t, "the response has a string of 4097 bytes, at most 4096 are accepted with a cel expression: comparing long strings can't be interrupted", err.Error(), "only the length is shown")

		got, err := runCEL(fmt.Sprintf(`{"s": %q, "ips": ["192.0.2.1"]}`, atLimit), `data.ips`)
		require.NoError(t, err, "at the limit")
		assert.Equal(t, []string{"192.0.2.1"}, got)
	})

	t.Run("without a cel expression a long string is fine", func(t *testing.T) {
		got, err := applyProcessor(strings.NewReader(fmt.Sprintf(`{"s": %q, "ips": ["192.0.2.1"]}`, over)), ipamv1alpha1.Processing{JSONPath: `{.ips}`})
		require.NoError(t, err)
		assert.Equal(t, []string{"192.0.2.1"}, got)
	})

	t.Run("in the expression", func(t *testing.T) {
		_, err := runCEL(`{"ips": ["192.0.2.1"]}`, fmt.Sprintf(`%q in data.ips ? data.ips : []`, over))
		assert.ErrorContains(t, err, "failed to compile CEL expression: the expression has a string of 4097 bytes")

		_, err = runCEL(`{"ips": ["192.0.2.1"]}`, fmt.Sprintf(`%q in data.ips ? [] : data.ips`, atLimit))
		require.NoError(t, err, "at the limit")
	})

	t.Run("built by the expression", func(t *testing.T) {
		half := strings.Repeat("a", maxCELStringBytes/2)
		_, err := runCEL(fmt.Sprintf(`{"s": %q}`, half), `[data.s + data.s]`)
		require.NoError(t, err, "at the limit")

		for _, expression := range []string{`[data.s + data.s + "x"]`, `[string(bytes(data.s + data.s + "x"))]`} {
			_, err = runCEL(fmt.Sprintf(`{"s": %q}`, half), expression)
			assert.EqualError(t, err, "failed to evaluate CEL expression: cost limit exceeded", expression)
		}
	})
}

// TestCELComparisonsAreCharged verifies that in, == and the orderings are charged by the bytes
// they read, where cel-go charges an entry or 1, so the cost limit bounds how much they compare.
func TestCELComparisonsAreCharged(t *testing.T) {
	// Two strings of 4,000 bytes, equal but for the last, and a list of 3,000 entries: one in over a
	// copy of the first for each entry reads 12 MB, which costs more than the default limit.
	big := strings.Repeat("a", 4000)
	big2 := strings.Repeat("a", 3999) + "b"
	var list []string
	for i := 0; i < 3000; i++ {
		list = append(list, fmt.Sprint(i))
	}
	body := fmt.Sprintf(`{"big": %q, "big2": %q, "list": [%s]}`, big, big2, strings.Join(list, ","))

	for name, expression := range map[string]string{
		"in":                   `data.big2 in data.list.map(x, data.big) ? [] : ["192.0.2.1"]`,
		"in, repeated":         `[1, 2, 3, 4, 5, 6, 7, 8, 9, 10].exists(i, data.big2 in data.list.map(x, data.big)) ? [] : ["192.0.2.1"]`,
		"== on lists":          `data.list.map(x, data.big) == data.list.map(x, data.big) ? ["192.0.2.1"] : []`,
		"== on strings, often": `data.list.map(x, data.big == data.big2).exists(b, b) ? [] : ["192.0.2.1"]`,
		"<, often":             `data.list.map(x, data.big < data.big2).exists(b, !b) ? [] : ["192.0.2.1"]`,
	} {
		start := time.Now()
		_, err := runCEL(body, expression)
		assert.EqualError(t, err, "failed to evaluate CEL expression: cost limit exceeded", name)
		assert.Less(t, time.Since(start), 5*time.Second, "%s: stopped by the cost limit early", name)
	}

	t.Run("a comparison of a few entries costs little", func(t *testing.T) {
		got, err := runCEL(body, `data.big2 in [data.big, data.big, data.big] ? [] : ["192.0.2.1"]`)
		require.NoError(t, err)
		assert.Equal(t, []string{"192.0.2.1"}, got)
	})

	t.Run("filtering a real-size feed stays within the default limit", func(t *testing.T) {
		var b strings.Builder
		b.WriteString(`{"prefixes": [`)
		for i := 0; i < 10000; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `{"ip_prefix": "10.%d.%d.0/24", "region": "eu-west-1", "service": "%s"}`, i/256, i%256, []string{"AMAZON", "EC2", "CLOUDFRONT"}[i%3])
		}
		b.WriteString(`]}`)
		got, err := runCEL(b.String(), `data.prefixes.filter(p, p.service in ["EC2", "CLOUDFRONT"] && p.region == "eu-west-1").map(p, p.ip_prefix)`)
		require.NoError(t, err)
		assert.Len(t, got, 6666, "EC2 and CLOUDFRONT, two of every three")
	})
}
