package controllers

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
)

// TestWhatTheChildMadeUnnecessaryWorks verifies that what was refused to protect the controller,
// before the processing ran in a child process, works again: matches(), recursive descent (..),
// more than 8 JSONPath blocks, YAML aliases, deep documents and long strings in CEL.
func TestWhatTheChildMadeUnnecessaryWorks(t *testing.T) {
	deep := strings.Repeat(`{"a":`, 100) + `["192.0.2.0/24"]` + strings.Repeat(`}`, 100)
	long := strings.Repeat("x", 10_000)
	cases := map[string]struct {
		body       string
		processing ipamv1alpha1.Processing
		want       []string
	}{
		"CEL matches()": {
			`{"prefixes":[{"ip_prefix":"192.0.2.0/24","region":"eu-west-1"},{"ip_prefix":"198.51.100.0/24","region":"us-east-1"}]}`,
			ipamv1alpha1.Processing{CEL: `data.prefixes.filter(p, p.region.matches("^eu-")).map(p, p.ip_prefix)`},
			[]string{"192.0.2.0/24"},
		},
		"JSONPath recursive descent": {
			`{"eu":{"de":{"ips":["192.0.2.0/24"]}},"us":{"ips":["198.51.100.0/24"]}}`,
			ipamv1alpha1.Processing{JSONPath: `{..ips[*]}`},
			[]string{"192.0.2.0/24", "198.51.100.0/24"},
		},
		"JSONPath with 9 blocks": {
			`{"a":["192.0.2.1"]}`,
			ipamv1alpha1.Processing{JSONPath: strings.Repeat(`{.a[*]}`, 9)},
			[]string{"192.0.2.1/32"},
		},
		"YAML aliases": {
			"common: &c 192.0.2.0/24\nall: [*c, *c, 198.51.100.0/24]\n",
			ipamv1alpha1.Processing{JSONPath: `{.all[*]}`},
			[]string{"192.0.2.0/24", "198.51.100.0/24"},
		},
		"a document 100 levels deep": {
			deep,
			ipamv1alpha1.Processing{CEL: "data" + strings.Repeat(".a", 100)},
			[]string{"192.0.2.0/24"},
		},
		"CEL with strings over 4 KiB": {
			`{"note":"` + long + `","ips":["192.0.2.0/24"]}`,
			ipamv1alpha1.Processing{CEL: `size(data.note) > 4096 && (data.note + data.note).startsWith("x") ? data.ips : []`},
			[]string{"192.0.2.0/24"},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := applyProcessorWithCostLimit(strings.NewReader(tc.body), tc.processing, defaultCELCostLimit)
			require.NoError(t, err)
			assert.ElementsMatch(t, tc.want, normalizeForTest(got))
		})
	}
}

// normalizeForTest drops repeats, as the controller does with the CIDRs of a source.
func normalizeForTest(cidrs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range cidrs {
		if !strings.Contains(c, "/") {
			c += "/32"
		}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

// TestTheChildStopsWhatWasRefusedBefore verifies that the attacks the removed protections refused
// are now stopped by the child's time or memory limit: the fetch fails, the last list stays and
// the condition says why. Which of the two limits comes first depends on the speed of the machine
// (on a slow CI runner a doubling reaches 3 s before 64 MiB), so either is accepted.
func TestTheChildStopsWhatWasRefusedBefore(t *testing.T) {
	opts := CIDRSourceOptions{ProcessingMemoryBytes: 64 << 20, ProcessingTimeout: 3 * time.Second}
	aliasedBinary := "- &b !!binary " + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xAB}, 1<<20)) +
		"\n- [" + strings.TrimSuffix(strings.Repeat("*b, ", 4000), ", ") + "]\n"
	var duplicateKeys strings.Builder
	duplicateKeys.WriteString("{")
	for i := range 6000 {
		if i > 0 {
			duplicateKeys.WriteString(",")
		}
		duplicateKeys.WriteString(`"a":1`)
	}
	duplicateKeys.WriteString("}")

	cases := map[string]struct {
		body       string
		processing ipamv1alpha1.Processing
	}{
		"a CEL string doubled 30 times": {
			`{"s":"192.0.2.1"}`, ipamv1alpha1.Processing{CEL: `[data.s]` + strings.Repeat(`.map(a, a + a)`, 30) + `[0]`},
		},
		"a CEL list doubled 30 times": {
			`{"ips":["192.0.2.1"]}`, ipamv1alpha1.Processing{CEL: `[data.ips]` + strings.Repeat(`.map(a, a + a)`, 30) + `[0]`},
		},
		"an expensive matches()": {
			`{"s":"` + strings.Repeat("a", 16000) + `"}`,
			ipamv1alpha1.Processing{CEL: `data.s.matches('` + strings.Repeat("(?:a?){1000}", 200) + `b') ? ["192.0.2.0/24"] : []`},
		},
		"recursive descent over a 4 MiB string": {
			`{"x":"` + strings.Repeat("a", 4<<20) + `","ip_prefix":"192.0.2.0/24"}`, ipamv1alpha1.Processing{JSONPath: `{..ip_prefix}`},
		},
		"YAML aliases of a 1 MiB !!binary": {aliasedBinary, ipamv1alpha1.Processing{}},
		"6,000 equal YAML keys":            {duplicateKeys.String(), ipamv1alpha1.Processing{}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			cidrs := reconcileFromServer(t, serveBody(t, tc.body, nil), tc.processing, opts)
			assert.Less(t, time.Since(start), 20*time.Second, "stopped at a limit, not run to the end")
			requireFailedKeepingLastGood(t, cidrs, "")
			message := cidrs.Status.Conditions[0].Message
			stopped := strings.Contains(message, "processing the response took longer than 3s") ||
				strings.Contains(message, "processing the response needs too much memory")
			assert.True(t, stopped, "stopped by the child's time or memory limit, got: %s", message)
		})
	}
}
