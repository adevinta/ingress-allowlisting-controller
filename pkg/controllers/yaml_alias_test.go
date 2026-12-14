package controllers

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
)

// aliasedBinary is a YAML list: one !!binary value of size bytes, then a list aliasing it n times.
// Each alias decodes the base64 again into a new string.
func aliasedBinary(size, n int) string {
	value := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xAB}, size))
	return "- &b !!binary " + value + "\n- [" + strings.TrimSuffix(strings.Repeat("*b, ", n), ", ") + "]\n"
}

// TestYAMLAliasesAreRefused verifies that a response with an alias fails before any value is
// built: aliases multiply what decoding allocates, after the processing-memory guard's last look.
func TestYAMLAliasesAreRefused(t *testing.T) {
	for name, body := range map[string]string{
		"an alias to a !!binary value": aliasedBinary(100, 3),
		"an alias to a list":           "a: &list [192.0.2.0/24, 198.51.100.0/24]\nb: *list\n",
		"an alias to a string":         "- &ip 192.0.2.0/24\n- *ip\n",
		"an alias as a map key":        "- &k key\n- {*k : value}\n",
	} {
		_, err := applyProcessor(strings.NewReader(body), ipamv1alpha1.Processing{})
		require.ErrorIs(t, err, errYAMLAlias, name)
		assert.Equal(t, "the response uses YAML aliases (*name), which are not accepted", err.Error(), name)
	}
}

// TestYAMLWithoutAliasesStillWorks verifies what stays accepted: JSON, plain YAML, an anchor that
// no alias uses (it copies nothing), and a !!binary value.
func TestYAMLWithoutAliasesStillWorks(t *testing.T) {
	for name, tc := range map[string]struct {
		body       string
		processing ipamv1alpha1.Processing
		want       []string
	}{
		"JSON":                {body: `{"prefixes": [{"ip_prefix": "192.0.2.0/24"}]}`, processing: ipamv1alpha1.Processing{JSONPath: "{.prefixes[*].ip_prefix}"}, want: []string{"192.0.2.0/24"}},
		"a YAML list":         {body: "- 192.0.2.0/24\n- 198.51.100.0/24\n", want: []string{"192.0.2.0/24", "198.51.100.0/24"}},
		"an unused anchor":    {body: "- &ip 192.0.2.0/24\n- 198.51.100.0/24\n", want: []string{"192.0.2.0/24", "198.51.100.0/24"}},
		"a !!binary in a map": {body: "cidrs: [192.0.2.0/24]\nblob: !!binary " + base64.StdEncoding.EncodeToString([]byte("x")) + "\n", processing: ipamv1alpha1.Processing{JSONPath: "{.cidrs}"}, want: []string{"192.0.2.0/24"}},
	} {
		got, err := applyProcessor(strings.NewReader(tc.body), tc.processing)
		require.NoError(t, err, name)
		assert.Equal(t, tc.want, got, name)
	}
}

// TestYAMLAliasesDoNotAllocate verifies the finding's case at a smaller scale: a 41 KB response
// with a 20 KB !!binary value aliased 4,000 times allocated 158 MB while decoding. Refused, it
// allocates about what reading it takes.
func TestYAMLAliasesDoNotAllocate(t *testing.T) {
	body := aliasedBinary(20_000, 4000)

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := applyProcessor(strings.NewReader(body), ipamv1alpha1.Processing{})
	runtime.ReadMemStats(&after)

	require.ErrorIs(t, err, errYAMLAlias)
	assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(20<<20), "far less than the 158 MB the aliases took")
}

// TestCIDRsYAMLAliasesKeepTheLastList verifies the same through Reconcile: the fetch fails, the
// condition says why, and the previous list stays.
func TestCIDRsYAMLAliasesKeepTheLastList(t *testing.T) {
	server := newSourceServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(aliasedBinary(100, 10)))
	}))
	defer server.Close()

	cidrs := reconcileFromServer(t, server.URL, ipamv1alpha1.Processing{}, CIDRSourceOptions{})

	requireFailedKeepingLastGood(t, cidrs, "the response uses YAML aliases")
}
