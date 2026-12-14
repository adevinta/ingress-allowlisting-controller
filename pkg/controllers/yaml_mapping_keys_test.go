package controllers

import (
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
)

// objectWithKeys is a JSON object with n keys, all named key when it is set, else k0, k1, ...
func objectWithKeys(n int, key string) string {
	var b strings.Builder
	b.WriteString("{")
	for i := range n {
		if i > 0 {
			b.WriteString(",")
		}
		name := key
		if name == "" {
			name = fmt.Sprint("k", i)
		}
		fmt.Fprintf(&b, "%q: 1", name)
	}
	b.WriteString("}")
	return b.String()
}

// TestYAMLDuplicateKeysAreRefused verifies that a mapping with a key defined twice fails with a
// fixed text, before yaml.v3 compares the keys pair by pair. For equal keys it kept an error
// string per pair: 2,500 equal keys in 14 KB took 500 MB, 6,000 gigabytes.
func TestYAMLDuplicateKeysAreRefused(t *testing.T) {
	for name, body := range map[string]string{
		"two equal keys":           `{"192.0.2.0/24": 1, "192.0.2.0/24": 2}`,
		"in a nested mapping":      `{"prefixes": [{"ip_prefix": "192.0.2.0/24", "ip_prefix": "198.51.100.0/24"}]}`,
		"in YAML":                  "a: 1\nb: 2\na: 3\n",
		"the same key, quoted too": "a: 1\n\"a\": 2\n", // yaml.v3 compares the text, so this is a duplicate for it too
	} {
		_, err := applyProcessor(strings.NewReader(body), ipamv1alpha1.Processing{})
		require.ErrorIs(t, err, errYAMLDuplicateKey, name)
		assert.Equal(t, "the response has a mapping key defined twice, which is not accepted", err.Error(), name)
	}
}

// TestYAMLDuplicateKeysDoNotAllocate verifies the finding's case at the cap: 1,000 equal keys took
// 81 MB in yaml.v3 (2,500 took 500 MB, and are refused by the cap first).
func TestYAMLDuplicateKeysDoNotAllocate(t *testing.T) {
	body := objectWithKeys(maxMappingKeys, "a")

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := applyProcessor(strings.NewReader(body), ipamv1alpha1.Processing{})
	runtime.ReadMemStats(&after)

	require.ErrorIs(t, err, errYAMLDuplicateKey)
	assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(10<<20), "far less than the 81 MB it took")
}

// TestYAMLMappingKeysAreCapped verifies that a mapping with more than maxMappingKeys keys fails:
// yaml.v3 compares every key with every later one, so 40,000 distinct keys took 2.5 seconds and
// 300,000 (a 5 MiB response) minutes. Up to the cap it still works.
func TestYAMLMappingKeysAreCapped(t *testing.T) {
	start := time.Now()
	_, err := applyProcessor(strings.NewReader(objectWithKeys(40_000, "")), ipamv1alpha1.Processing{})
	require.Error(t, err)
	assert.Equal(t, "the response has a mapping with 40000 keys, at most 1000 are accepted", err.Error())
	assert.Less(t, time.Since(start), time.Second, "refused before yaml.v3 compares the keys")

	_, err = applyProcessor(strings.NewReader(objectWithKeys(maxMappingKeys, "")), ipamv1alpha1.Processing{})
	if err != nil {
		assert.NotContains(t, err.Error(), "keys, at most", "at the cap it is not the number of keys that fails")
	}
}

// TestYAMLMappingsThatStillWork verifies what stays accepted: a long list (a list is not a
// mapping) of many small mappings, like AWS's feed, and keys that look alike but differ.
func TestYAMLMappingsThatStillWork(t *testing.T) {
	var prefixes []string
	for i := range 10_000 {
		prefixes = append(prefixes, fmt.Sprintf(`{"ip_prefix": "10.%d.%d.0/24", "region": "eu-west-1"}`, i/256, i%256))
	}
	aws := `{"syncToken": "1", "prefixes": [` + strings.Join(prefixes, ",") + `]}`

	got, err := applyProcessor(strings.NewReader(aws), ipamv1alpha1.Processing{JSONPath: "{.prefixes[*].ip_prefix}"})
	require.NoError(t, err)
	assert.Len(t, got, 10_000, "10,000 mappings of 2 keys in a list, like AWS's feed")

	got, err = applyProcessor(strings.NewReader(`{"cidrs": ["192.0.2.0/24"], "Cidrs": 1, "cidrs ": 2}`), ipamv1alpha1.Processing{JSONPath: "{.cidrs}"})
	require.NoError(t, err, "keys that differ in case or a space are different keys")
	assert.Equal(t, []string{"192.0.2.0/24"}, got)
}

// TestCIDRsYAMLDuplicateKeysKeepTheLastList verifies the same through Reconcile.
func TestCIDRsYAMLDuplicateKeysKeepTheLastList(t *testing.T) {
	server := newSourceServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(objectWithKeys(100, "a")))
	}))
	defer server.Close()

	cidrs := reconcileFromServer(t, server.URL, ipamv1alpha1.Processing{}, CIDRSourceOptions{})

	requireFailedKeepingLastGood(t, cidrs, "the response has a mapping key defined twice")
}
