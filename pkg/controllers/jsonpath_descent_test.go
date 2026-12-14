package controllers

import (
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
)

// TestJSONPathRecursiveDescentIsRefused verifies that an expression with recursive descent (..) is
// refused before it runs. client-go's walks every byte of every string as if it were a list, so
// {..ip_prefix} on a response with one 4 MiB string took 610 MB, within every other limit.
func TestJSONPathRecursiveDescentIsRefused(t *testing.T) {
	body := `{"x": "` + strings.Repeat("a", 4<<20) + `", "ip_prefix": "192.0.2.0/24"}`

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := applyProcessor(strings.NewReader(body), ipamv1alpha1.Processing{JSONPath: `{..ip_prefix}`})
	runtime.ReadMemStats(&after)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "recursive descent (..) is not supported")
	assert.Contains(t, err.Error(), "{.prefixes[*].ip_prefix}", "the error says what to write instead")
	allocated := after.TotalAlloc - before.TotalAlloc
	assert.Less(t, allocated, uint64(100<<20), "refused before the walk: %d MB allocated", allocated>>20)
}

// TestJSONPathPathsOfTheKnownFeeds verifies that the paths that replace .. in the docs give the same
// CIDRs, on responses shaped like the real feeds.
func TestJSONPathPathsOfTheKnownFeeds(t *testing.T) {
	cases := map[string]struct{ body, jsonPath string }{
		"AWS ip-ranges.json, IPv4": {
			`{"syncToken": "1", "prefixes": [{"ip_prefix": "192.0.2.0/24", "region": "eu-west-1", "service": "AMAZON"}, {"ip_prefix": "198.51.100.0/24", "region": "us-east-1", "service": "CLOUDFRONT"}],
			  "ipv6_prefixes": [{"ipv6_prefix": "2001:db8::/32", "region": "eu-west-1", "service": "AMAZON"}]}`,
			`{.prefixes[*].ip_prefix}`,
		},
		"AWS ip-ranges.json, IPv4 and IPv6": {
			`{"prefixes": [{"ip_prefix": "192.0.2.0/24"}, {"ip_prefix": "198.51.100.0/24"}], "ipv6_prefixes": [{"ipv6_prefix": "2001:db8::/32"}]}`,
			`{.prefixes[*].ip_prefix}{.ipv6_prefixes[*].ipv6_prefix}`,
		},
		"AWS ip-ranges.json, one service": {
			`{"prefixes": [{"ip_prefix": "192.0.2.0/24", "service": "AMAZON"}, {"ip_prefix": "198.51.100.0/24", "service": "CLOUDFRONT"}]}`,
			`{.prefixes[?(@.service == "CLOUDFRONT")].ip_prefix}`,
		},
		"CircleCI ip-ranges-list.json": {
			`{"IPRanges": {"macOS": ["192.0.2.0/25"], "jobs": ["198.51.100.1"], "core": ["198.51.100.2"]}}`,
			`{.IPRanges.*}`,
		},
	}
	want := map[string][]string{
		"AWS ip-ranges.json, IPv4":          {"192.0.2.0/24", "198.51.100.0/24"},
		"AWS ip-ranges.json, IPv4 and IPv6": {"192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32"},
		"AWS ip-ranges.json, one service":   {"198.51.100.0/24"},
		"CircleCI ip-ranges-list.json":      {"192.0.2.0/25", "198.51.100.1", "198.51.100.2"},
	}
	for name, c := range cases {
		got, err := applyProcessor(strings.NewReader(c.body), ipamv1alpha1.Processing{JSONPath: c.jsonPath})
		require.NoError(t, err, name)
		assert.ElementsMatch(t, want[name], got, name)
	}
}

// TestJSONPathRecursiveDescentsFlag verifies --cidr-source-jsonpath-recursive-descents: 0, the
// default, refuses .., and an admin may allow up to 3 of them.
func TestJSONPathRecursiveDescentsFlag(t *testing.T) {
	assert.Equal(t, 0, DefaultCIDRSourceOptions().JSONPathRecursiveDescents, "refused by default")
	assert.Equal(t, 0, processorLimitsFrom(DefaultCIDRSourceOptions()).jsonPathDescents)

	body := `{"x": {"ips": ["192.0.2.0/24"]}, "y": {"z": {"ips": ["198.51.100.1"]}}}`
	run := func(expression string, allowed int) ([]string, error) {
		opts := DefaultCIDRSourceOptions()
		opts.JSONPathRecursiveDescents = allowed
		return applyProcessorWithLimits(strings.NewReader(body), ipamv1alpha1.Processing{JSONPath: expression}, processorLimitsFrom(opts))
	}

	_, err := run(`{..ips[*]}`, 0)
	assert.ErrorContains(t, err, "recursive descent (..) is not supported")

	got, err := run(`{..ips[*]}`, 1)
	require.NoError(t, err, "one allowed")
	assert.ElementsMatch(t, []string{"192.0.2.0/24", "198.51.100.1"}, got)

	_, err = run(`{..y..ips[*]}`, 1)
	assert.ErrorContains(t, err, "uses recursive descent (..) 2 times, at most 1 is accepted")
	got, err = run(`{..y..ips[*]}`, 2)
	require.NoError(t, err, "two allowed")
	assert.Equal(t, []string{"198.51.100.1"}, got)

	for _, allowed := range []int{0, 1, maxJSONPathRecursiveDescents} {
		opts := DefaultCIDRSourceOptions()
		opts.JSONPathRecursiveDescents = allowed
		assert.NoError(t, opts.Validate(), "%d is accepted", allowed)
	}
	for _, allowed := range []int{-1, maxJSONPathRecursiveDescents + 1} {
		opts := DefaultCIDRSourceOptions()
		opts.JSONPathRecursiveDescents = allowed
		assert.ErrorContains(t, opts.Validate(), "jsonpath-recursive-descents must be between 0 and 3", "%d is refused", allowed)
	}
}
