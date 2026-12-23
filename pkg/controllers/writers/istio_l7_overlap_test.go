package writers

import (
	"context"
	"fmt"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestBypasses(t *testing.T) {
	everyone := []string{"0.0.0.0/0"}
	office := []string{"192.0.2.0/24"}
	host := []string{"shop.example.com"}

	cases := []struct {
		name          string
		broad, narrow AllowRule
		want          bool
	}{
		{
			name:   "PathPrefix / opens PathPrefix /admin",
			broad:  AllowRule{CIDRs: everyone, Hosts: host, Paths: []string{"/*"}},
			narrow: AllowRule{CIDRs: office, Hosts: host, Paths: []string{"/admin", "/admin/*"}},
			want:   true,
		},
		{
			name:   "PathPrefix /api opens PathPrefix /api/admin",
			broad:  AllowRule{CIDRs: everyone, Hosts: host, Paths: []string{"/api", "/api/*"}},
			narrow: AllowRule{CIDRs: office, Hosts: host, Paths: []string{"/api/admin", "/api/admin/*"}},
			want:   true,
		},
		{
			name:   "PathPrefix /api doesn't open /apix",
			broad:  AllowRule{CIDRs: everyone, Hosts: host, Paths: []string{"/api", "/api/*"}},
			narrow: AllowRule{CIDRs: office, Hosts: host, Paths: []string{"/apix"}},
			want:   false,
		},
		{
			name:   "the narrow route doesn't open the broad one's other paths",
			broad:  AllowRule{CIDRs: everyone, Hosts: host, Paths: []string{"/admin", "/admin/*"}},
			narrow: AllowRule{CIDRs: office, Hosts: host, Paths: []string{"/*"}},
			want:   false,
		},
		{
			name:   "granularity host (no paths) opens every path",
			broad:  AllowRule{CIDRs: everyone, Hosts: host},
			narrow: AllowRule{CIDRs: office, Hosts: host, Paths: []string{"/admin", "/admin/*"}},
			want:   true,
		},
		{
			name:   "same paths, different CIDRs",
			broad:  AllowRule{CIDRs: everyone, Hosts: host, Paths: []string{"/admin"}},
			narrow: AllowRule{CIDRs: office, Hosts: host, Paths: []string{"/admin"}},
			want:   true,
		},
		{
			name:   "no CIDRs outside the narrow allowlist",
			broad:  AllowRule{CIDRs: office, Hosts: host, Paths: []string{"/*"}},
			narrow: AllowRule{CIDRs: append([]string{"198.51.100.0/24"}, office...), Hosts: host, Paths: []string{"/admin"}},
			want:   false,
		},
		{
			name:   "the broad CIDRs are inside the narrow ones",
			broad:  AllowRule{CIDRs: []string{"192.0.2.0/25", "192.0.2.200"}, Hosts: host, Paths: []string{"/*"}},
			narrow: AllowRule{CIDRs: office, Hosts: host, Paths: []string{"/admin"}},
			want:   false,
		},
		{
			name:   "a broad CIDR wider than the narrow one",
			broad:  AllowRule{CIDRs: []string{"192.0.0.0/16"}, Hosts: host, Paths: []string{"/*"}},
			narrow: AllowRule{CIDRs: office, Hosts: host, Paths: []string{"/admin"}},
			want:   true,
		},
		{
			name:   "IPv6 is not inside an IPv4 range",
			broad:  AllowRule{CIDRs: []string{"2001:db8::/32"}, Hosts: host, Paths: []string{"/*"}},
			narrow: AllowRule{CIDRs: everyone, Hosts: host, Paths: []string{"/admin"}},
			want:   true,
		},
		{
			name:   "a deny-all policy opens nothing",
			broad:  AllowRule{CIDRs: []string{"127.0.0.2/32"}, Hosts: host},
			narrow: AllowRule{CIDRs: office, Hosts: host, Paths: []string{"/admin"}},
			want:   false,
		},
		{
			name:   "a bare IP is the same as its /32",
			broad:  AllowRule{CIDRs: []string{"192.0.2.7"}, Hosts: host, Paths: []string{"/*"}},
			narrow: AllowRule{CIDRs: []string{"198.51.100.0/24", "192.0.2.7/32"}, Hosts: host, Paths: []string{"/admin"}},
			want:   false,
		},
		{
			name:   "inside one of several prefix lengths",
			broad:  AllowRule{CIDRs: []string{"198.51.100.128/25", "192.0.2.7", "2001:db8:1::/48"}, Hosts: host, Paths: []string{"/*"}},
			narrow: AllowRule{CIDRs: []string{"192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32"}, Hosts: host, Paths: []string{"/admin"}},
			want:   false,
		},
		{
			name:   "a value that is not a CIDR is compared as written",
			broad:  AllowRule{CIDRs: []string{"not-a-cidr"}, Hosts: host, Paths: []string{"/*"}},
			narrow: AllowRule{CIDRs: []string{"not-a-cidr"}, Hosts: host, Paths: []string{"/admin"}},
			want:   false,
		},
		{
			name:   "a value that is not a CIDR, missing from the narrow rule",
			broad:  AllowRule{CIDRs: []string{"not-a-cidr"}, Hosts: host, Paths: []string{"/*"}},
			narrow: AllowRule{CIDRs: everyone, Hosts: host, Paths: []string{"/admin"}},
			want:   true,
		},
		{
			name:   "other host",
			broad:  AllowRule{CIDRs: everyone, Hosts: []string{"www.example.com"}, Paths: []string{"/*"}},
			narrow: AllowRule{CIDRs: office, Hosts: host, Paths: []string{"/admin"}},
			want:   false,
		},
		{
			name:   "a wildcard host opens a host under it",
			broad:  AllowRule{CIDRs: everyone, Hosts: []string{"*.example.com"}, Paths: []string{"/*"}},
			narrow: AllowRule{CIDRs: office, Hosts: host, Paths: []string{"/*"}},
			want:   true,
		},
		{
			name:   "a host doesn't open the wildcard above it",
			broad:  AllowRule{CIDRs: everyone, Hosts: host, Paths: []string{"/*"}},
			narrow: AllowRule{CIDRs: office, Hosts: []string{"*.example.com"}, Paths: []string{"/*"}},
			want:   false,
		},
		{
			name:   "hosts are matched case-insensitively",
			broad:  AllowRule{CIDRs: everyone, Hosts: []string{"Shop.Example.com"}, Paths: []string{"/*"}},
			narrow: AllowRule{CIDRs: office, Hosts: host, Paths: []string{"/admin"}},
			want:   true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, bypasses(tc.broad, tc.narrow))
		})
	}
}

// slash32s are n distinct /32s in 10.0.0.0/8.
func slash32s(n int) []string {
	cidrs := make([]string, n)
	for i := range cidrs {
		cidrs[i] = fmt.Sprintf("10.%d.%d.%d/32", i>>16&0xff, i>>8&0xff, i&0xff)
	}
	return cidrs
}

// TestBypassesLargeSets verifies that comparing two rules costs lookups, not a walk over every
// pair of CIDRs: two rules with 10,000 CIDRs each (the CRD maximum of inline CIDRs) took seconds
// before, and the overlap check compares every pair of rules on a Gateway.
func TestBypassesLargeSets(t *testing.T) {
	host := []string{"shop.example.com"}
	many := slash32s(10_000)
	start := time.Now()

	same := PrepareRule(AllowRule{CIDRs: many, Hosts: host, Paths: []string{"/*"}})
	bypasses, ok := same.Bypasses(same, nil)
	assert.True(t, ok)
	assert.False(t, bypasses, "the same CIDRs open nothing more")

	inside := PrepareRule(AllowRule{CIDRs: many, Hosts: host, Paths: []string{"/*"}})
	wide := PrepareRule(AllowRule{CIDRs: append([]string{"10.0.0.0/8"}, many[:10]...), Hosts: host, Paths: []string{"/admin"}})
	bypasses, ok = inside.Bypasses(wide, nil)
	assert.True(t, ok)
	assert.False(t, bypasses, "every /32 is inside 10.0.0.0/8")

	outside := PrepareRule(AllowRule{CIDRs: append(slices.Clone(many), "192.0.2.1/32"), Hosts: host, Paths: []string{"/*"}})
	bypasses, ok = outside.Bypasses(same, nil)
	assert.True(t, ok)
	assert.True(t, bypasses, "192.0.2.1 is not in the narrow rule")

	assert.Less(t, time.Since(start), 2*time.Second)
}

func TestOverlapBudget(t *testing.T) {
	host := []string{"shop.example.com"}
	rules := func() (broad, narrow *PreparedRule) {
		return PrepareRule(AllowRule{CIDRs: slash32s(1000), Hosts: host, Paths: []string{"/*"}}),
			PrepareRule(AllowRule{CIDRs: []string{"10.0.0.0/8"}, Hosts: host, Paths: []string{"/admin"}})
	}

	t.Run("enough", func(t *testing.T) {
		broad, narrow := rules()
		budget := NewOverlapBudget(context.Background(), 10_000, 10_000)
		bypasses, ok := broad.Bypasses(narrow, budget)
		assert.True(t, ok)
		assert.False(t, bypasses)
		assert.False(t, budget.exceeded)
	})
	t.Run("too few lookups", func(t *testing.T) {
		broad, narrow := rules()
		budget := NewOverlapBudget(context.Background(), 100, 10_000)
		_, ok := broad.Bypasses(narrow, budget)
		assert.False(t, ok)
		assert.True(t, budget.exceeded)
		_, ok = broad.Bypasses(narrow, budget)
		assert.False(t, ok, "an exceeded budget stays exceeded")
	})
	t.Run("too many CIDRs to parse", func(t *testing.T) {
		broad, narrow := rules()
		budget := NewOverlapBudget(context.Background(), 10_000, 500)
		_, ok := broad.Bypasses(narrow, budget)
		assert.False(t, ok, "the broad rule has 1,000 CIDRs")
		assert.True(t, budget.exceeded)
		assert.Nil(t, broad.cidrs, "and is not parsed")
	})
	t.Run("context done", func(t *testing.T) {
		broad, narrow := rules()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		budget := NewOverlapBudget(ctx, 10_000, 10_000)
		_, ok := broad.Bypasses(narrow, budget)
		assert.False(t, ok)
		assert.True(t, budget.exceeded)
	})
}

// TestPreparedRuleIsParsedOnlyWhenNeeded verifies that a rule's CIDRs are parsed only when a
// comparison needs them: rules for other hosts or paths, or with the same CIDRs, cost no parsing
// and no budget, however many CIDRs they have.
func TestPreparedRuleIsParsedOnlyWhenNeeded(t *testing.T) {
	many := slash32s(100_000)
	office := []string{"192.0.2.0/24"}
	narrow := PrepareRule(AllowRule{CIDRs: office, Hosts: []string{"shop.example.com"}, Paths: []string{"/admin"}})

	for name, broad := range map[string]*PreparedRule{
		"another host":   PrepareRule(AllowRule{CIDRs: many, Hosts: []string{"www.example.com"}, Paths: []string{"/*"}}),
		"another path":   PrepareRule(AllowRule{CIDRs: many, Hosts: []string{"shop.example.com"}, Paths: []string{"/shop"}}),
		"the same CIDRs": PrepareRule(AllowRule{CIDRs: office, Hosts: []string{"shop.example.com"}, Paths: []string{"/*"}}),
	} {
		budget := NewOverlapBudget(context.Background(), 1, 1)
		bypasses, ok := broad.Bypasses(narrow, budget)
		assert.True(t, ok, name)
		assert.False(t, bypasses, name)
		assert.Nil(t, broad.cidrs, "%s: not parsed", name)
		assert.Nil(t, narrow.cidrs, "%s: not parsed", name)
	}
}

func TestPreparedRuleKey(t *testing.T) {
	rule := AllowRule{Policy: "ns/a", CIDRs: []string{"192.0.2.0/24", "10.0.0.1"}, Hosts: []string{"h"}, Paths: []string{"/*"}}
	reordered := rule
	reordered.CIDRs = []string{"10.0.0.1", "192.0.2.0/24"}
	assert.Equal(t, PrepareRule(rule).Key(), PrepareRule(reordered).Key(), "the order doesn't change the key")

	for name, change := range map[string]func(*AllowRule){
		"policy": func(r *AllowRule) { r.Policy = "ns/b" },
		"mine":   func(r *AllowRule) { r.Mine = true },
		"cidrs":  func(r *AllowRule) { r.CIDRs = []string{"192.0.2.0/24"} },
		"hosts":  func(r *AllowRule) { r.Hosts = []string{"other"} },
		"paths":  func(r *AllowRule) { r.Paths = []string{"/admin"} },
	} {
		other := rule
		change(&other)
		assert.NotEqual(t, PrepareRule(rule).Key(), PrepareRule(other).Key(), name)
	}
}

// TestOverlapCheckMemoryIsBounded verifies the finding's case: 96 policies of 80,000 CIDRs on one
// Gateway (8 CIDRs objects of 10,000 in one annotation, 6 routes of 16 rules). Preparing them all
// took 3 GB of allocations and kept about 1 GB until the check ended, on the reconcile of every
// route on the Gateway. Now preparing only hashes, and parsing stops at the budget.
func TestOverlapCheckMemoryIsBounded(t *testing.T) {
	many := slash32s(80_000)
	mine := PrepareRule(AllowRule{Mine: true, CIDRs: []string{"192.0.2.0/24"}, Hosts: []string{"shop.example.com"}, Paths: []string{"/admin"}})

	for _, host := range []string{"other.example.com", "shop.example.com"} {
		t.Run("their host "+host, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			start := time.Now()

			budget := NewOverlapBudget(context.Background(), 5_000_000, 200_000)
			for i := range 96 {
				theirs := PrepareRule(AllowRule{Policy: fmt.Sprint("ns/p", i), CIDRs: many, Hosts: []string{host}, Paths: []string{"/*"}})
				if _, ok := theirs.Bypasses(mine, budget); !ok {
					break
				}
				_, _ = mine.Bypasses(theirs, budget)
			}

			runtime.ReadMemStats(&after)
			assert.Less(t, time.Since(start), time.Second)
			assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(100<<20), "far less than the 3 GB it took")
			assert.Equal(t, host == "shop.example.com", budget.exceeded, "only rules on the same host are parsed, up to the budget")
		})
	}
}

// bypasses reports whether broad lets clients reach what narrow restricts: broad matches requests
// narrow matches (a host and a path of narrow), and lets in addresses that narrow doesn't: a CIDR
// of broad that no CIDR of narrow contains.
func bypasses(broad, narrow AllowRule) bool {
	bypasses, _ := PrepareRule(broad).Bypasses(PrepareRule(narrow), nil)
	return bypasses
}
