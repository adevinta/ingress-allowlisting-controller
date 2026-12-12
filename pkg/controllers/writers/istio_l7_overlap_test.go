package writers

import (
	"testing"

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
			assert.Equal(t, tc.want, Bypasses(tc.broad, tc.narrow))
		})
	}
}
