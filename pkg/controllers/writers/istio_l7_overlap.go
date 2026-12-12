package writers

import (
	"net/netip"
	"slices"
	"strings"

	istiosecurityv1 "istio.io/client-go/pkg/apis/security/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/adevinta/ingress-allowlisting-controller/pkg/resolvers"
)

// AllowRule is one rule of an ALLOW policy: the CIDRs it lets in, on which hosts and paths. Empty
// hosts or paths mean all of them.
type AllowRule struct {
	// Policy names the policy, "namespace/name", for messages.
	Policy string
	// Mine says the rule was written for the route being reconciled (its own policy, or the merged
	// policy of its group).
	Mine  bool
	CIDRs []string
	Hosts []string
	Paths []string
}

// OverlapReporter is an optional interface of writers whose ALLOW policies are ORed by the data
// plane (Istio): a request is allowed when any of them matches, whatever route Gateway API sends it
// to. It gives the rules of the policies, so the controller can warn when one opens paths another
// restricts. It cannot be fixed in the policies alone: routing also uses methods, headers and query
// parameters, which a policy cannot express (see docs/gateway-api.md#overlapping-paths-on-one-host).
type OverlapReporter interface {
	// AllowRules returns the rules of obj, a policy from ListManaged, when it serves gateway. Mine
	// is set when obj is route's own policy, or the merged policy of mergeKey ("" for none).
	AllowRules(obj client.Object, gateway *gatewayApiv1.Gateway, route *gatewayApiv1.HTTPRoute, mergeKey string) []AllowRule
	// RulesFor returns the rules Apply writes for these arguments, without writing anything.
	RulesFor(policy string, ips, hosts, paths []string) []AllowRule
}

// AllowRules implements OverlapReporter.
func (w *IstioL7Writer) AllowRules(obj client.Object, gateway *gatewayApiv1.Gateway, route *gatewayApiv1.HTTPRoute, mergeKey string) []AllowRule {
	policy, ok := obj.(*istiosecurityv1.AuthorizationPolicy)
	if !ok || !servesGateway(policy, gateway) {
		return nil
	}
	name := policy.Namespace + "/" + policy.Name
	mine := w.isOurs(policy, route) ||
		(mergeKey != "" && w.isMergedPolicy(policy, mergeKey))
	var rules []AllowRule
	for _, rule := range policy.Spec.GetRules() {
		var cidrs []string
		for _, from := range rule.GetFrom() {
			cidrs = append(cidrs, from.GetSource().GetRemoteIpBlocks()...)
		}
		tos := rule.GetTo()
		if len(tos) == 0 {
			rules = append(rules, AllowRule{Policy: name, Mine: mine, CIDRs: cidrs})
			continue
		}
		for _, to := range tos {
			op := to.GetOperation()
			rules = append(rules, AllowRule{Policy: name, Mine: mine, CIDRs: cidrs, Hosts: op.GetHosts(), Paths: op.GetPaths()})
		}
	}
	return rules
}

// RulesFor implements OverlapReporter, with the rules buildAuthorizationRules writes.
func (w *IstioL7Writer) RulesFor(policy string, ips, hosts, paths []string) []AllowRule {
	return []AllowRule{{Policy: policy, Mine: true, CIDRs: ips, Hosts: hosts, Paths: paths}}
}

// Bypasses reports whether broad lets clients reach what narrow restricts: broad matches requests
// narrow matches (a host and a path of narrow), and lets in addresses that narrow doesn't: a CIDR
// of broad that no CIDR of narrow contains.
func Bypasses(broad, narrow AllowRule) bool {
	if !slices.ContainsFunc(sampleHosts(narrow.Hosts), func(h string) bool { return matchesAny(broad.Hosts, h, hostMatches) }) {
		return false
	}
	if !slices.ContainsFunc(samplePaths(narrow.Paths), func(p string) bool { return matchesAny(broad.Paths, p, pathMatches) }) {
		return false
	}
	// The deny-all address lets no client in: a deny-all policy (no CIDRs found, or regex-only
	// rules) opens nothing.
	return slices.ContainsFunc(broad.CIDRs, func(c string) bool { return c != resolvers.DenyAllCIDR && !containedInAny(c, narrow.CIDRs) })
}

// containedInAny reports whether every address of cidr is in one of cidrs. A value that is not a
// CIDR or an IP is compared as written.
func containedInAny(cidr string, cidrs []string) bool {
	inner, err := parsePrefix(cidr)
	if err != nil {
		return slices.Contains(cidrs, cidr)
	}
	return slices.ContainsFunc(cidrs, func(c string) bool {
		outer, err := parsePrefix(c)
		if err != nil {
			return c == cidr
		}
		return outer.Addr().Is4() == inner.Addr().Is4() && outer.Bits() <= inner.Bits() && outer.Contains(inner.Addr())
	})
}

// parsePrefix parses a CIDR or a bare IP (a host route), as remoteIpBlocks accepts both.
func parsePrefix(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// matchesAny reports whether value matches one of patterns; no patterns match everything, like
// a policy without hosts or paths.
func matchesAny(patterns []string, value string, matches func(pattern, value string) bool) bool {
	if len(patterns) == 0 {
		return true
	}
	return slices.ContainsFunc(patterns, func(p string) bool { return matches(p, value) })
}

// sampleHosts are hosts of the requests a rule with these hosts matches. A wildcard host is kept
// as it is: "*.example.com" matches the suffix ".example.com" of another wildcard like itself.
func sampleHosts(hosts []string) []string {
	if len(hosts) == 0 {
		return []string{"*"}
	}
	return hosts
}

// samplePaths are paths of the requests a rule with these paths matches: "/x/*" gives "/x/",
// "/*" gives "/", an exact path itself.
func samplePaths(paths []string) []string {
	if len(paths) == 0 {
		return []string{"/"}
	}
	samples := make([]string, 0, len(paths))
	for _, p := range paths {
		samples = append(samples, strings.TrimSuffix(p, "*"))
	}
	return samples
}

// hostMatches is Istio's match of a policy host: exact (case-insensitive), "*", or a "*" prefix
// or suffix wildcard. "*" as a sample host (a rule for all hosts) is matched only by "*".
func hostMatches(pattern, host string) bool {
	pattern, host = strings.ToLower(pattern), strings.ToLower(host)
	switch {
	case pattern == "*":
		return true
	case host == "*":
		return false
	case strings.HasPrefix(pattern, "*"):
		return strings.HasSuffix(host, pattern[1:])
	case strings.HasSuffix(pattern, "*"):
		return strings.HasPrefix(host, pattern[:len(pattern)-1])
	}
	return pattern == host
}

// pathMatches is Istio's match of a policy path: exact, "*", or a "*" prefix or suffix wildcard.
func pathMatches(pattern, path string) bool {
	switch {
	case pattern == "*":
		return true
	case strings.HasSuffix(pattern, "*"):
		return strings.HasPrefix(path, pattern[:len(pattern)-1])
	case strings.HasPrefix(pattern, "*"):
		return strings.HasSuffix(path, pattern[1:])
	}
	return pattern == path
}
