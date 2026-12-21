package writers

import (
	"context"
	"fmt"
	"hash/maphash"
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
	Mine bool
	// SameNamespace says the policy belongs to a route of the reconciled route's namespace. A rule
	// that is neither Mine nor SameNamespace belongs to another namespace: the overlap warning
	// says nothing about it, so the route's owner learns nothing of other namespaces' policies,
	// and the pair isn't compared by CIDRs, so the warning can't be used to probe them.
	SameNamespace bool
	CIDRs         []string
	Hosts         []string
	Paths         []string
}

// OverlapReporter is an optional interface of writers whose ALLOW policies are ORed by the data
// plane (Istio): a request is allowed when any of them matches, whatever route Gateway API sends it
// to. It gives the rules of the policies, so the controller can warn when one opens paths another
// restricts. It cannot be fixed in the policies alone: routing also uses methods, headers and query
// parameters, which a policy cannot express (see docs/gateway-api.md#overlapping-paths-on-one-host).
type OverlapReporter interface {
	// ListForGateway returns the managed policies that can serve gateway, read-only (they may be the
	// cache's own objects): those in its namespace, as
	// a policy's targetRefs can only name a Gateway of its own namespace. Listing every managed
	// policy copied all of them from the cache on each reconcile.
	ListForGateway(ctx context.Context, managedBy string, gateway *gatewayApiv1.Gateway) ([]client.Object, error)
	// AllowRules returns the rules of obj, a policy from ListForGateway, when it serves gateway. Mine
	// is set when obj is route's own policy, or the merged policy of mergeKey ("" for none).
	AllowRules(obj client.Object, gateway *gatewayApiv1.Gateway, route *gatewayApiv1.HTTPRoute, mergeKey string) []AllowRule
	// RulesFor returns the rules Apply writes for these arguments, without writing anything.
	RulesFor(policy string, ips, hosts, paths []string) []AllowRule
}

// ListForGateway implements OverlapReporter.
func (w *IstioL7Writer) ListForGateway(ctx context.Context, managedBy string, gateway *gatewayApiv1.Gateway) ([]client.Object, error) {
	list := &istiosecurityv1.AuthorizationPolicyList{}
	// The check only reads the policies: no deep copy of each, with its CIDRs, on every reconcile.
	// The list then shares its objects with the cache, so they must never be changed.
	opts := append(managedByUs(w.annotationPrefix, managedBy), client.InNamespace(gateway.Namespace), client.UnsafeDisableDeepCopy)
	if err := w.client.List(ctx, list, opts...); err != nil {
		return nil, err
	}
	var result []client.Object
	for _, item := range keepKinds(list.Items, w.annotationPrefix, OwnerKindHTTPRoute, OwnerKindMerged) {
		result = append(result, item)
	}
	return result, nil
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
	// The owner-namespace label holds LabelSafe of the owner route's namespace. A merged policy has
	// the MERGED marker there and is Mine for the routes of its group; for the others it counts as
	// another namespace's.
	sameNamespace := policy.GetLabels()[OwnerNamespaceLabel(w.annotationPrefix)] == LabelSafe(route.Namespace)
	var rules []AllowRule
	for _, rule := range policy.Spec.GetRules() {
		// The controller writes one "from" per rule: use its CIDRs as they are, without a copy.
		var cidrs []string
		if froms := rule.GetFrom(); len(froms) == 1 {
			cidrs = froms[0].GetSource().GetRemoteIpBlocks()
		} else {
			for _, from := range froms {
				cidrs = append(cidrs, from.GetSource().GetRemoteIpBlocks()...)
			}
		}
		tos := rule.GetTo()
		if len(tos) == 0 {
			rules = append(rules, AllowRule{Policy: name, Mine: mine, SameNamespace: sameNamespace, CIDRs: cidrs})
			continue
		}
		for _, to := range tos {
			op := to.GetOperation()
			rules = append(rules, AllowRule{Policy: name, Mine: mine, SameNamespace: sameNamespace, CIDRs: cidrs, Hosts: op.GetHosts(), Paths: op.GetPaths()})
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
// of broad that no CIDR of narrow contains. To compare many rules, prepare each once with
// PrepareRule and use PreparedRule.Bypasses.
func Bypasses(broad, narrow AllowRule) bool {
	bypasses, _ := PrepareRule(broad).Bypasses(PrepareRule(narrow), nil)
	return bypasses
}

// HostsAndPathsOverlap is the host and path half of Bypasses, without the CIDRs: broad matches a
// request narrow matches. It reads strings only, so it needs no budget, and its answer doesn't
// depend on any CIDRs — the overlap warning uses it for a pair with a policy of another namespace,
// so whether it warns says nothing about anyone's CIDRs.
func HostsAndPathsOverlap(broad, narrow *PreparedRule) bool {
	if !slices.ContainsFunc(sampleHosts(narrow.Hosts), func(h string) bool { return matchesAny(broad.Hosts, h, hostMatches) }) {
		return false
	}
	return slices.ContainsFunc(samplePaths(narrow.Paths), func(p string) bool { return matchesAny(broad.Paths, p, pathMatches) })
}

// OpensNothing reports whether rule lets no client in: it has no CIDRs, or only the deny-all
// address, as a deny-all policy has. Bypasses finds such a broad rule opens nothing; the overlap
// check asks it for the route's own rule of a pair it compares by hosts and paths only.
func OpensNothing(rule AllowRule) bool {
	return !slices.ContainsFunc(rule.CIDRs, func(c string) bool { return c != resolvers.DenyAllCIDR })
}

// cidrHashSeed seeds the hash of a rule's CIDRs. It is random per process, so no one can write
// CIDRs whose hash collides with another rule's.
var cidrHashSeed = maphash.MakeSeed()

// PreparedRule is an AllowRule for comparing with many rules. Its CIDRs are hashed when prepared,
// which reads them but copies nothing, and parsed only when a comparison needs them, at most once:
// most rules on a shared Gateway are for other hosts and are never parsed.
type PreparedRule struct {
	AllowRule
	// cidrHash is the same for the same CIDRs in any order: the sum of the hash of each.
	cidrHash uint64
	cidrs    *cidrSet
}

// PrepareRule hashes the CIDRs of rule.
func PrepareRule(rule AllowRule) *PreparedRule {
	var sum uint64
	for _, c := range rule.CIDRs {
		sum += maphash.String(cidrHashSeed, c)
	}
	return &PreparedRule{AllowRule: rule, cidrHash: sum}
}

// Key is the same for rules with the same policy, CIDRs, hosts and paths, which give the same
// overlaps. A collision of the CIDR hash can only drop a warning, never change a policy.
func (r *PreparedRule) Key() string {
	return fmt.Sprintf("%s\x00%t\x00%x\x00%s\x00%s", r.Policy, r.Mine, r.cidrHash, strings.Join(r.Hosts, ","), strings.Join(r.Paths, ","))
}

// OverlapBudget bounds the work of the overlap check: the check only warns, and must never hold
// the reconcile worker or take much memory. A nil budget is unlimited.
type OverlapBudget struct {
	ctx context.Context
	// left is the prefix lookups left; parsing a CIDR counts as one.
	left int
	// parseLeft is the CIDRs that may still be parsed: what the check keeps in memory.
	parseLeft int
	exceeded  bool
}

// NewOverlapBudget allows lookups prefix lookups and parsed CIDRs together, at most parsed of them
// parsed CIDRs, and stops when ctx is done.
func NewOverlapBudget(ctx context.Context, lookups, parsed int) *OverlapBudget {
	return &OverlapBudget{ctx: ctx, left: lookups, parseLeft: parsed}
}

// Exceeded says the budget ran out, or the context is done: the results are incomplete.
func (b *OverlapBudget) Exceeded() bool {
	return b != nil && b.exceeded
}

// spend takes n lookups from the budget, and reports whether they are allowed.
func (b *OverlapBudget) spend(n int) bool {
	if b == nil {
		return true
	}
	if b.exceeded {
		return false
	}
	b.left -= n
	if b.left < 0 || b.ctx.Err() != nil {
		b.exceeded = true
	}
	return !b.exceeded
}

// parse parses the CIDRs of r once, and reports whether the budget allowed it.
func (r *PreparedRule) parse(budget *OverlapBudget) bool {
	if r.cidrs != nil {
		return true
	}
	if budget != nil && !budget.exceeded {
		budget.parseLeft -= len(r.CIDRs)
		if budget.parseLeft < 0 {
			budget.exceeded = true
		}
	}
	if !budget.spend(len(r.CIDRs)) {
		return false
	}
	r.cidrs = newCIDRSet(r.CIDRs)
	return true
}

// Bypasses is Bypasses for prepared rules. It returns false, false when budget ran out before an
// answer.
func (r *PreparedRule) Bypasses(narrow *PreparedRule, budget *OverlapBudget) (bypasses, ok bool) {
	if !slices.ContainsFunc(sampleHosts(narrow.Hosts), func(h string) bool { return matchesAny(r.Hosts, h, hostMatches) }) {
		return false, true
	}
	if !slices.ContainsFunc(samplePaths(narrow.Paths), func(p string) bool { return matchesAny(r.Paths, p, pathMatches) }) {
		return false, true
	}
	// The same CIDRs open nothing more.
	if r.cidrHash == narrow.cidrHash && len(r.CIDRs) == len(narrow.CIDRs) {
		return false, true
	}
	if !r.parse(budget) || !narrow.parse(budget) {
		return false, false
	}
	// The deny-all address lets no client in: a deny-all policy (no CIDRs found, or rules only
	// with paths Istio can't express) opens nothing. newCIDRSet leaves it out.
	for _, raw := range r.cidrs.raw {
		if !budget.spend(1) {
			return false, false
		}
		if _, found := narrow.cidrs.rawSet[raw]; !found {
			return true, true
		}
	}
	for _, p := range r.cidrs.prefixes {
		lens := narrow.cidrs.lens6
		if p.Addr().Is4() {
			lens = narrow.cidrs.lens4
		}
		if !budget.spend(len(lens) + 1) {
			return false, false
		}
		if !narrow.cidrs.contains(p, lens) {
			return true, true
		}
	}
	return false, true
}

// cidrSet is a rule's CIDRs, parsed once. A CIDR is contained in the set when, masked to one of
// the set's prefix lengths, it is in the set: at most 33 (IPv4) or 129 (IPv6) lookups, usually a
// few, instead of a walk over every CIDR of the set.
type cidrSet struct {
	// prefixes are the CIDRs and IPs, masked, without the deny-all address.
	prefixes []netip.Prefix
	index    map[netip.Prefix]struct{}
	// lens4 and lens6 are the prefix lengths in index, per family.
	lens4, lens6 []int
	// raw are the values that are not a CIDR or an IP, compared as written.
	raw    []string
	rawSet map[string]struct{}
}

func newCIDRSet(cidrs []string) *cidrSet {
	set := &cidrSet{index: make(map[netip.Prefix]struct{}, len(cidrs)), rawSet: map[string]struct{}{}}
	seen4, seen6 := map[int]bool{}, map[int]bool{}
	for _, c := range cidrs {
		if c == resolvers.DenyAllCIDR {
			continue
		}
		p, err := parsePrefix(c)
		if err != nil {
			if _, found := set.rawSet[c]; !found {
				set.rawSet[c] = struct{}{}
				set.raw = append(set.raw, c)
			}
			continue
		}
		if _, found := set.index[p]; found {
			continue
		}
		set.index[p] = struct{}{}
		set.prefixes = append(set.prefixes, p)
		if p.Addr().Is4() {
			if !seen4[p.Bits()] {
				seen4[p.Bits()] = true
				set.lens4 = append(set.lens4, p.Bits())
			}
		} else if !seen6[p.Bits()] {
			seen6[p.Bits()] = true
			set.lens6 = append(set.lens6, p.Bits())
		}
	}
	return set
}

// contains reports whether every address of p is in one CIDR of the set; lens are the set's
// prefix lengths of p's family.
func (s *cidrSet) contains(p netip.Prefix, lens []int) bool {
	for _, bits := range lens {
		if bits > p.Bits() {
			continue
		}
		if _, found := s.index[netip.PrefixFrom(p.Addr(), bits).Masked()]; found {
			return true
		}
	}
	return false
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
