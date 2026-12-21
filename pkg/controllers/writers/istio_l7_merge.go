package writers

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	log "github.com/adevinta/go-log-toolkit"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/adevinta/ingress-allowlisting-controller/pkg/resolvers"
	"github.com/adevinta/ingress-allowlisting-controller/pkg/util"

	istioApiSecurityV1 "istio.io/api/security/v1"
	istioApiTypeV1beta1 "istio.io/api/type/v1beta1"
	istiosecurityv1 "istio.io/client-go/pkg/apis/security/v1"
)

// ValidateMergeKey returns an error if key can't be a merge key. The reconcile and the startup
// cleanup must agree on it: a route with an invalid key is handled as one without a key.
//
// The key is part of the merged policy's name (see MergedPolicyName), so it must be a valid
// Kubernetes resource name (RFC 1123 subdomain): every '.'-separated part starts and ends with a
// letter or digit, so "a..b" or "a-.b" are refused here rather than by the API server.
//
// The error quotes at most MaxQuotedAnnotation bytes of the key: it goes into a log line and an
// Event on every reconcile, and an annotation can be 256 KiB.
func ValidateMergeKey(key string) error {
	if errs := validation.IsDNS1123Subdomain(key); len(errs) > 0 {
		return fmt.Errorf("merge key %q is not a valid Kubernetes resource name: %s", util.CutTo(key, MaxQuotedAnnotation), strings.Join(errs, "; "))
	}
	return nil
}

// inMergeMode reports whether route is in a merge group: it has a valid merge key.
func inMergeMode(route *gatewayApiv1.HTTPRoute, mergeAnnotation string) bool {
	key := route.Annotations[mergeAnnotation]
	return key != "" && ValidateMergeKey(key) == nil
}

// mergedTuple is a single (cidr-set, host-set, paths) entry emitted per rule during ApplyMerged grouping.
type mergedTuple struct {
	cidrKey string   // sorted joined CIDRs — group key
	hostKey string   // sorted joined hosts — group key
	cidrs   []string // original CIDRs (same order as cidrKey was built from)
	hosts   []string // original hosts (same order as hostKey was built from)
	paths   []string // paths for this rule (nil means host-only granularity)
}

// ApplyMerged creates or updates a merged AuthorizationPolicy for a merge group.
//
// Security model: routes with different CIDR sets must NOT share a `from` block,
// otherwise a CIDR allowed on one host would implicitly gain access to another host.
//
// Algorithm (two-level grouping):
//  1. For each sibling route, collect per-rule tuples: (sorted_cidrs, sorted_hosts, paths).
//     When granularity=host the route contributes one tuple (no paths); otherwise one per rule.
//  2. Group tuples by sorted_cidrs → one Istio Rule per unique CIDR set (one `from` block).
//  3. Within each CIDR group, group by sorted_hosts → one `to` Operation per unique host set.
//  4. Collect all paths from matching tuples into that Operation.
//  5. Compact `to` operations sharing the same path set into one (merging their host lists).
func (w *IstioL7Writer) ApplyMerged(ctx context.Context, gateway *gatewayApiv1.Gateway, siblings []*gatewayApiv1.HTTPRoute, mergeKey string) error {

	cache := resolvers.NewResolutionCache()

	var tuples []mergedTuple
	skippedNoHostnames := false
	for _, sibling := range siblings {
		// A sibling without hostnames would add a rule with no `to.hosts`, allowing its CIDRs on
		// every host of the gateway. It's left out; the rest of the group still applies.
		if len(sibling.Spec.Hostnames) == 0 {
			msg := fmt.Sprintf("allowlist not applied: the route has no hostnames, left out of merged AuthorizationPolicy %s/%s (it would allow its CIDRs on every host of the gateway)",
				gateway.Namespace, mergeKey)
			log.DefaultLogger.WithContext(ctx).Warnf("HTTPRoute %s/%s: %s", sibling.Namespace, sibling.Name, msg)
			w.cidrResolver.WarningEvent(sibling, AllowlistNotAppliedReason, "WritePolicy", msg)
			skippedNoHostnames = true
			continue
		}
		ips, err := w.cidrResolver.GetCidrsFromObjectWithCache(ctx, sibling, cache)
		if errors.Is(err, resolvers.ErrAnnotationNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if len(ips) == 0 {
			continue
		}

		sortedIPs := util.DedupSorted(ips)
		cidrKey := strings.Join(sortedIPs, ",")

		var rawHosts []string
		for _, h := range sibling.Spec.Hostnames {
			rawHosts = append(rawHosts, string(h))
		}
		hosts := util.DedupSorted(rawHosts)
		hostKey := strings.Join(hosts, ",")

		if granularity, _, _ := RouteGranularity(sibling, w.annotationPrefix); granularity == GranularityHost {
			tuples = append(tuples, mergedTuple{
				cidrKey: cidrKey, hostKey: hostKey,
				cidrs: sortedIPs, hosts: hosts,
				paths: nil,
			})
			continue
		}

		// granularity=rule (default): one tuple per HTTPRoute rule.
		if len(sibling.Spec.Rules) == 0 {
			tuples = append(tuples, mergedTuple{
				cidrKey: cidrKey, hostKey: hostKey,
				cidrs: sortedIPs, hosts: hosts,
				paths: nil,
			})
			continue
		}
		// A rule matching only by paths Istio can't express (regex, a trailing "*") adds nothing: a
		// tuple without paths would allow the sibling's CIDRs on every path of its hosts. With only
		// such rules, a deny-all tuple keeps an ALLOW rule on the Gateway (see UnsupportedPathFilter).
		var unsupportedRules []int
		unsupportedOnly := 0
		for i, rule := range sibling.Spec.Rules {
			unsupported, only := unsupportedPaths(rule.Matches)
			if unsupported {
				unsupportedRules = append(unsupportedRules, i)
			}
			if only {
				unsupportedOnly++
				continue
			}
			paths := util.DedupSorted(w.TranslatePaths(rule.Matches))
			tuples = append(tuples, mergedTuple{
				cidrKey: cidrKey, hostKey: hostKey,
				cidrs: sortedIPs, hosts: hosts,
				paths: paths,
			})
		}
		if unsupportedOnly == len(sibling.Spec.Rules) {
			tuples = append(tuples, mergedTuple{
				cidrKey: resolvers.DenyAllCIDR, hostKey: hostKey,
				cidrs: []string{resolvers.DenyAllCIDR}, hosts: hosts,
				paths: nil,
			})
		}
		if len(unsupportedRules) > 0 {
			msg := UnsupportedPathNote(unsupportedRules)
			log.DefaultLogger.WithContext(ctx).Warnf("HTTPRoute %s/%s: %s", sibling.Namespace, sibling.Name, msg)
			w.cidrResolver.WarningEvent(sibling, PathNotSupportedReason, "WritePolicy", msg)
		}
	}

	if len(tuples) == 0 {
		// Only hostless siblings were left: an AP from before they were refused may still hold
		// their catch-all rule, so remove it rather than keep it.
		if skippedNoHostnames {
			return w.DeleteMerged(ctx, gateway, mergeKey)
		}
		return nil
	}

	// Group by cidrKey preserving first-seen order.
	type hostPathGroup struct {
		paths        []string
		unrestricted bool // true if any route used granularity=host — overrides all path restrictions
	}
	type cidrGroup struct {
		cidrs    []string
		hostKeys []string
		byHost   map[string]*hostPathGroup
	}
	cidrKeys := []string{}
	byCIDR := map[string]*cidrGroup{}

	for _, t := range tuples {
		cg, exists := byCIDR[t.cidrKey]
		if !exists {
			cg = &cidrGroup{cidrs: t.cidrs, byHost: map[string]*hostPathGroup{}}
			byCIDR[t.cidrKey] = cg
			cidrKeys = append(cidrKeys, t.cidrKey)
		}
		hg, exists := cg.byHost[t.hostKey]
		if !exists {
			hg = &hostPathGroup{}
			cg.byHost[t.hostKey] = hg
			cg.hostKeys = append(cg.hostKeys, t.hostKey)
		}
		if t.paths == nil {
			hg.unrestricted = true
		} else {
			hg.paths = append(hg.paths, t.paths...)
		}
	}

	// Build Istio rules: one Rule per unique CIDR set. Sorted, so the policy doesn't depend on the order
	// of siblings: they come from the cache, whose lists are in map order. Otherwise the same group
	// gave its rules in another order on each reconcile, so every sibling saw a change and wrote it.
	sort.Strings(cidrKeys)
	var rules []*istioApiSecurityV1.Rule
	for _, ck := range cidrKeys {
		cg := byCIDR[ck]
		sort.Strings(cg.hostKeys)
		rule := &istioApiSecurityV1.Rule{
			From: []*istioApiSecurityV1.Rule_From{
				{Source: &istioApiSecurityV1.Source{RemoteIpBlocks: cg.cidrs}},
			},
		}
		for _, hk := range cg.hostKeys {
			hg := cg.byHost[hk]
			var hosts []string
			if hk != "" {
				hosts = strings.Split(hk, ",")
			}
			op := &istioApiSecurityV1.Operation{}
			if len(hosts) > 0 {
				op.Hosts = hosts
			}
			if !hg.unrestricted && len(hg.paths) > 0 {
				op.Paths = util.DedupSorted(hg.paths)
			}
			if op.Hosts != nil || op.Paths != nil {
				rule.To = append(rule.To, &istioApiSecurityV1.Rule_To{Operation: op})
			}
		}
		rule.To = mergeTosByPaths(rule.To)
		rules = append(rules, rule)
	}

	total := 0
	for _, cg := range byCIDR {
		total += len(cg.cidrs)
	}
	if err := w.checkMergedSize(ctx, gateway, siblings, mergeKey, total); err != nil {
		return err
	}

	// Every sibling writes this same policy, one reconcile after another, when a change enqueues them
	// all (e.g. a ClusterCIDRs they name). The cache can still have the version the previous sibling
	// just replaced: the update then conflicts (409), or a create finds it already there. Retrying
	// from the cache would only conflict again, so a retry reads the policy from the API: it then
	// usually finds it already equal to what this sibling wants, and writes nothing.
	reader := client.Reader(w.client)
	err := retry.OnError(retry.DefaultRetry, func(err error) bool {
		return apierrors.IsConflict(err) || apierrors.IsAlreadyExists(err)
	}, func() error {
		policy := &istiosecurityv1.AuthorizationPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: MergedPolicyName(w.annotationPrefix, gateway.Name, mergeKey), Namespace: gateway.Namespace},
		}
		read := reader
		if w.apiReader != nil {
			reader = w.apiReader // for the next attempt, if this one conflicts
		}
		op, err := createOrUpdatePolicyReading(ctx, read, w.client, policy, func() error {
			// The name is built from user-chosen parts, so an AP of that name can exist (e.g. an
			// admin-authored one). Only the merged AP of this group may be taken over;
			// ResourceVersion is set only when the AP exists.
			if policy.ResourceVersion != "" && !w.isMergedPolicy(policy, mergeKey) {
				return fmt.Errorf("%w: AuthorizationPolicy %s/%s is not the merged policy for merge key %q",
					ErrPolicyNotManaged, policy.Namespace, policy.Name, mergeKey)
			}
			w.applyLabels(policy, OwnerKindMerged, MergedOwnerNamespace, mergeKey)
			policy.Spec = istioApiSecurityV1.AuthorizationPolicy{
				Action: istioApiSecurityV1.AuthorizationPolicy_ALLOW,
				Rules:  rules,
				TargetRefs: []*istioApiTypeV1beta1.PolicyTargetReference{
					{Name: gateway.Name, Kind: "Gateway", Group: "gateway.networking.k8s.io"},
				},
			}
			return nil
		})
		if err != nil {
			return err
		}
		logChange(ctx, op, "AuthorizationPolicy", policy, "merge group "+mergeKey)
		return nil
	})
	return err
}

// ListMerged implements MergeableL7PolicyWriter.
func (w *IstioL7Writer) ListMerged(ctx context.Context, managedBy string, gateway *gatewayApiv1.Gateway) ([]client.Object, error) {
	list := &istiosecurityv1.AuthorizationPolicyList{}
	opts := append(managedByUs(w.annotationPrefix, managedBy),
		client.MatchingLabels{OwnerNamespaceLabel(w.annotationPrefix): MergedOwnerNamespace},
		client.InNamespace(gateway.Namespace))
	if err := w.client.List(ctx, list, opts...); err != nil {
		return nil, err
	}
	var result []client.Object
	for _, item := range keepKinds(list.Items, w.annotationPrefix, OwnerKindMerged) {
		result = append(result, item)
	}
	return result, nil
}

// ListAllMerged implements MergeableL7PolicyWriter: every merged policy of this writer, on all
// Gateways, from the cache.
func (w *IstioL7Writer) ListAllMerged(ctx context.Context, managedBy string) ([]client.Object, error) {
	list := &istiosecurityv1.AuthorizationPolicyList{}
	opts := append(managedByUs(w.annotationPrefix, managedBy),
		client.MatchingLabels{OwnerNamespaceLabel(w.annotationPrefix): MergedOwnerNamespace})
	if err := w.client.List(ctx, list, opts...); err != nil {
		return nil, err
	}
	var result []client.Object
	for _, item := range keepKinds(list.Items, w.annotationPrefix, OwnerKindMerged) {
		result = append(result, item)
	}
	return result, nil
}

// MergedTargetGateway implements MergeableL7PolicyWriter: the Gateway the merged policy targets.
func (w *IstioL7Writer) MergedTargetGateway(obj client.Object) (gwNamespace, gwName string, ok bool) {
	policy, isPolicy := obj.(*istiosecurityv1.AuthorizationPolicy)
	if !isPolicy {
		return "", "", false
	}
	for _, ref := range policy.Spec.TargetRefs {
		if ref.GetGroup() == gatewayApiv1.GroupName && ref.GetKind() == "Gateway" {
			return policy.Namespace, ref.GetName(), true
		}
	}
	return "", "", false
}

// DeleteMerged removes the merged AuthorizationPolicy of the gateway for the given merge key.
// An AP with that name that is not the merged policy of this group, or serves another Gateway, is
// left untouched.
func (w *IstioL7Writer) DeleteMerged(ctx context.Context, gateway *gatewayApiv1.Gateway, mergeKey string) error {
	what := "merge group " + mergeKey + " has no routes left"
	policy := &istiosecurityv1.AuthorizationPolicy{}
	policy.Name = MergedPolicyName(w.annotationPrefix, gateway.Name, mergeKey)
	policy.Namespace = gateway.Namespace
	ours := func(obj client.Object) bool {
		p, ok := obj.(*istiosecurityv1.AuthorizationPolicy)
		return ok && w.isMergedPolicy(p, mergeKey) && servesGateway(p, gateway)
	}
	return deleteIfOurs(ctx, w.client, policy, ours, "AuthorizationPolicy", what)
}

// ServesGateway reports whether obj, a merged AuthorizationPolicy, is the one of gateway: only its
// targetRefs say so for sure. Merged policies are listed by their labels, which name the merge key
// but not the Gateway, so the policies of a key used on several Gateways look alike.
func (w *IstioL7Writer) ServesGateway(obj client.Object, gateway *gatewayApiv1.Gateway) bool {
	policy, ok := obj.(*istiosecurityv1.AuthorizationPolicy)
	return ok && servesGateway(policy, gateway)
}

func servesGateway(policy *istiosecurityv1.AuthorizationPolicy, gateway *gatewayApiv1.Gateway) bool {
	if policy.Namespace != gateway.Namespace {
		return false
	}
	for _, ref := range policy.Spec.TargetRefs {
		if ref.GetGroup() == gatewayApiv1.GroupName && ref.GetKind() == "Gateway" && ref.GetName() == gateway.Name {
			return true
		}
	}
	return false
}

// isMergedPolicy reports whether the AP is the merged policy this writer created for mergeKey.
// Merged APs have no single owner route, so ownership is the group: managed by us, owner
// namespace "MERGED", owner name = the merge key (see applyLabels in ApplyMerged).
func (w *IstioL7Writer) isMergedPolicy(policy *istiosecurityv1.AuthorizationPolicy, mergeKey string) bool {
	labels := policy.GetLabels()
	return labels[managedByLabel] == w.managedBy &&
		ownerKind(policy, w.annotationPrefix) == OwnerKindMerged &&
		labels[OwnerNameLabel(w.annotationPrefix)] == LabelSafe(mergeKey)
}

// mergeTosByPaths compacts `to` operations sharing the same path set into one, merging their host lists.
// The paths are kept as they are, not joined and split again: Gateway API allows "," in a path, so
// /app2,/app1 would become two paths, and /x,* a wildcard for every path.
func mergeTosByPaths(tos []*istioApiSecurityV1.Rule_To) []*istioApiSecurityV1.Rule_To {
	type group struct {
		paths []string
		hosts []string
	}
	keys := []string{}
	byPathKey := map[string]*group{}

	for _, to := range tos {
		if to.Operation == nil {
			continue
		}
		paths := util.DedupSorted(to.Operation.Paths)
		pathKey := strings.Join(paths, "\x00") // no path holds a NUL: Gateway API refuses it
		g, exists := byPathKey[pathKey]
		if !exists {
			g = &group{paths: paths}
			byPathKey[pathKey] = g
			keys = append(keys, pathKey)
		}
		g.hosts = append(g.hosts, to.Operation.Hosts...)
	}

	merged := make([]*istioApiSecurityV1.Rule_To, 0, len(keys))
	for _, pathKey := range keys {
		g := byPathKey[pathKey]
		op := &istioApiSecurityV1.Operation{}
		if len(g.hosts) > 0 {
			op.Hosts = util.DedupSorted(g.hosts)
		}
		if len(g.paths) > 0 {
			op.Paths = g.paths
		}
		merged = append(merged, &istioApiSecurityV1.Rule_To{Operation: op})
	}
	return merged
}

// checkMergedSize refuses a merged policy with more CIDRs in all (total, counted over its rules) than one allowlist may have
// (resolvers.MaxAllowlistCIDRs): members with large, different lists can together pass what the
// API server stores in one object (about 1.5 MiB), and every write of the policy would then fail on
// each retry. It returns resolvers.ErrAllowlistTooLarge, so the policy keeps its last state, for
// every member of the group, and the caller doesn't retry. Each member gets a Warning Event.
func (w *IstioL7Writer) checkMergedSize(ctx context.Context, gateway *gatewayApiv1.Gateway, siblings []*gatewayApiv1.HTTPRoute, mergeKey string, total int) error {
	if total <= resolvers.MaxAllowlistCIDRs {
		return nil
	}
	msg := fmt.Sprintf("allowlist not applied: merge group %q on gateway %s/%s has %d CIDRs in all, more than %d: its AuthorizationPolicy keeps its last state for every route of the group, until the group's allowlists are smaller",
		mergeKey, gateway.Namespace, gateway.Name, total, resolvers.MaxAllowlistCIDRs)
	log.DefaultLogger.WithContext(ctx).Warn(msg)
	for _, sibling := range siblings {
		w.cidrResolver.WarningEvent(sibling, resolvers.AllowlistTooLargeReason, "WritePolicy", msg)
	}
	return fmt.Errorf("%w: merge group %q has %d CIDRs in all", resolvers.ErrAllowlistTooLarge, mergeKey, total)
}
