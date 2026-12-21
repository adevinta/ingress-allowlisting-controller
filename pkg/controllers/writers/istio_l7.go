package writers

import (
	"context"
	"fmt"
	"slices"

	log "github.com/adevinta/go-log-toolkit"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	istioApiSecurityV1 "istio.io/api/security/v1"
	istioApiTypeV1beta1 "istio.io/api/type/v1beta1"
	istiosecurityv1 "istio.io/client-go/pkg/apis/security/v1"

	"github.com/adevinta/ingress-allowlisting-controller/pkg/controllers/internal"
	"github.com/adevinta/ingress-allowlisting-controller/pkg/resolvers"
)

// IstioL7Writer creates/deletes Istio AuthorizationPolicies for HTTPRoute-level (L7) allowlisting.
type IstioL7Writer struct {
	client           client.Client
	managedBy        string
	annotationPrefix string
	cidrResolver     resolvers.CidrResolver
	// apiReader reads a merged policy again after a conflict (see SetAPIReader). Nil: the client.
	apiReader client.Reader
}

// SetAPIReader sets the reader a merged policy is read with again when writing it conflicts: the API
// reader, not the cache. The routes of a merge group are reconciled one after another, and each
// writes the same merged policy: the cache can still have the version the previous route just
// replaced, so retrying from the cache conflicts again.
func (w *IstioL7Writer) SetAPIReader(r client.Reader) {
	w.apiReader = r
}

// NewIstioL7Writer returns a new IstioL7Writer.
func NewIstioL7Writer(c client.Client, managedBy string, cidrResolver resolvers.CidrResolver) *IstioL7Writer {
	return &IstioL7Writer{
		client:           c,
		managedBy:        managedBy,
		annotationPrefix: cidrResolver.AnnotationPrefix,
		cidrResolver:     cidrResolver,
	}
}

// applyLabels sets the ownership labels on the policy (see ownership.go).
func (w *IstioL7Writer) applyLabels(policy *istiosecurityv1.AuthorizationPolicy, kind, ownerNamespace, ownerName string) {
	setOwnerLabels(policy, w.annotationPrefix, w.managedBy, kind, ownerNamespace, ownerName)
}

// policyTarget is the policy of the route routeNS/route on the Gateway gwNS/gw for a rule with
// paths. The one function that names route policies: Apply and the orphan checks must agree.
func (w *IstioL7Writer) policyTarget(routeNS, route, gwNS, gw string, paths []string) policyTarget {
	if gwNS == routeNS {
		return policyTarget{namespace: routeNS, name: sameNamespacePolicyName(gw, route, paths)}
	}
	return policyTarget{namespace: gwNS, name: CrossNamespacePolicyName(w.annotationPrefix, routeNS, gw, route, paths)}
}

// CopiesCIDRsPerRule implements CIDRsPerRuleWriter: Apply writes one AuthorizationPolicy per
// HTTPRoute rule, each with the route's CIDRs.
func (w *IstioL7Writer) CopiesCIDRsPerRule() {}

// RulePolicyName implements RulePolicyNamer: the name of the policy Apply writes for a rule with
// paths, the one the reconcile groups by.
func (w *IstioL7Writer) RulePolicyName(route *gatewayApiv1.HTTPRoute, gateway *gatewayApiv1.Gateway, paths []string) string {
	t := w.policyTarget(route.Namespace, route.Name, gateway.Namespace, gateway.Name, paths)
	return t.namespace + "/" + t.name
}

// RoutePoliciesForGateway implements RoutePolicyForGatewayChecker: the route's per-route policies
// that target gateway. The policies are listed by their owner labels, from the cache; each one's
// Gateway targetRef says which Gateway it was written for.
func (w *IstioL7Writer) RoutePoliciesForGateway(ctx context.Context, managedBy string, route *gatewayApiv1.HTTPRoute, gateway *gatewayApiv1.Gateway) ([]client.Object, error) {
	policies, err := w.ListForRoute(ctx, managedBy, route.Namespace, route.Name)
	if err != nil {
		return nil, err
	}
	var result []client.Object
	for _, obj := range policies {
		if policy, ok := obj.(*istiosecurityv1.AuthorizationPolicy); ok && servesGateway(policy, gateway) {
			result = append(result, obj)
		}
	}
	return result, nil
}

// RequiredPermissions returns the RBAC permissions needed by this writer.
func (w *IstioL7Writer) RequiredPermissions() []Permission {
	// list/watch: the policies are watched (Owns) and read through the cache.
	return Permissions("security.istio.io", "authorizationpolicies", "get", "list", "watch", "create", "update", "delete")
}

// Apply creates or updates an AuthorizationPolicy for the given HTTPRoute+gateway+paths combination.
// When paths is non-empty the AP name includes a hash suffix so each rule gets its own AP.
// If ips is empty, any previously created AP for this route+paths is deleted instead.
// If hosts is empty, the AP is deleted as well and a warning is logged: without `to.hosts` (paths
// alone don't scope it) the AP would allow the CIDRs on every host of the gateway, including hosts
// of other routes and namespaces.
func (w *IstioL7Writer) Apply(ctx context.Context, scheme *runtime.Scheme, route *gatewayApiv1.HTTPRoute, gateway *gatewayApiv1.Gateway, ips, hosts, paths []string) error {
	target := w.policyTarget(route.Namespace, route.Name, gateway.Namespace, gateway.Name, paths)
	crossNamespace := target.namespace != route.Namespace
	if len(ips) == 0 || len(hosts) == 0 {
		if len(hosts) == 0 {
			msg := fmt.Sprintf("allowlist not applied: the route has no hostnames, no AuthorizationPolicy for gateway %s/%s (it would allow its CIDRs on every host of the gateway)",
				gateway.Namespace, gateway.Name)
			log.DefaultLogger.WithContext(ctx).Warnf("HTTPRoute %s/%s: %s", route.Namespace, route.Name, msg)
			w.cidrResolver.WarningEvent(route, AllowlistNotAppliedReason, "WritePolicy", msg)
		}
		policy := &istiosecurityv1.AuthorizationPolicy{}
		policy.Name = target.name
		policy.Namespace = target.namespace
		ours := func(obj client.Object) bool { return w.isOurs(obj, route) }
		return deleteIfOurs(ctx, w.client, policy, ours, "AuthorizationPolicy", "HTTPRoute "+route.Namespace+"/"+route.Name+": no CIDRs or no hostnames")
	}

	policy := &istiosecurityv1.AuthorizationPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: target.name, Namespace: target.namespace},
	}
	rules := buildAuthorizationRules(ips, hosts, paths)
	op, err := createOrUpdatePolicy(ctx, w.client, policy, func() error {
		// ResourceVersion is set only when the policy exists.
		if policy.ResourceVersion != "" && !w.isOurs(policy, route) {
			return notOurs("AuthorizationPolicy", policy, "HTTPRoute "+route.Namespace+"/"+route.Name)
		}
		if !crossNamespace {
			if err := ctrl.SetControllerReference(route, policy, scheme); err != nil {
				return err
			}
		}
		w.applyLabels(policy, OwnerKindHTTPRoute, route.Namespace, route.Name)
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
	logChange(ctx, op, "AuthorizationPolicy", policy, "HTTPRoute "+route.Namespace+"/"+route.Name)
	return nil
}

// isOurs reports whether policy is one this writer created for route (see isOurs).
func (w *IstioL7Writer) isOurs(policy client.Object, route *gatewayApiv1.HTTPRoute) bool {
	return isOurs(policy, w.annotationPrefix, w.managedBy, OwnerKindHTTPRoute, route.Namespace, route.Name)
}

// ListForRoute implements L7PolicyWriter: the policies of one route, not those of a merge group it
// is in (owned by the group), nor those of a Gateway with the same namespace and name.
func (w *IstioL7Writer) ListForRoute(ctx context.Context, managedBy, routeNamespace, routeName string) ([]client.Object, error) {
	list := &istiosecurityv1.AuthorizationPolicyList{}
	if err := w.client.List(ctx, list, ownedBy(w.annotationPrefix, managedBy, routeNamespace, routeName)...); err != nil {
		return nil, err
	}
	var result []client.Object
	for _, item := range keepKinds(list.Items, w.annotationPrefix, OwnerKindHTTPRoute) {
		result = append(result, item)
	}
	return result, nil
}

// ListManaged returns all AuthorizationPolicies managed by this controller (identified by managedBy label).
func (w *IstioL7Writer) ListManaged(ctx context.Context, managedBy string) ([]client.Object, error) {
	list := &istiosecurityv1.AuthorizationPolicyList{}
	if err := w.client.List(ctx, list, managedByUs(w.annotationPrefix, managedBy)...); err != nil {
		return nil, err
	}
	// The policies of routes and merge groups only: the Gateway policies are the L4 writer's.
	var result []client.Object
	for _, item := range keepKinds(list.Items, w.annotationPrefix, OwnerKindHTTPRoute, OwnerKindMerged) {
		result = append(result, item)
	}
	return result, nil
}

// routeOnTargetGateway reports whether route points to one of the Gateways obj, an
// AuthorizationPolicy, targets (in the policy's namespace).
func routeOnTargetGateway(route *gatewayApiv1.HTTPRoute, obj client.Object) bool {
	policy, ok := obj.(*istiosecurityv1.AuthorizationPolicy)
	if !ok {
		return false
	}
	for _, ref := range policy.Spec.TargetRefs {
		if ref.GetGroup() == gatewayApiv1.GroupName && ref.GetKind() == "Gateway" &&
			gateway.RoutePointsToGateway(route, ref.GetName(), policy.Namespace) {
			return true
		}
	}
	return false
}

// IsOrphaned reports whether the given AP no longer has a valid owner HTTPRoute.
func (w *IstioL7Writer) IsOrphaned(obj client.Object, allRoutes []gatewayApiv1.HTTPRoute) bool {
	ownerNS := obj.GetLabels()[OwnerNamespaceLabel(w.annotationPrefix)]
	ownerName := obj.GetLabels()[OwnerNameLabel(w.annotationPrefix)]
	mergeAnnotation := MergeAnnotation(w.annotationPrefix)

	if ownerNS == MergedOwnerNamespace {
		// Merge-mode AP: kept while a route has this merge key and points to a Gateway the AP
		// targets. The same key can be used on several Gateways, each with its own AP: a route on
		// another Gateway doesn't keep this one, which nothing would rewrite. The label holds
		// LabelSafe of the key, which differs from it for a key longer than 63 characters.
		for i := range allRoutes {
			if key := allRoutes[i].Annotations[mergeAnnotation]; key != "" && LabelSafe(key) == ownerName &&
				routeOnTargetGateway(&allRoutes[i], obj) {
				return false
			}
		}
		return true
	}

	// Normal AP: check if owner route still exists and still produces this AP.
	// Labels are stored via LabelSafe() so we must compare using LabelSafe() on both sides.
	for i := range allRoutes {
		r := &allRoutes[i]
		if LabelSafe(r.Namespace) != ownerNS || LabelSafe(r.Name) != ownerName {
			continue
		}
		// Route exists. In merge mode the merged policy replaces its own. An invalid merge key is
		// ignored (the route keeps its own policies), so it doesn't count.
		if inMergeMode(r, mergeAnnotation) {
			return true
		}
		// Check if the route still produces this AP (exact or path-suffixed)
		if w.routeProducesPolicy(r, obj.GetNamespace(), obj.GetName()) {
			return false
		}
		return true
	}

	// Route not found in list — it's gone
	return true
}

// Delete removes the given object from the cluster.
func (w *IstioL7Writer) Delete(ctx context.Context, obj client.Object) error {
	return client.IgnoreNotFound(w.client.Delete(ctx, obj))
}

// DeleteForRoute deletes all APs owned by the given route, identified by owner labels.
func (w *IstioL7Writer) DeleteForRoute(ctx context.Context, managedBy, routeNamespace, routeName string) error {
	items, err := w.ListForRoute(ctx, managedBy, routeNamespace, routeName)
	if err != nil {
		return err
	}
	for i := range items {
		if err := deleteLogged(ctx, w.client, items[i], "AuthorizationPolicy", "HTTPRoute "+routeNamespace+"/"+routeName+" no longer uses this writer"); err != nil {
			return err
		}
	}
	return nil
}

// policyTarget is a single (namespace, name) pair identifying an AuthorizationPolicy.
type policyTarget struct {
	namespace string
	name      string
}

// policyTargetsForRoute returns the exact set of AP (namespace, name) pairs that the
// non-merge reconcile path would produce for route — mirrors the Apply call-sites exactly.
// Used by IsOrphaned for exact matching — no prefix heuristics.
func (w *IstioL7Writer) policyTargetsForRoute(route *gatewayApiv1.HTTPRoute) []policyTarget {
	// Apply writes no AP for a route without hostnames, so any left over is orphaned.
	if len(route.Spec.Hostnames) == 0 {
		return nil
	}
	granularity, _, _ := RouteGranularity(route, w.annotationPrefix)

	var targets []policyTarget
	for _, ref := range gateway.GatewayParentRefs(route) {
		gwNS := route.Namespace
		if ref.Namespace != nil {
			gwNS = string(*ref.Namespace)
		}
		target := func(paths []string) policyTarget {
			return w.policyTarget(route.Namespace, route.Name, gwNS, string(ref.Name), paths)
		}

		// granularity=host, or no rules: one AP without paths.
		if granularity == GranularityHost || len(route.Spec.Rules) == 0 {
			targets = append(targets, target(nil))
			continue
		}
		// granularity=rule (default): one AP per rule, none for a rule matching only by paths Istio
		// can't express. When all rules are, one deny-all AP without paths (see UnsupportedPathFilter).
		// Rules whose paths collide into one policy name share one AP: the reconcile writes each
		// name once, with the union of the group's paths, so the group is expected here the same
		// way, or the stale cleanup would delete the shared policy right after it is written.
		unsupportedOnly := 0
		groups := map[string][]string{} // policy name → the union of the group's paths
		var groupOrder []string
		for _, rule := range route.Spec.Rules {
			if _, only := unsupportedPaths(rule.Matches); only {
				unsupportedOnly++
				continue
			}
			paths := w.TranslatePaths(rule.Matches)
			name := target(paths).name
			got, ok := groups[name]
			if !ok {
				groups[name] = paths
				groupOrder = append(groupOrder, name)
				continue
			}
			if len(paths) == 0 {
				got = nil // no path restriction is the widest
			} else if len(got) != 0 {
				for _, p := range paths {
					if !slices.Contains(got, p) {
						got = append(got, p)
					}
				}
			}
			groups[name] = got
		}
		for _, name := range groupOrder {
			targets = append(targets, target(groups[name]))
		}
		if unsupportedOnly == len(route.Spec.Rules) {
			targets = append(targets, target(nil))
		}
	}
	return targets
}

// routeProducesPolicy reports whether the non-merge reconcile path for route would generate
// an AuthorizationPolicy at the given {namespace, name}. Uses exact matching only.
func (w *IstioL7Writer) routeProducesPolicy(route *gatewayApiv1.HTTPRoute, policyNamespace, policyName string) bool {
	for _, pt := range w.policyTargetsForRoute(route) {
		if pt.namespace == policyNamespace && pt.name == policyName {
			return true
		}
	}
	return false
}

// buildAuthorizationRules builds the Istio rules for an AuthorizationPolicy.
// When paths is non-empty, Operation.Paths is set to restrict to those paths.
func buildAuthorizationRules(allowedIPs, hostnames, paths []string) []*istioApiSecurityV1.Rule {
	rules := []*istioApiSecurityV1.Rule{
		{
			From: []*istioApiSecurityV1.Rule_From{
				{Source: &istioApiSecurityV1.Source{RemoteIpBlocks: allowedIPs}},
			},
		},
	}
	if len(hostnames) > 0 || len(paths) > 0 {
		op := &istioApiSecurityV1.Operation{}
		if len(hostnames) > 0 {
			op.Hosts = hostnames
		}
		if len(paths) > 0 {
			op.Paths = paths
		}
		rules[0].To = []*istioApiSecurityV1.Rule_To{
			{Operation: op},
		}
	}
	return rules
}

// TranslatePaths implements PathTranslator for Istio AuthorizationPolicy path semantics.
// PathPrefix /chaos → ["/chaos", "/chaos/*"] (exact + glob, covers /chaos and all sub-paths)
// Exact /chaos     → ["/chaos"]              (passed through unchanged)
// RegularExpression, or a value ending in "*" → skipped (Istio can't express them, see UnsupportedPathFilter)
func (w *IstioL7Writer) TranslatePaths(matches []gatewayApiv1.HTTPRouteMatch) []string {
	var paths []string
	for _, match := range matches {
		if match.Path == nil || match.Path.Value == nil || unsupportedPath(match) {
			continue
		}
		v := *match.Path.Value
		t := gatewayApiv1.PathMatchPathPrefix // default per Gateway API spec
		if match.Path.Type != nil {
			t = *match.Path.Type
		}
		switch t {
		case gatewayApiv1.PathMatchPathPrefix:
			if v == "/" {
				paths = append(paths, "/*")
			} else {
				paths = append(paths, v, v+"/*")
			}
		case gatewayApiv1.PathMatchExact:
			paths = append(paths, v)
		}
	}
	return paths
}
