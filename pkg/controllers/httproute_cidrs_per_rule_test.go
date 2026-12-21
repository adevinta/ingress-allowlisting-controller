package controllers

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/adevinta/ingress-allowlisting-controller/pkg/resolvers"
)

// distinctCIDRs returns n distinct /32s.
func distinctCIDRs(n int) []string {
	cidrs := make([]string, n)
	for i := range n {
		cidrs[i] = fmt.Sprintf("10.%d.%d.%d/32", i/65536, (i/256)%256, i%256)
	}
	return cidrs
}

// withPathRules gives route one rule per path, each its own AuthorizationPolicy.
func withPathRules(route *gatewayApiv1.HTTPRoute, paths ...string) *gatewayApiv1.HTTPRoute {
	prefix := gatewayApiv1.PathMatchPathPrefix
	for _, p := range paths {
		route.Spec.Rules = append(route.Spec.Rules, gatewayApiv1.HTTPRouteRule{
			Matches: []gatewayApiv1.HTTPRouteMatch{{Path: &gatewayApiv1.HTTPPathMatch{Type: &prefix, Value: &p}}},
		})
	}
	return route
}

// TestHTTPRouteCIDRsPerRuleLimit verifies that an Istio route whose rules × CIDRs are over what
// one allowlist may have keeps its last policies, or gets the deny-all address when it has none
// yet, with an AllowlistTooLarge Event, and that at the limit, or with granularity=host (one
// policy), it is written.
func TestHTTPRouteCIDRsPerRuleLimit(t *testing.T) {
	ctx := context.Background()
	const rules = 4
	over := distinctCIDRs(resolvers.MaxAllowlistCIDRs/rules + 1)
	atLimit := distinctCIDRs(resolvers.MaxAllowlistCIDRs / rules)
	setup := func(t *testing.T, cidrs []string) (*HTTPRouteAllowlistingReconciler, client.Client, ctrl.Request) {
		t.Helper()
		route := withPathRules(allowlistedRoute("app", "ns", parentRef("gw", "ns")), "/a", "/b", "/c", "/d")
		c := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(
			route, newTestGateway("gw", "ns", "istio"), newIstioGatewayClass("istio"), localnet("ns", cidrs...),
		).WithStatusSubresource(localnet("ns")).Build()
		return newHTTPRouteReconciler(t, c, extendedScheme), c, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(route)}
	}
	tooLarge := func(t *testing.T, r *HTTPRouteAllowlistingReconciler) string {
		t.Helper()
		var got []string
		for _, e := range recordedEvents(t, r.CidrResolver) {
			if strings.HasPrefix(e, "Warning AllowlistTooLarge ") {
				got = append(got, e)
			}
		}
		require.Len(t, got, 1)
		assert.Contains(t, got[0], fmt.Sprintf("%d rules with %d CIDRs each give %d CIDRs", rules, len(over), rules*len(over)))
		return got[0]
	}

	t.Run("a route with policies keeps them", func(t *testing.T) {
		r, c, req := setup(t, []string{"192.0.2.0/24"})
		_, err := r.Reconcile(ctx, req)
		require.NoError(t, err)
		require.Len(t, listAPs(t, c, "ns"), rules)

		cidrs := localnet("ns")
		require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(cidrs), cidrs))
		cidrs.Status.CIDRs = over
		require.NoError(t, c.Status().Update(ctx, cidrs))
		recordedEvents(t, r.CidrResolver) // only the Events of the next reconcile
		_, err = r.Reconcile(ctx, req)
		require.NoError(t, err)

		assert.Equal(t, slices.Repeat([]string{"192.0.2.0/24"}, rules), policyCIDRs(t, c, "ns"), "the last CIDRs")
		assert.Contains(t, tooLarge(t, r), "its policies keep their last CIDRs")
	})

	t.Run("a new route gets deny-all", func(t *testing.T) {
		r, c, req := setup(t, over)
		_, err := r.Reconcile(ctx, req)
		require.NoError(t, err)
		assert.Equal(t, slices.Repeat([]string{resolvers.DenyAllCIDR}, rules), policyCIDRs(t, c, "ns"))
		assert.Contains(t, tooLarge(t, r), "gets the deny-all address")
	})

	t.Run("at the limit it is written", func(t *testing.T) {
		r, c, req := setup(t, atLimit)
		_, err := r.Reconcile(ctx, req)
		require.NoError(t, err)
		assert.Len(t, policyCIDRs(t, c, "ns"), rules*len(atLimit))
	})

	t.Run("granularity=host writes one policy, not limited", func(t *testing.T) {
		r, c, req := setup(t, over)
		route := &gatewayApiv1.HTTPRoute{}
		require.NoError(t, c.Get(ctx, req.NamespacedName, route))
		route.Annotations["ipam.adevinta.com/granularity"] = "host"
		require.NoError(t, c.Update(ctx, route))
		_, err := r.Reconcile(ctx, req)
		require.NoError(t, err)
		require.Len(t, listAPs(t, c, "ns"), 1)
		assert.Len(t, policyCIDRs(t, c, "ns"), len(over))
	})
}

// policyCIDRsOfGateway returns the CIDRs of the route's policies that target the Gateway gw, one
// entry per policy.
func policyCIDRsOfGateway(t *testing.T, c client.Client, ns, gw string) []string {
	t.Helper()
	var cidrs []string
	for _, ap := range listAPs(t, c, ns) {
		target := ""
		for _, ref := range ap.Spec.TargetRefs {
			if ref.GetKind() == "Gateway" {
				target = ref.GetName()
			}
		}
		if target != gw {
			continue
		}
		for _, rule := range ap.Spec.Rules {
			for _, from := range rule.From {
				cidrs = append(cidrs, from.Source.RemoteIpBlocks...)
			}
		}
	}
	return cidrs
}

// overLimitRoute sets up an Istio route with 4 path rules on the Gateway gw, reconciled once with
// one CIDR, and then grows its allowlist over the rules × CIDRs limit. change, when not nil, edits
// the route before the second reconcile. It returns the client after that reconcile.
func overLimitRoute(t *testing.T, change func(*gatewayApiv1.HTTPRoute)) client.Client {
	t.Helper()
	ctx := context.Background()
	const rules = 4
	route := withPathRules(allowlistedRoute("app", "ns", parentRef("gw", "ns")), "/a", "/b", "/c", "/d")
	c := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(
		route, newTestGateway("gw", "ns", "istio"), newTestGateway("gw2", "ns", "istio"),
		newIstioGatewayClass("istio"), localnet("ns", "192.0.2.0/24"),
	).WithStatusSubresource(localnet("ns")).Build()
	r := newHTTPRouteReconciler(t, c, extendedScheme)
	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(route)}

	_, err := r.Reconcile(ctx, req)
	require.NoError(t, err)
	require.Len(t, policyCIDRsOfGateway(t, c, "ns", "gw"), rules, "precondition: policies on gw")

	stored := localnet("ns")
	require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(stored), stored))
	stored.Status.CIDRs = distinctCIDRs(resolvers.MaxAllowlistCIDRs/rules + 1)
	require.NoError(t, c.Status().Update(ctx, stored))
	if change != nil {
		route = &gatewayApiv1.HTTPRoute{}
		require.NoError(t, c.Get(ctx, req.NamespacedName, route))
		change(route)
		require.NoError(t, c.Update(ctx, route))
	}
	recordedEvents(t, r.CidrResolver) // only the Events of the next reconcile
	_, err = r.Reconcile(ctx, req)
	require.NoError(t, err)
	return c
}

// TestCIDRsPerRuleLimitJudgedPerGateway verifies that the rules × CIDRs limit is judged per
// Gateway: a Gateway the route already has policies for keeps their last CIDRs, while a Gateway
// the route is newly attached to gets the deny-all address. Before, any policy of the route on
// any Gateway counted, so the new parentRef got no policy at all. In both orders of the
// parentRefs: the deny-all address of the new Gateway must not reach the next one.
func TestCIDRsPerRuleLimitJudgedPerGateway(t *testing.T) {
	const rules = 4
	for name, newFirst := range map[string]bool{"new Gateway last": false, "new Gateway first": true} {
		t.Run(name, func(t *testing.T) {
			c := overLimitRoute(t, func(route *gatewayApiv1.HTTPRoute) {
				if newFirst {
					route.Spec.ParentRefs = append([]gatewayApiv1.ParentReference{parentRef("gw2", "ns")}, route.Spec.ParentRefs...)
				} else {
					route.Spec.ParentRefs = append(route.Spec.ParentRefs, parentRef("gw2", "ns"))
				}
			})

			assert.Equal(t, slices.Repeat([]string{"192.0.2.0/24"}, rules), policyCIDRsOfGateway(t, c, "ns", "gw"), "gw keeps its last CIDRs")
			assert.Equal(t, slices.Repeat([]string{resolvers.DenyAllCIDR}, rules), policyCIDRsOfGateway(t, c, "ns", "gw2"), "gw2 gets deny-all")
		})
	}
}

// TestCIDRsPerRuleLimitKeepsPoliciesWhenPathsChange verifies that a Gateway over the limit keeps
// its last policies when the rules' paths change too: their names are no longer produced, but the
// stale cleanup must not delete them, or the Gateway would have none of the route's ALLOW policies
// until the next reconcile, and Istio allows every request on a Gateway without any.
func TestCIDRsPerRuleLimitKeepsPoliciesWhenPathsChange(t *testing.T) {
	const rules = 4
	c := overLimitRoute(t, func(route *gatewayApiv1.HTTPRoute) {
		route.Spec.Rules = nil
		withPathRules(route, "/w", "/x", "/y", "/z")
	})

	assert.Equal(t, slices.Repeat([]string{"192.0.2.0/24"}, rules), policyCIDRsOfGateway(t, c, "ns", "gw"), "gw keeps its last policies")
}
