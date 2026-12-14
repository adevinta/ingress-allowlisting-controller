package controllers

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	istiosecurityv1 "istio.io/client-go/pkg/apis/security/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/adevinta/ingress-allowlisting-controller/pkg/resolvers"
)

func pathMatch(t gatewayApiv1.PathMatchType, value string) gatewayApiv1.HTTPRouteMatch {
	return gatewayApiv1.HTTPRouteMatch{Path: &gatewayApiv1.HTTPPathMatch{Type: &t, Value: &value}}
}

// policyRule is one `to` of a written AuthorizationPolicy, for assertions.
type policyRule struct {
	cidrs, paths []string
}

// reconcileRegexRoute reconciles route (on Istio gateway ns/gw, CIDRs 0.0.0.0/0) and returns the
// rules of the policies written, and the PathNotSupported Events.
func reconcileRegexRoute(t *testing.T, route *gatewayApiv1.HTTPRoute) ([]policyRule, []string) {
	t.Helper()
	k8sClient := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(
		route, localnet("ns", "0.0.0.0/0"), newTestGateway("gw", "ns", "istio"), newIstioGatewayClass("istio"),
	).Build()
	r := newHTTPRouteReconciler(t, k8sClient, extendedScheme)
	_, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKeyFromObject(route)})
	require.NoError(t, err)

	var rules []policyRule
	for _, p := range listAPs(t, k8sClient, "ns") {
		for _, rule := range p.Spec.Rules {
			for _, to := range rule.To {
				rules = append(rules, policyRule{cidrs: rule.From[0].Source.RemoteIpBlocks, paths: to.Operation.Paths})
			}
		}
	}
	var events []string
	for _, e := range recordedEvents(t, r.CidrResolver) {
		if strings.Contains(e, "Warning PathNotSupported") {
			events = append(events, e)
		}
	}
	return rules, events
}

// TestReconcileHTTPRouteRegexOnlyFailsClosed verifies that a rule matching only by regex paths,
// which an AuthorizationPolicy can't express, gets no access. It used to get a policy without
// paths: the route's CIDRs on every path of its hosts, /admin of other routes included.
func TestReconcileHTTPRouteRegexOnlyFailsClosed(t *testing.T) {
	for _, merge := range []string{"", "group"} {
		t.Run("merge="+merge, func(t *testing.T) {
			route := allowlistedRoute("app", "ns", parentRef("gw", ""))
			if merge != "" {
				route.Annotations["ipam.adevinta.com/merge"] = merge
			}
			route.Spec.Rules = []gatewayApiv1.HTTPRouteRule{{Matches: []gatewayApiv1.HTTPRouteMatch{
				pathMatch(gatewayApiv1.PathMatchRegularExpression, "/api/v[0-9]+/.*"),
			}}}

			rules, events := reconcileRegexRoute(t, route)

			// Only the deny-all rule: the Gateway keeps an ALLOW policy, so Istio denies the
			// route's requests instead of allowing every request.
			require.Len(t, rules, 1)
			assert.Equal(t, []string{resolvers.DenyAllCIDR}, rules[0].cidrs)
			if assert.Len(t, events, 1) {
				assert.Contains(t, events[0], "Istio AuthorizationPolicy can't express RegularExpression path matches, nor paths ending in \"*\" (it reads them as a wildcard): those paths of rules 0 are denied to every client")
			}
		})
	}
}

// TestReconcileHTTPRouteRegexMixed verifies that a rule with a regex and a prefix match keeps the
// prefix paths only (the regex paths are denied), and that a regex-only rule next to a normal one
// adds nothing, not even the deny-all policy.
func TestReconcileHTTPRouteRegexMixed(t *testing.T) {
	for _, merge := range []string{"", "group"} {
		t.Run("merge="+merge, func(t *testing.T) {
			route := allowlistedRoute("app", "ns", parentRef("gw", ""))
			if merge != "" {
				route.Annotations["ipam.adevinta.com/merge"] = merge
			}
			route.Spec.Rules = []gatewayApiv1.HTTPRouteRule{
				{Matches: []gatewayApiv1.HTTPRouteMatch{
					pathMatch(gatewayApiv1.PathMatchRegularExpression, "/v[0-9]+"),
					pathMatch(gatewayApiv1.PathMatchPathPrefix, "/api"),
				}},
				{Matches: []gatewayApiv1.HTTPRouteMatch{pathMatch(gatewayApiv1.PathMatchRegularExpression, "/.*")}},
			}

			rules, events := reconcileRegexRoute(t, route)

			require.Len(t, rules, 1)
			assert.Equal(t, []string{"0.0.0.0/0"}, rules[0].cidrs)
			assert.Equal(t, []string{"/api", "/api/*"}, rules[0].paths)
			if assert.Len(t, events, 1) {
				assert.Contains(t, events[0], "those paths of rules 0,1 are denied to every client")
			}
		})
	}
}

// TestReconcileHTTPRouteRegexWithPathlessMatch verifies that a rule with a regex match and a
// match without a path (PathPrefix "/" by default) is not regex-only: it selects every path, so
// its policy without paths is right, and there is nothing to warn about the regex.
func TestReconcileHTTPRouteRegexWithPathlessMatch(t *testing.T) {
	route := allowlistedRoute("app", "ns", parentRef("gw", ""))
	method := gatewayApiv1.HTTPMethodGet
	route.Spec.Rules = []gatewayApiv1.HTTPRouteRule{{Matches: []gatewayApiv1.HTTPRouteMatch{
		pathMatch(gatewayApiv1.PathMatchRegularExpression, "/v[0-9]+"),
		{Method: &method},
	}}}

	rules, events := reconcileRegexRoute(t, route)

	require.Len(t, rules, 1)
	assert.Equal(t, []string{"0.0.0.0/0"}, rules[0].cidrs)
	assert.Empty(t, rules[0].paths)
	// The regex is still dropped from a policy that allows everything anyway: worth saying.
	assert.Len(t, events, 1)
}

// TestReconcileHTTPRouteRegexDeletesHostWidePolicy verifies that a rule changed to regex-only
// loses its policy without paths, written before for the whole host, when the route's other
// rules keep policies of their own. The orphan check must agree with what is written.
func TestReconcileHTTPRouteRegexDeletesHostWidePolicy(t *testing.T) {
	route := allowlistedRoute("app", "ns", parentRef("gw", ""))
	route.Spec.Rules = []gatewayApiv1.HTTPRouteRule{
		{Matches: []gatewayApiv1.HTTPRouteMatch{pathMatch(gatewayApiv1.PathMatchPathPrefix, "/api")}},
		{}, // no matches: the whole host
	}
	k8sClient := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(
		route, localnet("ns", "0.0.0.0/0"), newTestGateway("gw", "ns", "istio"), newIstioGatewayClass("istio"),
	).Build()
	r := newHTTPRouteReconciler(t, k8sClient, extendedScheme)
	req := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(route)}
	_, err := r.Reconcile(context.Background(), req)
	require.NoError(t, err)
	require.Len(t, listAPs(t, k8sClient, "ns"), 2, "precondition: one policy per rule")

	require.NoError(t, k8sClient.Get(context.Background(), req.NamespacedName, route))
	route.Spec.Rules[1].Matches = []gatewayApiv1.HTTPRouteMatch{pathMatch(gatewayApiv1.PathMatchRegularExpression, "/.*")}
	require.NoError(t, k8sClient.Update(context.Background(), route))
	_, err = r.Reconcile(context.Background(), req)
	require.NoError(t, err)

	aps := listAPs(t, k8sClient, "ns")
	require.Len(t, aps, 1)
	assert.Equal(t, []string{"/api", "/api/*"}, aps[0].Spec.Rules[0].To[0].Operation.Paths)
	var hostWide istiosecurityv1.AuthorizationPolicy
	assert.Error(t, k8sClient.Get(context.Background(), client.ObjectKey{Namespace: "ns", Name: "gw-app"}, &hostWide))
}
