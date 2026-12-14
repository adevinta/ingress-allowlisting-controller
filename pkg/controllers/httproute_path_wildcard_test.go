package controllers

import (
	"context"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/adevinta/ingress-allowlisting-controller/pkg/resolvers"
)

// reconcilePathsTwice reconciles a route with the given rules (on Istio gateway ns/gw, CIDRs
// 10.0.0.0/16) twice. It returns the written policy rules as "cidrs paths" after each
// reconcile, sorted, and the PathNotSupported Events of both.
func reconcilePathsTwice(t *testing.T, merge string, rules ...gatewayApiv1.HTTPRouteRule) (first, second, events []string) {
	t.Helper()
	route := allowlistedRoute("app", "ns", parentRef("gw", ""))
	if merge != "" {
		route.Annotations["ipam.adevinta.com/merge"] = merge
	}
	route.Spec.Rules = rules
	k8sClient := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(
		route, localnet("ns", "10.0.0.0/16"), newTestGateway("gw", "ns", "istio"), newIstioGatewayClass("istio"),
	).Build()
	r := newHTTPRouteReconciler(t, k8sClient, extendedScheme)

	written := func() []string {
		var out []string
		for _, p := range listAPs(t, k8sClient, "ns") {
			for _, rule := range p.Spec.Rules {
				for _, to := range rule.To {
					out = append(out, strings.Join(rule.From[0].Source.RemoteIpBlocks, ",")+" "+strings.Join(to.Operation.Paths, " "))
				}
			}
		}
		sort.Strings(out)
		return out
	}
	for i := 0; i < 2; i++ {
		_, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKeyFromObject(route)})
		require.NoError(t, err)
		if i == 0 {
			first = written()
		} else {
			second = written()
		}
	}
	for _, e := range recordedEvents(t, r.CidrResolver) {
		if strings.Contains(e, "Warning PathNotSupported") {
			events = append(events, e)
		}
	}
	return first, second, events
}

func matchRule(matches ...gatewayApiv1.HTTPRouteMatch) gatewayApiv1.HTTPRouteRule {
	return gatewayApiv1.HTTPRouteRule{Matches: matches}
}

// TestReconcileHTTPRouteTrailingWildcardFailsClosed verifies that an Exact or PathPrefix value ending
// in "*" gets no access. Istio reads a trailing "*" as a prefix, so Exact /a* used to allow the route's
// CIDRs on /admin, /api and every other path starting with /a, which Gateway API sends elsewhere.
func TestReconcileHTTPRouteTrailingWildcardFailsClosed(t *testing.T) {
	for _, typ := range []gatewayApiv1.PathMatchType{gatewayApiv1.PathMatchExact, gatewayApiv1.PathMatchPathPrefix} {
		for _, merge := range []string{"", "group"} {
			t.Run(string(typ)+"/merge="+merge, func(t *testing.T) {
				first, second, events := reconcilePathsTwice(t, merge, matchRule(pathMatch(typ, "/a*")))

				assert.Equal(t, []string{resolvers.DenyAllCIDR + " "}, first, "only the deny-all policy, so the Gateway keeps an ALLOW policy")
				assert.Equal(t, first, second, "the orphan cleanup agrees: nothing changes on the second reconcile")
				require.Len(t, events, 2, "one Event per reconcile")
				assert.Contains(t, events[0], `nor paths ending in "*" (it reads them as a wildcard): those paths of rules 0 are denied to every client`)
			})
		}
	}
}

// TestReconcileHTTPRouteTrailingWildcardMixed verifies that the other paths of a rule, and the other
// rules, keep their access.
func TestReconcileHTTPRouteTrailingWildcardMixed(t *testing.T) {
	for _, merge := range []string{"", "group"} {
		t.Run("merge="+merge, func(t *testing.T) {
			first, second, events := reconcilePathsTwice(t, merge,
				matchRule(pathMatch(gatewayApiv1.PathMatchExact, "/a*"), pathMatch(gatewayApiv1.PathMatchPathPrefix, "/b")),
				matchRule(pathMatch(gatewayApiv1.PathMatchExact, "/c*")),
			)

			assert.Equal(t, []string{"10.0.0.0/16 /b /b/*"}, first)
			assert.Equal(t, first, second)
			require.Len(t, events, 2)
			assert.Contains(t, events[0], "those paths of rules 0,1 are denied to every client")
		})
	}
}

// TestReconcileHTTPRouteLiteralPathCharacters verifies the paths that are written as they are: a "*"
// in the middle, which Istio reads literally, and a ",", which merge mode used to split into several
// paths (/x,* became a wildcard for every path).
func TestReconcileHTTPRouteLiteralPathCharacters(t *testing.T) {
	for _, merge := range []string{"", "group"} {
		t.Run("merge="+merge, func(t *testing.T) {
			first, second, events := reconcilePathsTwice(t, merge,
				matchRule(pathMatch(gatewayApiv1.PathMatchExact, "/a*b")),
				matchRule(pathMatch(gatewayApiv1.PathMatchPathPrefix, "/app2,/app1")),
				matchRule(pathMatch(gatewayApiv1.PathMatchExact, "/x,/y")),
			)

			want := []string{
				"10.0.0.0/16 /a*b",
				"10.0.0.0/16 /app2,/app1 /app2,/app1/*",
				"10.0.0.0/16 /x,/y",
			}
			if merge != "" { // one entry for all three rules, as they have the same CIDRs and hosts
				want = []string{"10.0.0.0/16 /a*b /app2,/app1 /app2,/app1/* /x,/y"}
			}
			assert.Equal(t, want, first)
			assert.Equal(t, first, second)
			assert.Empty(t, events)
		})
	}
}
