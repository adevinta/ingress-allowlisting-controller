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
)

// reconcileGranularity reconciles a route with two rules (/a and /b) and the given granularity
// annotation twice, and returns, after each reconcile, the paths of the policies written with their
// resource versions, and the InvalidGranularity Events of both.
func reconcileGranularity(t *testing.T, granularity, merge string) (first, second []string, events []string) {
	t.Helper()
	route := allowlistedRoute("app", "ns", parentRef("gw", ""))
	if granularity != "-" {
		route.Annotations["ipam.adevinta.com/granularity"] = granularity
	}
	if merge != "" {
		route.Annotations["ipam.adevinta.com/merge"] = merge
	}
	route.Spec.Rules = []gatewayApiv1.HTTPRouteRule{
		{Matches: []gatewayApiv1.HTTPRouteMatch{pathMatch(gatewayApiv1.PathMatchPathPrefix, "/a")}},
		{Matches: []gatewayApiv1.HTTPRouteMatch{pathMatch(gatewayApiv1.PathMatchPathPrefix, "/b")}},
	}
	k8sClient := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(
		route, localnet("ns", "10.0.0.0/16"), newTestGateway("gw", "ns", "istio"), newIstioGatewayClass("istio"),
	).Build()
	r := newHTTPRouteReconciler(t, k8sClient, extendedScheme)

	written := func() []string {
		var out []string
		for _, p := range listAPs(t, k8sClient, "ns") {
			for _, rule := range p.Spec.Rules {
				for _, to := range rule.To {
					out = append(out, p.Name+"@"+p.ResourceVersion+" "+strings.Join(to.Operation.Paths, ","))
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
		if strings.Contains(e, "Warning InvalidGranularity") {
			events = append(events, e)
		}
	}
	return first, second, events
}

// pathsOf drops the policy names and versions from what reconcileGranularity returns.
func pathsOf(written []string) []string {
	var out []string
	for _, w := range written {
		out = append(out, w[strings.Index(w, " ")+1:])
	}
	sort.Strings(out)
	return out
}

// perRule is what a route with rules /a and /b gets with granularity "rule": one policy rule per
// route rule, or, in merge mode, one with the paths of both, as they have the same CIDRs and hosts.
func perRule(merge string) []string {
	if merge != "" {
		return []string{"/a,/a/*,/b,/b/*"}
	}
	return []string{"/a,/a/*", "/b,/b/*"}
}

// TestReconcileHTTPRouteInvalidGranularity verifies that a granularity other than "rule" or "host"
// counts as "rule" everywhere. Reconcile used to write one policy without paths for it, the route's
// CIDRs on every path of its hosts, which the orphan cleanup then deleted as it expected one per
// rule: the policy flapped, and was too wide while it existed.
func TestReconcileHTTPRouteInvalidGranularity(t *testing.T) {
	for _, value := range []string{"Host", "hosts", "path"} {
		for _, merge := range []string{"", "group"} {
			t.Run(value+"/merge="+merge, func(t *testing.T) {
				first, second, events := reconcileGranularity(t, value, merge)

				assert.Equal(t, perRule(merge), pathsOf(first), "the paths of each rule, as with granularity rule")
				assert.Equal(t, first, second, "the second reconcile leaves the policies as they are")
				require.Len(t, events, 2, "one Event per reconcile")
				assert.Contains(t, events[0], `granularity "`+value+`" is not "rule" or "host": using "rule", one policy per rule`)
			})
		}
	}
}

// TestReconcileHTTPRouteValidGranularity verifies that "rule", "host" and no annotation are
// unchanged, and give no Event.
func TestReconcileHTTPRouteValidGranularity(t *testing.T) {
	for _, value := range []string{"-", "", "rule", "host"} {
		for _, merge := range []string{"", "group"} {
			t.Run(value+"/merge="+merge, func(t *testing.T) {
				first, second, events := reconcileGranularity(t, value, merge)

				want := perRule(merge)
				if value == "host" {
					want = []string{""}
				}
				assert.Equal(t, want, pathsOf(first))
				assert.Equal(t, first, second)
				assert.Empty(t, events)
			})
		}
	}
}
