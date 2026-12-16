package controllers

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
	"github.com/adevinta/ingress-allowlisting-controller/pkg/resolvers"
)

// overlapRoute is an HTTPRoute on gateway ns/gw for host shop.example.com, with one PathPrefix
// rule and the given CIDRs object.
func overlapRoute(name, prefix, cidrs string, annotations map[string]string) *gatewayApiv1.HTTPRoute {
	pathType := gatewayApiv1.PathMatchPathPrefix
	all := map[string]string{"ipam.adevinta.com/allowlist-group": cidrs}
	for k, v := range annotations {
		all[k] = v
	}
	return &gatewayApiv1.HTTPRoute{
		ObjectMeta: v1.ObjectMeta{Name: name, Namespace: "ns", Annotations: all},
		Spec: gatewayApiv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayApiv1.CommonRouteSpec{ParentRefs: []gatewayApiv1.ParentReference{parentRef("gw", "")}},
			Hostnames:       []gatewayApiv1.Hostname{"shop.example.com"},
			Rules: []gatewayApiv1.HTTPRouteRule{{
				Matches: []gatewayApiv1.HTTPRouteMatch{{Path: &gatewayApiv1.HTTPPathMatch{Type: &pathType, Value: &prefix}}},
			}},
		},
	}
}

// reconcileOverlap creates the objects, reconciles the routes in order, and returns the Events
// each reconcile recorded.
func reconcileOverlap(t *testing.T, routes []*gatewayApiv1.HTTPRoute) map[string][]string {
	t.Helper()
	objs := []client.Object{
		&ipamv1alpha1.CIDRs{ObjectMeta: v1.ObjectMeta{Name: "everyone", Namespace: "ns"}, Status: ipamv1alpha1.CIDRsStatus{CIDRs: []string{"0.0.0.0/0"}}},
		&ipamv1alpha1.CIDRs{ObjectMeta: v1.ObjectMeta{Name: "office", Namespace: "ns"}, Status: ipamv1alpha1.CIDRsStatus{CIDRs: []string{"192.0.2.0/24"}}},
		newIstioGatewayClass("istio"),
		newTestGateway("gw", "ns", "istio"),
	}
	for _, route := range routes {
		objs = append(objs, route)
	}
	k8sClient := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(objs...).Build()
	reconciler := newHTTPRouteReconciler(t, k8sClient, extendedScheme)
	recorded := map[string][]string{}
	for _, route := range routes {
		_, err := reconciler.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKeyFromObject(route)})
		require.NoError(t, err)
		recorded[route.Name] = recordedEvents(t, reconciler.CidrResolver)
	}
	return recorded
}

// TestReconcileHTTPRouteWarnsOverlappingPaths verifies the warning for the "public site +
// restricted /admin" layout: Istio ORs the two ALLOW policies, so everyone reaches /admin. The
// route reconciled second is warned, as the first one's policy is in the cache by then; the first
// is warned at its next reconcile (TestReconcileHTTPRouteWarnsTheBroadRouteToo).
func TestReconcileHTTPRouteWarnsOverlappingPaths(t *testing.T) {
	recorded := reconcileOverlap(t, []*gatewayApiv1.HTTPRoute{
		overlapRoute("site", "/", "everyone", nil),
		overlapRoute("admin", "/admin", "office", nil),
	})

	if assert.Len(t, recorded["admin"], 1) {
		assert.Contains(t, recorded["admin"][0], "Warning OverlappingAllowPolicies")
		assert.Contains(t, recorded["admin"][0], "paths /admin,/admin/* on shop.example.com (gateway ns/gw) of this route are also open to CIDRs outside its allowlist, by AuthorizationPolicy ns/gw-site-")
	}
	// The site route was reconciled before the admin one existed: nothing to warn yet.
	assert.Empty(t, recorded["site"])
}

func TestReconcileHTTPRouteWarnsTheBroadRouteToo(t *testing.T) {
	recorded := reconcileOverlap(t, []*gatewayApiv1.HTTPRoute{
		overlapRoute("admin", "/admin", "office", nil),
		overlapRoute("site", "/", "everyone", nil),
	})

	if assert.Len(t, recorded["site"], 1) {
		assert.Contains(t, recorded["site"][0], "this route's policy also opens paths /admin,/admin/* on shop.example.com (gateway ns/gw) of AuthorizationPolicy ns/gw-admin-")
	}
}

func TestReconcileHTTPRouteWarnsGranularityHost(t *testing.T) {
	recorded := reconcileOverlap(t, []*gatewayApiv1.HTTPRoute{
		overlapRoute("site", "/", "everyone", map[string]string{"ipam.adevinta.com/granularity": "host"}),
		overlapRoute("admin", "/admin", "office", nil),
	})

	assert.Len(t, recorded["admin"], 1)
}

func TestReconcileHTTPRouteWarnsInsideMergedPolicy(t *testing.T) {
	merge := map[string]string{"ipam.adevinta.com/merge": "shop"}
	recorded := reconcileOverlap(t, []*gatewayApiv1.HTTPRoute{
		overlapRoute("site", "/", "everyone", merge),
		overlapRoute("admin", "/admin", "office", merge),
	})

	if assert.Len(t, recorded["admin"], 1) {
		assert.Contains(t, recorded["admin"][0], "of merged AuthorizationPolicy ns/merge.gw.shop.")
	}
}

// TestReconcileHTTPRouteNoOverlapWarning verifies the layouts that aren't warned: the narrow
// allowlist holds all of the broad one's CIDRs, or the routes are on different hosts, or the
// paths don't nest.
func TestReconcileHTTPRouteNoOverlapWarning(t *testing.T) {
	other := overlapRoute("admin", "/admin", "office", nil)
	other.Spec.Hostnames = []gatewayApiv1.Hostname{"admin.example.com"}

	for name, routes := range map[string][]*gatewayApiv1.HTTPRoute{
		"same CIDRs":    {overlapRoute("site", "/", "office", nil), overlapRoute("admin", "/admin", "office", nil)},
		"other host":    {overlapRoute("site", "/", "everyone", nil), other},
		"no nesting":    {overlapRoute("site", "/shop", "everyone", nil), overlapRoute("admin", "/admin", "office", nil)},
		"one route":     {overlapRoute("admin", "/admin", "office", nil)},
		"broad is last": {overlapRoute("site", "/admin", "everyone", nil), overlapRoute("admin", "/", "office", nil)},
	} {
		t.Run(name, func(t *testing.T) {
			for route, events := range reconcileOverlap(t, routes) {
				for _, e := range events {
					assert.False(t, strings.Contains(e, "OverlappingAllowPolicies"), "%s: %s", route, e)
				}
			}
		})
	}
}

// TestReconcileHTTPRouteOverlapCheckIsCheap verifies the scanner's case: a route with 16 rules for
// PathPrefix / (told apart by headers) and many CIDRs. Comparing every pair of its rules CIDR by
// CIDR took minutes per reconcile, with the single HTTPRoute worker held. The same rules are
// compared once, and the same CIDRs open nothing more. The scanner used 10,000 CIDRs; 16 rules ×
// 3,125 is the most a route may now have (resolvers.MaxAllowlistCIDRs, see limitCIDRsPerRule).
func TestReconcileHTTPRouteOverlapCheckIsCheap(t *testing.T) {
	cidrs := make([]string, resolvers.MaxAllowlistCIDRs/16)
	for i := range cidrs {
		cidrs[i] = fmt.Sprintf("10.%d.%d.%d/32", i>>16&0xff, i>>8&0xff, i&0xff)
	}
	route := overlapRoute("many", "/", "many", nil)
	for i := 1; i < 16; i++ {
		rule := *route.Spec.Rules[0].DeepCopy()
		rule.Matches[0].Headers = []gatewayApiv1.HTTPHeaderMatch{{Name: "x-variant", Value: fmt.Sprint(i)}}
		route.Spec.Rules = append(route.Spec.Rules, rule)
	}
	k8sClient := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(
		&ipamv1alpha1.CIDRs{ObjectMeta: v1.ObjectMeta{Name: "many", Namespace: "ns"}, Status: ipamv1alpha1.CIDRsStatus{CIDRs: cidrs}},
		newIstioGatewayClass("istio"),
		newTestGateway("gw", "ns", "istio"),
		route,
	).Build()
	reconciler := newHTTPRouteReconciler(t, k8sClient, extendedScheme)

	start := time.Now()
	for range 2 { // the second reconcile also compares the policies of the first
		_, err := reconciler.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKeyFromObject(route)})
		require.NoError(t, err)
	}
	assert.Less(t, time.Since(start), 30*time.Second)
	assert.Empty(t, recordedEvents(t, reconciler.CidrResolver))
}

// TestReconcileHTTPRouteOverlapBudget verifies that a check past its budget stops without a
// warning and without failing the reconcile: it only warns, and must never hold the worker.
func TestReconcileHTTPRouteOverlapBudget(t *testing.T) {
	saved := overlapLookups
	overlapLookups = 0
	t.Cleanup(func() { overlapLookups = saved })

	recorded := reconcileOverlap(t, []*gatewayApiv1.HTTPRoute{
		overlapRoute("site", "/", "everyone", nil),
		overlapRoute("admin", "/admin", "office", nil),
	})
	assert.Empty(t, recorded["admin"])
}

// TestReconcileHTTPRouteOverlapParseBudget verifies that a check that would parse more CIDRs than
// overlapParsedCIDRs stops without a warning and without failing the reconcile.
func TestReconcileHTTPRouteOverlapParseBudget(t *testing.T) {
	saved := overlapParsedCIDRs
	overlapParsedCIDRs = 0
	t.Cleanup(func() { overlapParsedCIDRs = saved })

	recorded := reconcileOverlap(t, []*gatewayApiv1.HTTPRoute{
		overlapRoute("site", "/", "everyone", nil),
		overlapRoute("admin", "/admin", "office", nil),
	})
	assert.Empty(t, recorded["admin"])
}
