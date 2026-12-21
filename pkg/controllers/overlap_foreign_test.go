package controllers

import (
	"context"
	"slices"
	"strings"
	"testing"

	log "github.com/adevinta/go-log-toolkit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
)

// overlapReconcile builds ns/gw with two routes — one of namespace ns, one of other — reconciles
// them in order, and returns the Events and the captured logs.
func overlapReconcile(t *testing.T, local, foreign *gatewayApiv1.HTTPRoute) (map[string][]string, string) {
	t.Helper()
	c := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(
		&ipamv1alpha1.CIDRs{ObjectMeta: v1.ObjectMeta{Name: "everyone", Namespace: "ns"}, Status: ipamv1alpha1.CIDRsStatus{CIDRs: []string{"0.0.0.0/0"}}},
		&ipamv1alpha1.CIDRs{ObjectMeta: v1.ObjectMeta{Name: "office", Namespace: "ns"}, Status: ipamv1alpha1.CIDRsStatus{CIDRs: []string{"192.0.2.0/24"}}},
		&ipamv1alpha1.CIDRs{ObjectMeta: v1.ObjectMeta{Name: "feed", Namespace: "other"}, Status: ipamv1alpha1.CIDRsStatus{CIDRs: []string{"203.0.113.0/24"}}},
		&ipamv1alpha1.CIDRs{ObjectMeta: v1.ObjectMeta{Name: "office", Namespace: "other"}, Status: ipamv1alpha1.CIDRsStatus{CIDRs: []string{"192.0.2.0/24"}}},
		newIstioGatewayClass("istio"), newTestGateway("gw", "ns", "istio"),
		local, foreign,
	).Build()
	r := newHTTPRouteReconciler(t, c, extendedScheme)
	logs := captureLogs(t)
	origLevel := log.DefaultLogger.GetLevel()
	debug := log.DefaultLogger.GetLevel()
	require.NoError(t, debug.UnmarshalText([]byte("debug")))
	log.DefaultLogger.SetLevel(debug)
	t.Cleanup(func() { log.DefaultLogger.SetLevel(origLevel) })
	recorded := map[string][]string{}
	// Each route twice: a route is warned at its first reconcile after the other one's policy
	// exists, so the second round warns both.
	for _, route := range []*gatewayApiv1.HTTPRoute{local, foreign, local, foreign} {
		_, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKeyFromObject(route)})
		require.NoError(t, err)
		recorded[route.Name] = append(recorded[route.Name], recordedEvents(t, r.CidrResolver)...)
	}
	return recorded, logs.String()
}

// foreignOverlapRoute is a route of namespace other on the Gateway ns/gw, matching everything.
func foreignOverlapRoute(name, prefix, cidrs string) *gatewayApiv1.HTTPRoute {
	gwNS := gatewayApiv1.Namespace("ns")
	pathType := gatewayApiv1.PathMatchPathPrefix
	return &gatewayApiv1.HTTPRoute{
		ObjectMeta: v1.ObjectMeta{Name: name, Namespace: "other", Annotations: map[string]string{
			"ipam.adevinta.com/allowlist-group": cidrs,
		}},
		Spec: gatewayApiv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayApiv1.CommonRouteSpec{ParentRefs: []gatewayApiv1.ParentReference{{Name: "gw", Namespace: &gwNS}}},
			Hostnames:       []gatewayApiv1.Hostname{"shop.example.com"},
			Rules: []gatewayApiv1.HTTPRouteRule{{
				Matches: []gatewayApiv1.HTTPRouteMatch{{Path: &gatewayApiv1.HTTPPathMatch{Type: &pathType, Value: &prefix}}},
			}},
		},
	}
}

// TestOverlapEventHidesForeignPolicyDetails verifies that the overlap Event of a route says
// nothing of another namespace's policy: not its name, hosts or paths. The Event is readable by
// the route's owner, the other namespace's policy is not theirs to see. The controller log keeps
// the full detail.
func TestOverlapEventHidesForeignPolicyDetails(t *testing.T) {
	local := overlapRoute("admin", "/admin", "office", nil)
	foreign := foreignOverlapRoute("site", "/", "feed")
	events, logs := overlapReconcile(t, local, foreign)

	if assert.NotEmpty(t, events["admin"]) {
		note := events["admin"][0]
		assert.Contains(t, note, "Warning OverlappingAllowPolicies")
		assert.Contains(t, note, "another namespace's AuthorizationPolicy")
		assert.Contains(t, note, "paths /admin,/admin/* on shop.example.com", "the route's own side")
		assert.NotContains(t, note, "other/", "the foreign policy's name")
		assert.NotContains(t, note, crossName("other", "gw", "site"), "the foreign policy's name")
		assert.NotContains(t, note, "203.0.113", "the foreign policy's CIDRs")
	}
	if assert.NotEmpty(t, events["site"]) {
		note := events["site"][0]
		assert.Contains(t, note, "another namespace's AuthorizationPolicy")
		assert.NotContains(t, note, "gw-site-", "the local policy's name")
		assert.NotContains(t, note, "/admin", "the local policy's paths")
	}
	// The full detail is on admin's debug line itself, not only in the line saying the foreign
	// policy was written: the foreign policy's name and paths next to the route's own paths.
	var detail []string
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, "HTTPRoute ns/admin, full detail") {
			detail = append(detail, line)
		}
	}
	if assert.NotEmpty(t, detail) {
		assert.Contains(t, detail[0], "AuthorizationPolicy ns/other.gw.site.", "the foreign policy's name")
		assert.Contains(t, detail[0], "(paths /* on shop.example.com)", "the foreign policy's paths")
		assert.Contains(t, detail[0], "this route's policy (paths /admin,/admin/* on shop.example.com)")
		assert.NotContains(t, detail[0], "203.0.113", "no CIDRs")
	}
}

// TestOverlapForeignWarningIgnoresCIDRs verifies that the warning for a pair with another
// namespace's policy appears from the hosts and paths alone: before, it needed one CIDR of the
// broad policy that the narrow one doesn't contain, so a route's owner could probe the other
// namespace's allowlist by changing their own CIDRs and watching the Event. Here both allowlists
// are the same /24, which the CIDR comparison alone would call harmless.
func TestOverlapForeignWarningIgnoresCIDRs(t *testing.T) {
	local := overlapRoute("admin", "/admin", "office", nil)
	foreign := foreignOverlapRoute("site", "/", "office")
	events, _ := overlapReconcile(t, local, foreign)

	assert.NotEmpty(t, events["admin"], "the overlap is warned whatever the CIDRs are")
}

// TestOverlapSameNamespaceKeepsDetails verifies that a pair of policies of one namespace still
// names the other policy: its owner may see it.
func TestOverlapSameNamespaceKeepsDetails(t *testing.T) {
	// site first, so that admin's reconcile sees its policy.
	events, _ := overlapReconcile(t,
		overlapRoute("site", "/", "everyone", nil),
		overlapRoute("admin", "/admin", "office", nil),
	)
	if assert.NotEmpty(t, events["admin"]) {
		assert.Contains(t, events["admin"][0], "by AuthorizationPolicy ns/gw-site-")
		assert.NotContains(t, events["admin"][0], "another namespace's")
	}
}

// TestOverlapForeignDenyAllOpensNothing verifies that the route's own deny-all policy is not warned
// about opening another namespace's paths: it lets no client in, as the CIDR comparison of
// same-namespace pairs finds. The other way round, the other namespace's CIDRs reaching the
// deny-all route's paths, is still warned.
func TestOverlapForeignDenyAllOpensNothing(t *testing.T) {
	t.Run("own deny-all policy is the broad one", func(t *testing.T) {
		events, _ := overlapReconcile(t, overlapRoute("site", "/", "missing", nil), foreignOverlapRoute("admin", "/admin", "feed"))
		for _, e := range events["site"] {
			assert.NotContains(t, e, "OverlappingAllowPolicies", "a deny-all policy opens nothing")
		}
	})
	t.Run("own deny-all policy is the narrow one", func(t *testing.T) {
		events, _ := overlapReconcile(t, overlapRoute("admin", "/admin", "missing", nil), foreignOverlapRoute("site", "/", "feed"))
		assert.True(t, slices.ContainsFunc(events["admin"], func(e string) bool {
			return strings.Contains(e, "OverlappingAllowPolicies") && strings.Contains(e, "that policy's CIDRs reach them too")
		}), events["admin"])
	})
}
