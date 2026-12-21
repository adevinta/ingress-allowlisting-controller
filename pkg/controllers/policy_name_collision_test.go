package controllers

import (
	"context"
	"hash/fnv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	istiosecurityv1 "istio.io/client-go/pkg/apis/security/v1"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	ipamv1alpha1 "github.com/adevinta/ingress-allowlisting-controller/pkg/apis/ipam.adevinta.com/v1alpha1"
)

// collidingPaths is a pair of valid Exact paths with the same FNV-32 hash, found with 41,496
// random tries over a-z0-9: a 32-bit hash collides after about 2^16 inputs, so a tenant can make
// one on purpose. policyNameSuffix hashes the paths of a rule into the policy's name, so two rules
// with these got the same policy and overwrote each other on every write.
var collidingPaths = [2]string{"/api/25amya3x", "/api/kkfcw2rl"}

func assertPathHashesCollide(t *testing.T) {
	t.Helper()
	h := func(s string) uint32 {
		f := fnv.New32a()
		_, _ = f.Write([]byte(s))
		return f.Sum32()
	}
	require.Equal(t, h(collidingPaths[0]), h(collidingPaths[1]), "precondition: the paths must collide")
}

// collisionRoute returns a route on Gateway gw/ns with one Exact rule per given path.
func collisionRoute(name string, paths ...string) *gatewayApiv1.HTTPRoute {
	exact := gatewayApiv1.PathMatchExact
	route := &gatewayApiv1.HTTPRoute{
		ObjectMeta: v1.ObjectMeta{
			Name: name, Namespace: "ns",
			Annotations: map[string]string{"ipam.adevinta.com/allowlist-group": "everyone"},
		},
		Spec: gatewayApiv1.HTTPRouteSpec{
			CommonRouteSpec: gatewayApiv1.CommonRouteSpec{ParentRefs: []gatewayApiv1.ParentReference{parentRef("gw", "")}},
			Hostnames:       []gatewayApiv1.Hostname{"shop.example.com"},
		},
	}
	for _, p := range paths {
		path := p
		route.Spec.Rules = append(route.Spec.Rules, gatewayApiv1.HTTPRouteRule{
			Matches: []gatewayApiv1.HTTPRouteMatch{{Path: &gatewayApiv1.HTTPPathMatch{Type: &exact, Value: &path}}},
		})
	}
	return route
}

// reconcileTwice reconciles the route and returns the route's policies and whether the second
// reconcile wrote anything: a write bumps the ResourceVersion, and a route whose two policies
// share a name used to rewrite them on every reconcile, forever.
func reconcileTwice(t *testing.T, route *gatewayApiv1.HTTPRoute) ([]*istiosecurityv1.AuthorizationPolicy, bool) {
	t.Helper()
	c := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(
		&ipamv1alpha1.CIDRs{ObjectMeta: v1.ObjectMeta{Name: "everyone", Namespace: "ns"}, Status: ipamv1alpha1.CIDRsStatus{CIDRs: []string{"0.0.0.0/0"}}},
		newIstioGatewayClass("istio"), newTestGateway("gw", "ns", "istio"), route,
	).Build()
	r := newHTTPRouteReconciler(t, c, extendedScheme)
	req := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(route)}
	for range 2 {
		_, err := r.Reconcile(context.Background(), req)
		require.NoError(t, err)
	}
	var policies istiosecurityv1.AuthorizationPolicyList
	require.NoError(t, c.List(context.Background(), &policies, client.InNamespace("ns")))
	wroteAgain := false
	for _, p := range policies.Items {
		if p.ResourceVersion != "1" {
			wroteAgain = true
		}
	}
	return policies.Items, wroteAgain
}

// TestCollidingRulePathsWriteOnePolicy verifies that two rules whose paths collide into the same
// policy name get one policy holding both paths. Before, the second rule's write replaced the
// first: the policy flapped between the two path sets, and each write started the next reconcile,
// which wrote the other one back, forever.
func TestCollidingRulePathsWriteOnePolicy(t *testing.T) {
	assertPathHashesCollide(t)

	policies, wroteAgain := reconcileTwice(t, collisionRoute("my-route", collidingPaths[0], collidingPaths[1]))

	if assert.Len(t, policies, 1) {
		paths := policies[0].Spec.Rules[0].To[0].Operation.Paths
		assert.ElementsMatch(t, []string{collidingPaths[0], collidingPaths[1]}, paths, "both rules' paths")
		assert.Equal(t, []string{"0.0.0.0/0"}, policies[0].Spec.Rules[0].From[0].Source.RemoteIpBlocks)
	}
	assert.False(t, wroteAgain, "the second reconcile must not write: it would loop forever")
}

// TestTwoParentRefsToSameGatewayWriteOnePolicy verifies the same sharing for parentRefs: two refs
// to one Gateway with different listeners give the same policy names (they hold no hosts), and the
// two writes used to overwrite each other's hosts on every reconcile, forever.
func TestTwoParentRefsToSameGatewayWriteOnePolicy(t *testing.T) {
	http := gatewayApiv1.SectionName("http")
	admin := gatewayApiv1.SectionName("admin")
	route := collisionRoute("my-route") // no rules: one policy without paths
	route.Spec.Hostnames = []gatewayApiv1.Hostname{"shop.example.com", "admin.example.com"}
	route.Spec.ParentRefs = []gatewayApiv1.ParentReference{
		{Name: "gw", SectionName: &http},
		{Name: "gw", SectionName: &admin},
	}
	shop := gatewayApiv1.Hostname("shop.example.com")
	adminHost := gatewayApiv1.Hostname("admin.example.com")
	c := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(
		&ipamv1alpha1.CIDRs{ObjectMeta: v1.ObjectMeta{Name: "everyone", Namespace: "ns"}, Status: ipamv1alpha1.CIDRsStatus{CIDRs: []string{"0.0.0.0/0"}}},
		newIstioGatewayClass("istio"),
		newTestGatewayWithListeners("gw", "ns", "istio",
			httpListener("http", gatewayApiv1.NamespacesFromAll, nil),
			httpListener("admin", gatewayApiv1.NamespacesFromAll, nil),
		),
		route,
	).Build()
	// The listeners serve one hostname each, so each parentRef produces different hosts for the
	// same policy name.
	gw := &gatewayApiv1.Gateway{}
	require.NoError(t, c.Get(context.Background(), client.ObjectKey{Name: "gw", Namespace: "ns"}, gw))
	gw.Spec.Listeners[0].Hostname = &shop
	gw.Spec.Listeners[1].Hostname = &adminHost
	require.NoError(t, c.Update(context.Background(), gw))

	r := newHTTPRouteReconciler(t, c, extendedScheme)
	req := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(route)}
	for range 2 {
		_, err := r.Reconcile(context.Background(), req)
		require.NoError(t, err)
	}

	var policies istiosecurityv1.AuthorizationPolicyList
	require.NoError(t, c.List(context.Background(), &policies, client.InNamespace("ns")))
	if assert.Len(t, policies.Items, 1) {
		hosts := policies.Items[0].Spec.Rules[0].To[0].Operation.Hosts
		assert.ElementsMatch(t, []string{"shop.example.com", "admin.example.com"}, hosts, "both listeners' hostnames")
	}
	for _, p := range policies.Items {
		assert.Equal(t, "1", p.ResourceVersion, "the second reconcile must not write: it would loop forever")
	}
}
