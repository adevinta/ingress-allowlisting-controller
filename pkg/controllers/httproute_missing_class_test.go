package controllers

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/adevinta/ingress-allowlisting-controller/pkg/controllers/writers"
	"github.com/adevinta/ingress-allowlisting-controller/pkg/resolvers"
)

// TestHTTPRouteMissingGatewayClassKeepsPolicies verifies that a missing GatewayClass — deleted, or
// a restore or restart before the CRD is back — keeps the route's policies: the writer is unknown,
// so nothing is written, but the cleanup must not delete them either, which would open the route
// while the Gateway may still be served from its last config.
func TestHTTPRouteMissingGatewayClassKeepsPolicies(t *testing.T) {
	ctx := context.Background()
	route := allowlistedRoute("app", "ns", parentRef("gw", "ns"))
	gwClass := newIstioGatewayClass("istio")
	c := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(
		localnet("ns", "192.0.2.0/24"), route, gwClass, newTestGateway("gw", "ns", "istio"),
	).WithStatusSubresource(localnet("ns")).Build()
	r := newHTTPRouteReconciler(t, c, extendedScheme)
	req := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(route)}

	_, err := r.Reconcile(ctx, req)
	require.NoError(t, err)
	require.Len(t, listAPs(t, c, "ns"), 1, "precondition: the route's policy")

	// The class disappears; the route is touched.
	require.NoError(t, c.Delete(ctx, gwClass))
	recordedEvents(t, r.CidrResolver)
	_, err = r.Reconcile(ctx, req)
	require.NoError(t, err)

	policies := listAPs(t, c, "ns")
	if assert.Len(t, policies, 1, "the policy keeps its last state while the class is missing") {
		assert.Equal(t, []string{"192.0.2.0/24"}, policies[0].Spec.Rules[0].From[0].Source.RemoteIpBlocks)
	}
	events := recordedEvents(t, r.CidrResolver)
	if assert.Len(t, events, 1) {
		assert.Contains(t, events[0], "Warning AllowlistNotApplied")
		assert.Contains(t, events[0], "keep their last state")
	}
}

// TestHTTPRouteMissingGatewayClassKeepsMergedPolicies verifies the same for merge mode: the
// merged policy of the group is not deleted while the class is missing.
func TestHTTPRouteMissingGatewayClassKeepsMergedPolicies(t *testing.T) {
	ctx := context.Background()
	gwClass := newIstioGatewayClass("istio")
	route := mergeRoute("member", "ns", "shop")
	c := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(
		allowlist("ns"), route, gwClass, newTestGateway("my-gw", "gw-ns", "istio"),
	).Build()
	r := newHTTPRouteReconciler(t, c, extendedScheme)
	req := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(route)}

	_, err := r.Reconcile(ctx, req)
	require.NoError(t, err)
	require.True(t, mergedAPExists(t, c, "gw-ns", "my-gw", "shop"), "precondition: the merged policy")

	require.NoError(t, c.Delete(ctx, gwClass))
	recordedEvents(t, r.CidrResolver)
	_, err = r.Reconcile(ctx, req)
	require.NoError(t, err)

	assert.True(t, mergedAPExists(t, c, "gw-ns", "my-gw", "shop"), "the merged policy keeps its last state")
}

// TestHTTPRouteMissingGatewayClassKeepsTraefikMiddleware verifies the same for a writer that
// can't tell its policies per Gateway (Traefik): its Middleware is kept too, not deleted as the
// policy of a writer no parentRef uses.
func TestHTTPRouteMissingGatewayClassKeepsTraefikMiddleware(t *testing.T) {
	ctx := context.Background()
	route := allowlistedRoute("app", "ns", parentRef("traefik-gw", "ns"))
	route.Spec.Hostnames = []gatewayApiv1.Hostname{"example.com"}
	gwClass := &gatewayApiv1.GatewayClass{
		ObjectMeta: v1.ObjectMeta{Name: "traefik"},
		Spec:       gatewayApiv1.GatewayClassSpec{ControllerName: gatewayApiv1.GatewayController(writers.TraefikControllerName)},
	}
	c := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(
		localnet("ns", "192.0.2.0/24"), route, gwClass, newTestGateway("traefik-gw", "ns", "traefik"),
	).WithStatusSubresource(localnet("ns")).Build()
	resolver := resolvers.CidrResolver{Client: c, AnnotationPrefix: resolvers.DefaultPrefix}
	r := &HTTPRouteAllowlistingReconciler{
		Client: c, APIReader: c, CidrResolver: resolver, Scheme: extendedScheme,
		L7Writers: writers.L7WriterRegistry{
			writers.TraefikControllerName: writers.NewTraefikL7Writer(c, "ingress-allowlisting-controller", resolver),
		},
	}
	req := reconcile.Request{NamespacedName: client.ObjectKeyFromObject(route)}
	middleware := client.ObjectKey{Name: "app", Namespace: "ns"}

	_, err := r.Reconcile(ctx, req)
	require.NoError(t, err)
	require.NoError(t, c.Get(ctx, middleware, &writers.TraefikMiddleware{}), "precondition: the route's Middleware")

	require.NoError(t, c.Delete(ctx, gwClass))
	_, err = r.Reconcile(ctx, req)
	require.NoError(t, err)

	assert.NoError(t, c.Get(ctx, middleware, &writers.TraefikMiddleware{}), "the Middleware keeps its last state while the class is missing")
}
