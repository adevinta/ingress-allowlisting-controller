package controllers

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	istiosecurityv1 "istio.io/client-go/pkg/apis/security/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/adevinta/ingress-allowlisting-controller/pkg/controllers/writers"
)

// TestHTTPRouteWithIstioWriterOff verifies --istio-writer-enabled=false on a route with an Istio
// and a Traefik parent: the Traefik Gateway gets its Middleware, the Istio one no
// AuthorizationPolicy and an AllowlistNotApplied Event, and the reconcile doesn't fail.
func TestHTTPRouteWithIstioWriterOff(t *testing.T) {
	ctx := context.Background()
	route := allowlistedRoute("app", "ns", parentRef("istio-gw", "ns"), parentRef("traefik-gw", "ns"))
	route.Spec.Hostnames = []gatewayApiv1.Hostname{"example.com"}
	c := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(
		localnet("ns", "192.0.2.0/24"), route,
		&gatewayApiv1.GatewayClass{
			ObjectMeta: v1.ObjectMeta{Name: "istio"},
			Spec:       gatewayApiv1.GatewayClassSpec{ControllerName: gatewayApiv1.GatewayController(writers.IstioControllerName)},
		},
		&gatewayApiv1.GatewayClass{
			ObjectMeta: v1.ObjectMeta{Name: "traefik"},
			Spec:       gatewayApiv1.GatewayClassSpec{ControllerName: gatewayApiv1.GatewayController(writers.TraefikControllerName)},
		},
		newTestGateway("istio-gw", "ns", "istio"), newTestGateway("traefik-gw", "ns", "traefik"),
	).WithStatusSubresource(localnet("ns")).Build()
	resolver := newTestCidrResolver(c)
	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(schema.GroupVersionKind{Group: "security.istio.io", Version: "v1", Kind: "AuthorizationPolicy"}, meta.RESTScopeNamespace)
	mapper.Add(schema.GroupVersionKind{Group: "traefik.io", Version: "v1alpha1", Kind: "Middleware"}, meta.RESTScopeNamespace)
	l4, l7 := BuildWriterRegistries(c, mapper, "ingress-allowlisting-controller", resolver, false, true)
	require.Contains(t, l4, writers.IstioControllerName, "precondition: the Istio CRDs are known")
	r := &HTTPRouteAllowlistingReconciler{Client: c, APIReader: c, CidrResolver: resolver, Scheme: extendedScheme, L7Writers: l7}

	_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(route)})
	require.NoError(t, err)

	assert.NoError(t, c.Get(ctx, client.ObjectKey{Name: "app", Namespace: "ns"}, &writers.TraefikMiddleware{}), "the Traefik Gateway gets its Middleware")
	aps := &istiosecurityv1.AuthorizationPolicyList{}
	require.NoError(t, c.List(ctx, aps))
	assert.Empty(t, aps.Items, "the Istio Gateway gets no AuthorizationPolicy")

	var notApplied []string
	for _, e := range recordedEvents(t, resolver) {
		if strings.Contains(e, "AllowlistNotApplied") {
			notApplied = append(notApplied, e)
		}
	}
	require.Len(t, notApplied, 1, "one Event, for the Istio Gateway only")
	assert.Contains(t, notApplied[0], "controller "+writers.IstioControllerName+" of gateway ns/istio-gw is not supported")
}
