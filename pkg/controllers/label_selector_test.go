package controllers

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"

	istiosecurityv1 "istio.io/client-go/pkg/apis/security/v1"

	"github.com/adevinta/ingress-allowlisting-controller/pkg/controllers/writers"
)

const watchLabel = "allowlisting"

var watchSelector = labels.SelectorFromSet(labels.Set{watchLabel: "enabled"})

// selectedCache is the cache of a controller started with --httproute-label-selector: it holds
// only the HTTPRoutes of the selector. The API reader is the fake client itself, which has them all.
type selectedCache struct {
	client.Client
}

func (c selectedCache) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if err := c.Client.Get(ctx, key, obj, opts...); err != nil {
		return err
	}
	if _, ok := obj.(*gatewayApiv1.HTTPRoute); ok && !watchSelector.Matches(labels.Set(obj.GetLabels())) {
		return apierrors.NewNotFound(schema.GroupResource{Group: "gateway.networking.k8s.io", Resource: "httproutes"}, key.Name)
	}
	return nil
}

func (c selectedCache) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if _, ok := list.(*gatewayApiv1.HTTPRouteList); ok {
		opts = append(opts, client.MatchingLabelsSelector{Selector: watchSelector})
	}
	return c.Client.List(ctx, list, opts...)
}

// selectedReconciler returns a reconciler whose cache holds only the selected routes, as with
// --httproute-label-selector. withSelector false is the reconciler from before the fix, whose API
// reads ignored the selector.
func selectedReconciler(t *testing.T, c client.Client, withSelector bool) *HTTPRouteAllowlistingReconciler {
	t.Helper()
	r := newHTTPRouteReconciler(t, selectedCache{c}, extendedScheme)
	r.APIReader = c
	if withSelector {
		r.RouteSelector = watchSelector
	}
	return r
}

func selected(route *gatewayApiv1.HTTPRoute) *gatewayApiv1.HTTPRoute {
	route.Labels = map[string]string{watchLabel: "enabled"}
	return route
}

func unselect(t *testing.T, c client.Client, ns, name string) {
	t.Helper()
	route := &gatewayApiv1.HTTPRoute{}
	require.NoError(t, c.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: name}, route))
	delete(route.Labels, watchLabel)
	require.NoError(t, c.Update(context.Background(), route))
}

func apExists(t *testing.T, c client.Client, ns, name string) bool {
	t.Helper()
	err := c.Get(context.Background(), client.ObjectKey{Namespace: ns, Name: name}, &istiosecurityv1.AuthorizationPolicy{})
	if apierrors.IsNotFound(err) {
		return false
	}
	require.NoError(t, err)
	return true
}

// TestMergedPolicyOfUnselectedLastRouteIsDeleted verifies that the merged policy is deleted when the
// last route of its group loses the watch label. The cache drops the route and its reconcile forgets
// it, but the API read that confirms the deletion listed every route, found the unlabelled one, and
// kept the policy. Nothing reconciled the route again, so the policy kept its last CIDRs.
func TestMergedPolicyOfUnselectedLastRouteIsDeleted(t *testing.T) {
	for _, withSelector := range []bool{true, false} {
		c := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(allowlist("ns"),
			selected(mergeRoute("route-1", "ns", "shared")), newIstioGatewayClass("istio"), newTestGateway("my-gw", "gw-ns", "istio")).Build()
		r := selectedReconciler(t, c, withSelector)
		reconcileMergeRoute(t, r, "ns", "route-1")
		require.True(t, apExists(t, c, "gw-ns", mergedName("my-gw", "shared")), "precondition: the merged policy is written")

		unselect(t, c, "ns", "route-1")
		reconcileMergeRoute(t, r, "ns", "route-1")
		assert.Equal(t, !withSelector, apExists(t, c, "gw-ns", mergedName("my-gw", "shared")),
			"with the selector, the group has no selected route left (withSelector=%v)", withSelector)
	}
}

// TestMergedPolicyKeptWhileASelectedRouteIsLeft verifies that the merged policy stays while another
// selected route of the group is left: only the unselected one leaves the group.
func TestMergedPolicyKeptWhileASelectedRouteIsLeft(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(allowlist("ns"),
		selected(mergeRoute("route-1", "ns", "shared")), selected(mergeRoute("route-2", "ns", "shared")),
		newIstioGatewayClass("istio"), newTestGateway("my-gw", "gw-ns", "istio")).Build()
	r := selectedReconciler(t, c, true)
	reconcileMergeRoute(t, r, "ns", "route-1")

	unselect(t, c, "ns", "route-1")
	reconcileMergeRoute(t, r, "ns", "route-1")
	reconcileMergeRoute(t, r, "ns", "route-2")
	require.True(t, apExists(t, c, "gw-ns", mergedName("my-gw", "shared")), "route-2 keeps the group")

	r.runStartupCleanup(context.Background())
	assert.True(t, apExists(t, c, "gw-ns", mergedName("my-gw", "shared")), "the startup cleanup keeps it too")
}

// TestStartupCleanupDeletesPoliciesOfUnselectedRoutes verifies that after a restart with a new or
// changed selector, the policies of the routes outside it are deleted: they get no delete event,
// and the cleanup listed every route, so they counted as existing and kept their last CIDRs. The
// policies of the selected routes stay, and without a selector nothing changes.
func TestStartupCleanupDeletesPoliciesOfUnselectedRoutes(t *testing.T) {
	gwNS := gatewayApiv1.Namespace("gw-ns")
	ref := gatewayApiv1.ParentReference{Name: "my-gw", Namespace: &gwNS}
	for _, withSelector := range []bool{true, false} {
		kept, dropped := selected(allowlistedRoute("kept", "ns", ref)), selected(allowlistedRoute("dropped", "ns", ref))
		merged := selected(mergeRoute("merged", "ns", "shared"))
		c := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(localnet("ns", "10.0.0.0/8"), allowlist("ns"),
			kept, dropped, merged, newIstioGatewayClass("istio"), newTestGateway("my-gw", "gw-ns", "istio")).Build()
		r := selectedReconciler(t, c, withSelector)
		for _, name := range []string{"kept", "dropped", "merged"} {
			reconcileMergeRoute(t, r, "ns", name)
		}
		policies := len(listAPs(t, c, "gw-ns"))
		require.Equal(t, 3, policies, "precondition: one policy per route, and the merged one")

		// The controller restarts with a selector that no longer matches dropped and merged.
		unselect(t, c, "ns", "dropped")
		unselect(t, c, "ns", "merged")
		r.runStartupCleanup(context.Background())

		names := []string{}
		for _, ap := range listAPs(t, c, "gw-ns") {
			names = append(names, ap.Name)
		}
		if !withSelector {
			assert.Len(t, names, 3, "without a selector the cleanup keeps them all")
			continue
		}
		assert.Equal(t, []string{crossName("ns", "my-gw", "kept")}, names, "only the selected route's policy stays")
	}
}

// TestStartupCleanupKeepsPoliciesWhenNoRouteIsSelected verifies the guard against a bad read: when
// the API gives no route at all but policies exist, nothing is deleted. With a selector, that is
// also a selector that matches no route.
func TestStartupCleanupKeepsPoliciesWhenNoRouteIsSelected(t *testing.T) {
	gwNS := gatewayApiv1.Namespace("gw-ns")
	route := selected(allowlistedRoute("route", "ns", gatewayApiv1.ParentReference{Name: "my-gw", Namespace: &gwNS}))
	c := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(localnet("ns", "10.0.0.0/8"),
		route, newIstioGatewayClass("istio"), newTestGateway("my-gw", "gw-ns", "istio")).Build()
	r := selectedReconciler(t, c, true)
	reconcileMergeRoute(t, r, "ns", "route")

	unselect(t, c, "ns", "route")
	r.runStartupCleanup(context.Background())
	assert.Len(t, listAPs(t, c, "gw-ns"), 1, "no selected route: the guard keeps the policy")
}

func traefikSetup(t *testing.T, route *gatewayApiv1.HTTPRoute, withSelector bool) (client.Client, *HTTPRouteAllowlistingReconciler) {
	t.Helper()
	class := &gatewayApiv1.GatewayClass{
		ObjectMeta: v1.ObjectMeta{Name: "traefik"},
		Spec:       gatewayApiv1.GatewayClassSpec{ControllerName: gatewayApiv1.GatewayController(writers.TraefikControllerName)},
	}
	c := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(localnet("ns", "10.0.0.0/8"),
		route, class, newTestGateway("my-gw", "ns", "traefik")).Build()
	r := selectedReconciler(t, c, withSelector)
	traefik := writers.NewTraefikL7Writer(r.Client, "ingress-allowlisting-controller", r.CidrResolver)
	traefik.SetRouteReader(c)
	r.L7Writers = writers.L7WriterRegistry{writers.TraefikControllerName: traefik}
	return c, r
}

func traefikState(t *testing.T, c client.Client, name string) (middleware, filter bool) {
	t.Helper()
	err := c.Get(context.Background(), client.ObjectKey{Namespace: "ns", Name: name}, &writers.TraefikMiddleware{})
	if !apierrors.IsNotFound(err) {
		require.NoError(t, err)
		middleware = true
	}
	route := &gatewayApiv1.HTTPRoute{}
	require.NoError(t, c.Get(context.Background(), client.ObjectKey{Namespace: "ns", Name: name}, route))
	for _, rule := range route.Spec.Rules {
		for _, f := range rule.Filters {
			if f.ExtensionRef != nil && string(f.ExtensionRef.Name) == name {
				filter = true
			}
		}
	}
	return middleware, filter
}

func traefikRoute(name string) *gatewayApiv1.HTTPRoute {
	route := selected(allowlistedRoute(name, "ns", gatewayApiv1.ParentReference{Name: "my-gw"}))
	route.Spec.Rules = []gatewayApiv1.HTTPRouteRule{{}}
	return route
}

// TestTraefikFilterRemovedWhenRouteIsUnselected verifies that a Traefik route that loses the watch
// label loses its filter as well as its Middleware. The filter was removed after a read from the
// cache, which no longer had the route, so the route kept pointing to a Middleware that was gone,
// and Traefik refused its requests.
func TestTraefikFilterRemovedWhenRouteIsUnselected(t *testing.T) {
	c, r := traefikSetup(t, traefikRoute("app"), true)
	reconcileMergeRoute(t, r, "ns", "app")
	middleware, filter := traefikState(t, c, "app")
	require.True(t, middleware && filter, "precondition: the Middleware and its filter are written")

	unselect(t, c, "ns", "app")
	reconcileMergeRoute(t, r, "ns", "app")
	middleware, filter = traefikState(t, c, "app")
	assert.False(t, middleware, "the Middleware is deleted")
	assert.False(t, filter, "the filter is removed from the route")
}

// TestStartupCleanupRemovesTraefikFilter verifies that the startup cleanup removes the filter too,
// not only the Middleware, when the route lost its annotation or the watch label while the
// controller was down. Before, it deleted only the Middleware, leaving the route broken.
func TestStartupCleanupRemovesTraefikFilter(t *testing.T) {
	for _, change := range []string{"annotation", "label"} {
		other := traefikRoute("other") // keeps the cleanup's guard against an empty read out of the way
		c, r := traefikSetup(t, traefikRoute("app"), true)
		require.NoError(t, c.Create(context.Background(), other))
		reconcileMergeRoute(t, r, "ns", "app")
		reconcileMergeRoute(t, r, "ns", "other")

		route := &gatewayApiv1.HTTPRoute{}
		require.NoError(t, c.Get(context.Background(), client.ObjectKey{Namespace: "ns", Name: "app"}, route))
		if change == "annotation" {
			delete(route.Annotations, "ipam.adevinta.com/allowlist-group")
		} else {
			delete(route.Labels, watchLabel)
		}
		require.NoError(t, c.Update(context.Background(), route))
		r.runStartupCleanup(context.Background())

		middleware, filter := traefikState(t, c, "app")
		assert.False(t, middleware, "%s: the Middleware is deleted", change)
		assert.False(t, filter, "%s: the filter is removed from the route", change)
		middleware, filter = traefikState(t, c, "other")
		assert.True(t, middleware && filter, "%s: the other route keeps both", change)
	}
}

// TestTraefikDeleteOfAGoneRoute verifies that deleting the Middleware of a route that is gone is no
// error: there is no filter to remove.
func TestTraefikDeleteOfAGoneRoute(t *testing.T) {
	c, r := traefikSetup(t, traefikRoute("app"), true)
	reconcileMergeRoute(t, r, "ns", "app")
	require.NoError(t, c.Delete(context.Background(), &gatewayApiv1.HTTPRoute{ObjectMeta: v1.ObjectMeta{Namespace: "ns", Name: "app"}}))
	writer := r.L7Writers[writers.TraefikControllerName]
	managed, err := writer.ListManaged(context.Background(), r.managedByValue())
	require.NoError(t, err)
	require.Len(t, managed, 1)
	require.NoError(t, writer.Delete(context.Background(), managed[0]))
}
