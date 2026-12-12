package controllers

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// notAppliedEvents returns the AllowlistNotApplied Events among events.
func notAppliedEvents(events []string) []string {
	var found []string
	for _, e := range events {
		if strings.Contains(e, "Warning AllowlistNotApplied") {
			found = append(found, e)
		}
	}
	return found
}

func traefikGatewayClass() *gatewayApiv1.GatewayClass {
	return &gatewayApiv1.GatewayClass{
		ObjectMeta: v1.ObjectMeta{Name: "traefik"},
		Spec:       gatewayApiv1.GatewayClassSpec{ControllerName: "traefik.io/gateway-controller"},
	}
}

// TestReconcileGatewayWithoutL4WriterWarns verifies that an annotated Gateway of a class with no
// L4 writer (every Traefik Gateway) gets a Warning Event: no policy is written, and without the
// Event only the controller log would say so. A Gateway without the annotation gets none.
func TestReconcileGatewayWithoutL4WriterWarns(t *testing.T) {
	for name, annotations := range map[string]map[string]string{
		"annotated":     {"ipam.adevinta.com/allowlist-group": "localnet"},
		"not annotated": nil,
	} {
		t.Run(name, func(t *testing.T) {
			gw := newTestGateway("gw", "ns", "traefik")
			gw.Annotations = annotations
			k8sClient := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(gw, traefikGatewayClass(), localnet("ns", "10.0.0.0/8")).Build()
			r := newGatewayReconciler(t, k8sClient, extendedScheme)

			_, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKeyFromObject(gw)})
			require.NoError(t, err)

			events := notAppliedEvents(recordedEvents(t, r.CidrResolver))
			if annotations == nil {
				assert.Empty(t, events)
				return
			}
			if assert.Len(t, events, 1) {
				assert.Contains(t, events[0], "Gateway-level allowlisting is not supported for controller traefik.io/gateway-controller")
				assert.Contains(t, events[0], "annotate its HTTPRoutes instead")
			}
		})
	}
}

func TestReconcileGatewayClassNotFoundWarns(t *testing.T) {
	gw := newTestGateway("gw", "ns", "missing")
	gw.Annotations = map[string]string{"ipam.adevinta.com/allowlist-group": "localnet"}
	k8sClient := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(gw).Build()
	r := newGatewayReconciler(t, k8sClient, extendedScheme)

	_, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKeyFromObject(gw)})
	require.NoError(t, err)

	events := notAppliedEvents(recordedEvents(t, r.CidrResolver))
	if assert.Len(t, events, 1) {
		assert.Contains(t, events[0], "GatewayClass missing not found")
	}
}

// TestReconcileHTTPRouteNotAppliedWarns verifies the Warning Event for each way an annotated
// HTTPRoute gets no policy on a Gateway.
func TestReconcileHTTPRouteNotAppliedWarns(t *testing.T) {
	nginxClass := &gatewayApiv1.GatewayClass{
		ObjectMeta: v1.ObjectMeta{Name: "nginx"},
		Spec:       gatewayApiv1.GatewayClassSpec{ControllerName: "k8s.io/nginx"},
	}
	none := gatewayApiv1.NamespacesFromNone

	cases := map[string]struct {
		route *gatewayApiv1.HTTPRoute
		objs  []client.Object
		want  string
	}{
		"no writer for the class": {
			route: allowlistedRoute("app", "ns", parentRef("gw", "")),
			objs:  []client.Object{newTestGateway("gw", "ns", "nginx"), nginxClass},
			want:  "controller k8s.io/nginx of gateway ns/gw is not supported",
		},
		"gateway not found": {
			route: allowlistedRoute("app", "ns", parentRef("gw", "")),
			want:  "gateway ns/gw not found",
		},
		"gateway class not found": {
			route: allowlistedRoute("app", "ns", parentRef("gw", "")),
			objs:  []client.Object{newTestGateway("gw", "ns", "missing")},
			want:  "GatewayClass missing of gateway ns/gw not found",
		},
		"not attached": {
			route: allowlistedRoute("app", "ns", parentRef("gw", "")),
			objs:  []client.Object{newTestGatewayWithListeners("gw", "ns", "istio", httpListener("http", none, nil)), newIstioGatewayClass("istio")},
			want:  "not attached to gateway ns/gw",
		},
		"no hostnames": {
			route: func() *gatewayApiv1.HTTPRoute {
				route := allowlistedRoute("app", "ns", parentRef("gw", ""))
				route.Spec.Hostnames = nil
				return route
			}(),
			objs: []client.Object{newTestGateway("gw", "ns", "istio"), newIstioGatewayClass("istio")},
			want: "the route has no hostnames, no AuthorizationPolicy for gateway ns/gw",
		},
		"no gateway parentRef": {
			route: allowlistedRoute("app", "ns"),
			want:  "the route has no Gateway parentRef",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			objs := append([]client.Object{tc.route, localnet("ns", "10.0.0.0/8")}, tc.objs...)
			k8sClient := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(objs...).Build()
			r := newHTTPRouteReconciler(t, k8sClient, extendedScheme)

			_, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKeyFromObject(tc.route)})
			require.NoError(t, err)

			events := notAppliedEvents(recordedEvents(t, r.CidrResolver))
			if assert.Len(t, events, 1) {
				assert.Contains(t, events[0], "allowlist not applied: "+tc.want)
			}
		})
	}
}

// TestReconcileHTTPRouteMergeHostlessSiblingWarns verifies that a sibling left out of the merged
// policy for having no hostnames is told so with a Warning Event.
func TestReconcileHTTPRouteMergeHostlessSiblingWarns(t *testing.T) {
	route := allowlistedRoute("app", "ns", parentRef("gw", ""))
	route.Annotations["ipam.adevinta.com/merge"] = "group"
	hostless := allowlistedRoute("hostless", "ns", parentRef("gw", ""))
	hostless.Annotations["ipam.adevinta.com/merge"] = "group"
	hostless.Spec.Hostnames = nil
	k8sClient := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(
		route, hostless, localnet("ns", "10.0.0.0/8"), newTestGateway("gw", "ns", "istio"), newIstioGatewayClass("istio"),
	).Build()
	r := newHTTPRouteReconciler(t, k8sClient, extendedScheme)

	_, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: client.ObjectKeyFromObject(route)})
	require.NoError(t, err)

	events := notAppliedEvents(recordedEvents(t, r.CidrResolver))
	if assert.Len(t, events, 1) {
		assert.Contains(t, events[0], "the route has no hostnames, left out of merged AuthorizationPolicy ns/group")
	}
}
