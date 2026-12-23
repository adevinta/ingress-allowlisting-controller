package controllers

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayApiv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func withHostname(l gatewayApiv1.Listener, h string) gatewayApiv1.Listener {
	hostname := gatewayApiv1.Hostname(h)
	l.Hostname = &hostname
	return l
}

func TestAllowlistZoneWarning(t *testing.T) {
	all, same := gatewayApiv1.NamespacesFromAll, gatewayApiv1.NamespacesFromSame
	defaultNamespaces := httpListener("default", same, nil)
	defaultNamespaces.AllowedRoutes = nil
	tls := httpListener("tls", all, nil)
	tls.Protocol = gatewayApiv1.TLSProtocolType
	https := httpListener("https", same, nil)
	https.Protocol, https.Port = gatewayApiv1.HTTPSProtocolType, 443

	cases := []struct {
		name      string
		listeners []gatewayApiv1.Listener
		from      *gatewayApiv1.FromNamespaces
		warns     string
	}{
		{name: "one listener", listeners: []gatewayApiv1.Listener{httpListener("http", all, nil)}},
		{name: "same namespaces on every listener", listeners: []gatewayApiv1.Listener{httpListener("http", all, nil), withHostname(httpListener("other", all, nil), "admin.example.com")}},
		{name: "the default is Same", listeners: []gatewayApiv1.Listener{defaultNamespaces, httpListener("same", same, nil)}},
		{name: "different namespaces, no hostnames", listeners: []gatewayApiv1.Listener{httpListener("shared", all, nil), httpListener("own", same, nil)}, warns: "listeners shared and own"},
		{name: "a wildcard covers a dedicated listener", listeners: []gatewayApiv1.Listener{
			withHostname(httpListener("shared", all, nil), "*.example.com"), withHostname(httpListener("admin", same, nil), "admin.example.com"),
		}, warns: "listeners shared and admin"},
		{name: "on another port too", listeners: []gatewayApiv1.Listener{httpListener("shared", all, nil), https}, warns: "listeners shared and https"},
		{name: "hostnames that don't overlap isolate", listeners: []gatewayApiv1.Listener{
			withHostname(httpListener("a", all, nil), "*.team-a.example.com"), withHostname(httpListener("b", same, nil), "*.team-b.example.com"),
		}},
		{name: "a TLS listener doesn't count", listeners: []gatewayApiv1.Listener{httpListener("http", same, nil), tls}},
		{name: "ListenerSets allowed", listeners: []gatewayApiv1.Listener{httpListener("http", all, nil)}, from: ptrTo(gatewayApiv1.NamespacesFromAll), warns: "allows ListenerSets"},
		{name: "ListenerSets not allowed", listeners: []gatewayApiv1.Listener{httpListener("http", all, nil)}, from: ptrTo(gatewayApiv1.NamespacesFromNone)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gw := newTestGatewayWithListeners("gw", "infra", "istio", tc.listeners...)
			if tc.from != nil {
				gw.Spec.AllowedListeners = &gatewayApiv1.AllowedListeners{Namespaces: &gatewayApiv1.ListenerNamespaces{From: tc.from}}
			}
			got := allowlistZoneWarning(gw)
			if tc.warns == "" {
				assert.Empty(t, got)
				return
			}
			assert.Contains(t, got, tc.warns)
		})
	}
}

func ptrTo[T any](v T) *T { return &v }

// TestReconcileWarnsWhenListenersShareAZone verifies the Warning Event on a Gateway whose listeners
// don't keep allowlists apart, and that the route's policy doesn't change.
func TestReconcileWarnsWhenListenersShareAZone(t *testing.T) {
	all, same := gatewayApiv1.NamespacesFromAll, gatewayApiv1.NamespacesFromSame
	for _, tc := range []struct {
		name      string
		listeners []gatewayApiv1.Listener
		warns     bool
	}{
		{name: "listeners for different namespaces", listeners: []gatewayApiv1.Listener{httpListener("shared", all, nil), httpListener("own", same, nil)}, warns: true},
		{name: "listeners for the same namespaces", listeners: []gatewayApiv1.Listener{httpListener("http", all, nil), httpListener("other", all, nil)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			route := allowlistedRoute("app", "team-b", parentRef("shared", "infra"))
			gw := newTestGatewayWithListeners("shared", "infra", "istio", tc.listeners...)
			k8sClient := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(
				localnet("team-b", "192.0.2.0/24"), route, gw, newIstioGatewayClass("istio"),
			).Build()
			r := newHTTPRouteReconciler(t, k8sClient, extendedScheme)

			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(route)})
			require.NoError(t, err)
			require.Len(t, listAPs(t, k8sClient, "infra"), 1, "the route's policy is written as before")

			var zone []string
			for _, e := range recordedEvents(t, r.CidrResolver) {
				if strings.Contains(e, allowlistZoneReason) {
					zone = append(zone, e)
				}
			}
			if !tc.warns {
				assert.Empty(t, zone)
				return
			}
			require.Len(t, zone, 1)
			assert.Contains(t, zone[0], "listeners shared and own let different namespaces attach")
			assert.Contains(t, zone[0], "a Gateway each")
		})
	}
}
