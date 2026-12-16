package controllers

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/adevinta/ingress-allowlisting-controller/pkg/controllers/writers"
	"github.com/adevinta/ingress-allowlisting-controller/pkg/resolvers"
)

const groupAnnotation = "ipam.adevinta.com/allowlist-group"

// policyCIDRs returns the remoteIpBlocks of every rule of the AuthorizationPolicies in ns.
func policyCIDRs(t *testing.T, c client.Client, ns string) []string {
	t.Helper()
	var cidrs []string
	for _, ap := range listAPs(t, c, ns) {
		for _, rule := range ap.Spec.Rules {
			for _, from := range rule.From {
				cidrs = append(cidrs, from.Source.RemoteIpBlocks...)
			}
		}
	}
	return cidrs
}

// tooLargeEvent checks that one AllowlistTooLarge Event was recorded, saying it denies everyone.
func tooLargeEvent(t *testing.T, resolver resolvers.CidrResolver, denies bool) {
	t.Helper()
	var tooLarge []string
	for _, e := range recordedEvents(t, resolver) {
		if strings.HasPrefix(e, "Warning AllowlistTooLarge ") {
			tooLarge = append(tooLarge, e)
		}
	}
	require.Len(t, tooLarge, 1)
	event := tooLarge[0]
	if denies {
		assert.Contains(t, event, "allowlist denies every client")
	} else {
		assert.Contains(t, event, "it keeps its last CIDRs")
	}
}

// TestAllowlistTooLargeOnANewObject verifies that an object over a limit that never had an
// allowlist gets the deny-all address, instead of staying open, and that one that has an
// allowlist still keeps it (see TestAllowlistTooLargeKeepsTheLastState for NetworkPolicies and
// Ingresses).
func TestAllowlistTooLargeOnANewObject(t *testing.T) {
	ctx := context.Background()
	denyAll := []string{resolvers.DenyAllCIDR}

	t.Run("NetworkPolicy without ipBlocks gets deny-all", func(t *testing.T) {
		policy := &netv1.NetworkPolicy{
			ObjectMeta: v1.ObjectMeta{Name: "np", Namespace: "ns", Annotations: map[string]string{groupAnnotation: tooManyGroups()}},
			Spec:       netv1.NetworkPolicySpec{PolicyTypes: []netv1.PolicyType{netv1.PolicyTypeEgress}, Egress: []netv1.NetworkPolicyEgressRule{{}}},
		}
		k8sClient := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(policy).Build()
		r := newNetworkPolicyReconciler(t, k8sClient)
		r.CidrResolver = newTestCidrResolver(k8sClient)

		_, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(policy)})
		require.NoError(t, err)

		got := &netv1.NetworkPolicy{}
		require.NoError(t, k8sClient.Get(ctx, client.ObjectKeyFromObject(policy), got))
		require.Len(t, got.Spec.Egress, 1)
		require.Len(t, got.Spec.Egress[0].To, 1)
		assert.Equal(t, resolvers.DenyAllCIDR, got.Spec.Egress[0].To[0].IPBlock.CIDR)
		tooLargeEvent(t, r.CidrResolver, true)
	})

	t.Run("Ingress without whitelist-source-range gets deny-all", func(t *testing.T) {
		ingress := &netv1.Ingress{ObjectMeta: v1.ObjectMeta{Name: "ing", Namespace: "ns", Annotations: map[string]string{groupAnnotation: tooManyGroups()}}}
		k8sClient := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(ingress).Build()
		r := &IngressReconciler{Client: k8sClient, CidrResolver: newTestCidrResolver(k8sClient)}

		_, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ingress)})
		require.NoError(t, err)

		got := &netv1.Ingress{}
		require.NoError(t, k8sClient.Get(ctx, client.ObjectKeyFromObject(ingress), got))
		assert.Equal(t, resolvers.DenyAllCIDR, got.Annotations["nginx.ingress.kubernetes.io/whitelist-source-range"])
		tooLargeEvent(t, r.CidrResolver, true)
	})

	t.Run("Ingress whose annotation would be too large", func(t *testing.T) {
		cidrs := make([]string, 25000)
		for i := range cidrs {
			cidrs[i] = fmt.Sprintf("10.%d.%d.0/32", i/256, i%256)
		}
		for _, tc := range []struct {
			name, last, want string
		}{
			{"gets deny-all without an allowlist", "", resolvers.DenyAllCIDR},
			{"keeps its allowlist", "192.0.2.0/24", "192.0.2.0/24"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				annotations := map[string]string{groupAnnotation: "localnet"}
				if tc.last != "" {
					annotations["nginx.ingress.kubernetes.io/whitelist-source-range"] = tc.last
				}
				ingress := &netv1.Ingress{ObjectMeta: v1.ObjectMeta{Name: "ing", Namespace: "ns", Annotations: annotations}}
				k8sClient := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(ingress, localnet("ns", cidrs...)).Build()
				r := &IngressReconciler{Client: k8sClient, CidrResolver: newTestCidrResolver(k8sClient)}

				_, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ingress)})
				require.NoError(t, err)

				got := &netv1.Ingress{}
				require.NoError(t, k8sClient.Get(ctx, client.ObjectKeyFromObject(ingress), got))
				assert.Equal(t, tc.want, got.Annotations["nginx.ingress.kubernetes.io/whitelist-source-range"])
				tooLargeEvent(t, r.CidrResolver, tc.last == "")
			})
		}
	})

	t.Run("Service", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			last []string
			want []string
		}{
			{"without loadBalancerSourceRanges gets deny-all", nil, denyAll},
			{"keeps its allowlist", []string{"192.0.2.0/24"}, []string{"192.0.2.0/24"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				service := &corev1.Service{
					ObjectMeta: v1.ObjectMeta{Name: "svc", Namespace: "ns", Annotations: map[string]string{groupAnnotation: tooManyGroups()}},
					Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer, LoadBalancerSourceRanges: tc.last},
				}
				k8sClient := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(service).Build()

				_, err := newServiceReconciler(t, k8sClient).Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(service)})
				require.NoError(t, err)

				got := &corev1.Service{}
				require.NoError(t, k8sClient.Get(ctx, client.ObjectKeyFromObject(service), got))
				assert.Equal(t, tc.want, got.Spec.LoadBalancerSourceRanges)
			})
		}
	})

	t.Run("Gateway", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			existing bool
			want     []string
		}{
			{"without a policy gets deny-all", false, denyAll},
			{"keeps its policy", true, []string{"192.0.2.0/24"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				gw := newTestGateway("gw", "ns", "istio")
				gw.Annotations = map[string]string{groupAnnotation: "localnet"}
				k8sClient := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(gw, newIstioGatewayClass("istio"), localnet("ns", "192.0.2.0/24")).Build()
				r := newGatewayReconciler(t, k8sClient, extendedScheme)
				req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(gw)}
				if tc.existing {
					_, err := r.Reconcile(ctx, req)
					require.NoError(t, err)
				}
				require.NoError(t, k8sClient.Get(ctx, req.NamespacedName, gw))
				gw.Annotations[groupAnnotation] = tooManyGroups()
				require.NoError(t, k8sClient.Update(ctx, gw))

				_, err := r.Reconcile(ctx, req)
				require.NoError(t, err)
				assert.Equal(t, tc.want, policyCIDRs(t, k8sClient, "ns"))
			})
		}
	})

	t.Run("HTTPRoute", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			existing bool
			want     []string
		}{
			{"without a policy gets deny-all", false, denyAll},
			{"keeps its policy", true, []string{"192.0.2.0/24"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				route := allowlistedRoute("app", "ns", parentRef("gw", "ns"))
				k8sClient := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(
					route, newTestGateway("gw", "ns", "istio"), newIstioGatewayClass("istio"), localnet("ns", "192.0.2.0/24"),
				).Build()
				r := newHTTPRouteReconciler(t, k8sClient, extendedScheme)
				req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(route)}
				if tc.existing {
					_, err := r.Reconcile(ctx, req)
					require.NoError(t, err)
				}
				require.NoError(t, k8sClient.Get(ctx, req.NamespacedName, route))
				route.Annotations[groupAnnotation] = tooManyGroups()
				require.NoError(t, k8sClient.Update(ctx, route))

				recordedEvents(t, r.CidrResolver) // only the Events of the last reconcile
				_, err := r.Reconcile(ctx, req)
				require.NoError(t, err)
				assert.Equal(t, tc.want, policyCIDRs(t, k8sClient, "ns"))
				tooLargeEvent(t, r.CidrResolver, !tc.existing)
			})
		}
	})

	t.Run("a merged HTTPRoute keeps the last state, even without a policy", func(t *testing.T) {
		route := allowlistedRoute("app", "ns", parentRef("gw", "ns"))
		route.Annotations[groupAnnotation] = tooManyGroups()
		route.Annotations[writers.MergeAnnotation(resolvers.DefaultPrefix)] = "app.example.com"
		k8sClient := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(
			route, newTestGateway("gw", "ns", "istio"), newIstioGatewayClass("istio"),
		).Build()

		_, err := newHTTPRouteReconciler(t, k8sClient, extendedScheme).Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(route)})
		require.NoError(t, err)
		assert.Empty(t, listAPs(t, k8sClient, "ns"), "denying everything would cut off the other routes of the group")
	})
}
