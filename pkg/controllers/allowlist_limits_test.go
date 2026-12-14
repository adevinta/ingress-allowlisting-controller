package controllers

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	netv1 "k8s.io/api/networking/v1"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/adevinta/ingress-allowlisting-controller/pkg/resolvers"
)

// tooManyGroups names one more distinct group than an object may.
func tooManyGroups() string {
	var names []string
	for i := range resolvers.MaxAllowlistGroups + 1 {
		names = append(names, fmt.Sprint("group-", i))
	}
	return strings.Join(names, ",")
}

// TestAllowlistTooLargeKeepsTheLastState verifies that an object whose allowlist is over a limit
// is left as it is, with its last CIDRs, and that the reconcile doesn't fail: a retry can't fix it,
// and an error would be retried forever. Never an empty allowlist.
func TestAllowlistTooLargeKeepsTheLastState(t *testing.T) {
	t.Run("NetworkPolicy", func(t *testing.T) {
		last := netv1.NetworkPolicyEgressRule{To: []netv1.NetworkPolicyPeer{{IPBlock: &netv1.IPBlock{CIDR: "192.0.2.0/24"}}}}
		policy := &netv1.NetworkPolicy{
			ObjectMeta: v1.ObjectMeta{Name: "np", Namespace: "ns", Annotations: map[string]string{"ipam.adevinta.com/allowlist-group": tooManyGroups()}},
			Spec:       netv1.NetworkPolicySpec{PolicyTypes: []netv1.PolicyType{netv1.PolicyTypeEgress}, Egress: []netv1.NetworkPolicyEgressRule{last}},
		}
		k8sClient := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(policy).Build()

		_, err := newNetworkPolicyReconciler(t, k8sClient).Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(policy)})
		require.NoError(t, err)

		got := &netv1.NetworkPolicy{}
		require.NoError(t, k8sClient.Get(context.Background(), client.ObjectKeyFromObject(policy), got))
		assert.Equal(t, []netv1.NetworkPolicyEgressRule{last}, got.Spec.Egress, "the last peers stay")
	})

	t.Run("Ingress", func(t *testing.T) {
		ingress := &netv1.Ingress{ObjectMeta: v1.ObjectMeta{Name: "ing", Namespace: "ns", Annotations: map[string]string{
			"ipam.adevinta.com/allowlist-group":                  tooManyGroups(),
			"nginx.ingress.kubernetes.io/whitelist-source-range": "192.0.2.0/24",
		}}}
		k8sClient := fake.NewClientBuilder().WithScheme(extendedScheme).WithObjects(ingress).Build()
		reconciler := &IngressReconciler{Client: k8sClient, CidrResolver: resolvers.CidrResolver{Client: k8sClient, AnnotationPrefix: resolvers.DefaultPrefix}}

		_, err := reconciler.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ingress)})
		require.NoError(t, err)

		got := &netv1.Ingress{}
		require.NoError(t, k8sClient.Get(context.Background(), client.ObjectKeyFromObject(ingress), got))
		assert.Equal(t, "192.0.2.0/24", got.Annotations["nginx.ingress.kubernetes.io/whitelist-source-range"], "the last allowlist stays")
	})
}
